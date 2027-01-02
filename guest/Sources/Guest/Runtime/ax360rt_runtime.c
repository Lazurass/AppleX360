/* AppleX360 generic guest runtime (Build A, docs/LINK.md).
 *
 * Generic reimplementation of the per-title generated runtime.c
 * logic (Runtime.swift): 4 GiB PROT_NONE reservation, PE section
 * commit+copy parsed from basefile.pe itself, crash diagnostics,
 * indirect dispatch — but driven by the GuestCode.dylib contract
 * (ax360rt.h) + GameData/imports.bin instead of baked-in tables.
 *
 * Honesty rules: unknown indirect targets and unresolved HLE
 * externals abort loudly with diag; nothing returns a fake value.
 * APPLEX360_WEAK_STUBS=1 is the single bring-up exception for
 * unresolved externals (log + r3=0), logged loudly at boot.
 *
 * Crash recovery: the entry dispatch and HLE guest threads run
 * under the ax360rt.h sigsetjmp guard. The signal handler builds
 * a one-line summary (ax360rt_crash_status), appends the full
 * dump to $APPLEX360_CRASH_LOG when set, and siglongjmps back to
 * the faulting thread's guard instead of killing the app with
 * stderr-only diag (invisible on iOS). No guard armed on the
 * faulting thread = re-raise exactly as before. A recovered
 * crash poisons the process: siglongjmp can skip HLE mutex
 * unlocks, so boot state is never reset for a same-process
 * retry — the UI tells the user to relaunch. playable:false.
 */
#if defined(__linux__)
#define _GNU_SOURCE 1 /* dladdr */
#endif
#if defined(__APPLE__)
#define _XOPEN_SOURCE 700 /* ucontext_t uc_mcontext->__ss.__pc */
#define _DARWIN_C_SOURCE 1 /* dladdr/Dl_info, MAP_ANON under strict -std */
#endif
#include "ax360rt.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define AX360RT_GUEST_SPACE ((size_t)1 << 32)
#define AX360RT_TRACE_LEN 64
#define AX360RT_MAX_SECTIONS 96
#define AX360RT_MAX_IMPORTS 65536u
#define AX360RT_MAX_IMPORTS_BYTES (16u * 1024u * 1024u)
#define AX360RT_MAX_TEXT_OFFSET (1ull << 30)

/* ---- state -------------------------------------------------------- */
static uint8_t *ax360rt_guest_base;
static uint32_t ax360rt_image_base;
static uint32_t ax360rt_entry;
static const AppleX360DispatchEntry *ax360rt_dispatch;
static uint32_t ax360rt_dispatch_count;
static uint32_t ax360rt_max_body_size;
/* Dispatch-format diagnostics (format v2, ax360rt.h): the dylib's
 * declared title/dispatch version and how many dispatch rows carry
 * a range body (endGuestAddr > guestAddr). Logged at boot and on
 * indirect-dispatch failure so runtime/dylib version skew (old
 * runtime ignoring endGuestAddr, or new runtime reading v1
 * reserved=0 as "no body") is distinguishable from a genuinely
 * missing body. 0 until a dylib's title_info has been read. */
static uint32_t ax360rt_dylib_format_version;
static uint32_t ax360rt_range_body_count;
static uintptr_t ax360rt_dylib_base;
static int ax360rt_boot_state; /* 0 idle, 1 booting/booted/poisoned */
static char ax360rt_error[1024];

/* Innermost armed recovery guard on this thread (ax360rt.h). */
_Thread_local Ax360Recovery *ax360rt_recovery_tls;

typedef struct {
    char name[9];
    uint32_t va;
    uint32_t span;       /* max(virtualSize, rawSize) */
    uint32_t raw_offset;
    uint32_t raw_size;
    uint32_t copy_size; /* raw bytes actually present in image */
} Ax360Section;
static Ax360Section ax360rt_sections[AX360RT_MAX_SECTIONS];
static size_t ax360rt_section_count;

typedef struct {
    uint32_t thunk;
    uint32_t value; /* descriptor slot, patched to thunk */
    uint32_t ordinal;
    int is_function;
    char *library;       /* owned */
    char *name;          /* owned, "" when unknown */
    Ax360HleFn impl;     /* resolved at boot, NULL = loud stub */
} Ax360Import;
static Ax360Import *ax360rt_imports;
static size_t ax360rt_import_count;

const char *ax360rt_last_error(void) { return ax360rt_error; }

static int ax360rt_fail(int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(ax360rt_error, sizeof(ax360rt_error), fmt, ap);
    va_end(ap);
    fprintf(stderr, "[applex360] boot STOP (%d): %s\n", code,
            ax360rt_error);
    return code;
}

/* ---- crash diagnostics + recovery ----------------------------------
 * Adapted generically from Runtime.swift's generated handler:
 * fault address, guest VA, containing section, nearest dispatch
 * symbol, recent indirect-call trace. The handler additionally
 * (a) finalizes a one-line summary for ax360rt_crash_status(),
 * (b) appends summary + dump to $APPLEX360_CRASH_LOG when set
 * (stderr is invisible on iOS; GuestBoot points the env var at
 * Documents/applex360-crash.log, visible in Files), and
 * (c) siglongjmps to the faulting thread's armed recovery guard.
 * No guard armed: re-raise, exactly the old behavior.
 *
 * Handler code is async-signal-safe-ish: manual hex/string append
 * into fixed buffers, write(2)/open(2)/close(2) only, no malloc,
 * no stdio, no getenv on the hot path (log path cached at
 * install/boot; getenv only as a fallback if the cache is empty).
 * Summary state machine (atomic): 0 none, 1 loud-stub summary
 * recorded pre-abort awaiting the signal, 2 finalized (readable),
 * 3 being built. First crash wins; later crashes still append
 * their dump to the log but never replace the root-cause summary. */
static uint32_t ax360rt_trace[AX360RT_TRACE_LEN];
static unsigned ax360rt_trace_pos;
static volatile sig_atomic_t ax360rt_in_diag; /* dump already sent */
static _Thread_local volatile sig_atomic_t ax360rt_in_handler;
static int ax360rt_crash_state; /* atomic, see above */
static char ax360rt_crash_summary[1024];
static size_t ax360rt_crash_summary_len;
static char ax360rt_crash_log_path[1024];

/* Last HLE file path (defined in HLE core, weak here so the
 * runtime still links without it) + last external import called:
 * crash summary names what the guest last asked the host for —
 * e.g. missing .bik before a BRK inside BINK (sub_83502728). */
extern char applex360_last_hle_path[512]
    __attribute__((weak));
extern unsigned applex360_hle_path_count
    __attribute__((weak));
static char ax360rt_last_external[192];
static uint32_t ax360rt_last_external_addr;
/* Heartbeat counters (beta-88 hang: no crash, empty log, hot
 * phone — nothing distinguished spinning from loading). */
static unsigned long long ax360rt_indirect_count;
static unsigned long long ax360rt_external_count;
static unsigned long long ax360rt_trap_count;
static int ax360rt_stderr_in_log;
static int ax360rt_log_fd = -1;
static int ax360rt_entry_returned;
static struct timespec ax360rt_boot_start;
static char ax360rt_boot_status_buf[640];
static uint32_t ax360rt_seen_external[256];
static unsigned ax360rt_seen_external_count;
static long long ax360rt_hang_secs; /* 0 = progress, else suspect */
static int ax360rt_env_secs(const char *name, int fallback) {
    const char *v = getenv(name);
    int n = v ? atoi(v) : 0;
    return n > 0 ? n : fallback;
}
static pthread_mutex_t ax360rt_status_lock =
    PTHREAD_MUTEX_INITIALIZER;
static void ax360rt_refresh_crash_log_path(void);
void ax360rt_diag_dump(const char *why);
const char *ax360rt_crash_status(void) {
    if (__atomic_load_n(&ax360rt_crash_state, __ATOMIC_ACQUIRE) != 2)
        return NULL;
    return ax360rt_crash_summary;
}

static void ax360rt_trace_push(uint32_t target) {
    unsigned pos = __atomic_fetch_add(&ax360rt_trace_pos, 1,
                                      __ATOMIC_RELAXED);
    ax360rt_trace[pos % AX360RT_TRACE_LEN] = target;
}

/* ---- persistent boot log + heartbeat watchdog --------------------
 * Every boot/HLE diagnostic in this runtime and the HLE core goes
 * to stderr, which is invisible on iOS: beta-88 hung with an
 * applex360-crash.log containing only the header GuestBoot wrote,
 * so the hang left zero evidence. When $APPLEX360_CRASH_LOG is
 * set, point fd 2 at that file (append, unbuffered) for the whole
 * boot so boot milestones, HLE logs, DbgPrint and loud stubs are
 * all Files-visible and survive a kill. The crash handler then
 * writes its summary to fd 2 instead of appending a second copy.
 * A watchdog thread refreshes ax360rt_boot_status() every second
 * and logs a heartbeat line (5 s for the first 2 min, then 60 s):
 * frozen indirect/external counts = guest spinning in its own
 * code or blocked in a wait; exploding counts naming one
 * lastExternal = poll loop on that import. Log growth is bounded:
 * past 32 MiB (a DbgPrint flood) stderr is diverted to /dev/null
 * and the status line says so. */
static void ax360rt_open_boot_log(void) {
    const char *path;
    int fd;
    ax360rt_refresh_crash_log_path();
    path = ax360rt_crash_log_path;
    if (!path[0] || ax360rt_stderr_in_log) return;
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    if (dup2(fd, STDERR_FILENO) < 0) {
        close(fd);
        return;
    }
    ax360rt_log_fd = fd;
    ax360rt_stderr_in_log = 1;
    setvbuf(stderr, NULL, _IONBF, 0);
    fprintf(stderr, "[applex360] boot log open (stderr -> %s)\n",
            path);
}

static long long ax360rt_elapsed_sec(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long)(now.tv_sec - ax360rt_boot_start.tv_sec);
}

static void ax360rt_refresh_boot_status(void) {
    char line[640];
    snprintf(line, sizeof(line),
             "%sBooting guest %llds indirect=%llu external=%llu "
             "distinct=%u "
             "traps=%llu lastExternal=%s lastHLEPath=%s (#%u)%s%s "
             "— log: applex360-crash.log (Files). playable:false",
             ax360rt_hang_secs ? "HANG? no progress — " : "",
             ax360rt_elapsed_sec(),
             __atomic_load_n(&ax360rt_indirect_count,
                             __ATOMIC_RELAXED),
             __atomic_load_n(&ax360rt_external_count,
                             __ATOMIC_RELAXED),
             __atomic_load_n(&ax360rt_seen_external_count,
                             __ATOMIC_RELAXED),
             __atomic_load_n(&ax360rt_trap_count, __ATOMIC_RELAXED),
             ax360rt_last_external[0] ? ax360rt_last_external
                                      : "none",
             (&applex360_last_hle_path
              && applex360_last_hle_path[0])
                 ? applex360_last_hle_path : "none",
             (&applex360_hle_path_count)
                 ? applex360_hle_path_count : 0,
             ax360rt_entry_returned ? " entry=returned" : "",
             ax360rt_log_fd == -2 ? " log=capped" : "");
    pthread_mutex_lock(&ax360rt_status_lock);
    snprintf(ax360rt_boot_status_buf,
             sizeof(ax360rt_boot_status_buf), "%s", line);
    pthread_mutex_unlock(&ax360rt_status_lock);
}

const char *ax360rt_boot_status(void) {
    /* Static buffer refreshed by the watchdog; callers copy it
     * out immediately (GuestBoot builds an NSString). The mutex
     * only serializes watchdog writes against each other. */
    if (!ax360rt_boot_status_buf[0]) return NULL;
    return ax360rt_boot_status_buf;
}

static void *ax360rt_watchdog_main(void *arg) {
    long long last_logged = -100;
    long long last_progress = 0, last_hang_dump = -100;
    unsigned seen_distinct = 0, seen_paths = 0;
    int hang_after = ax360rt_env_secs("APPLEX360_HANG_SECS", 20);
    (void)arg;
    for (;;) {
        long long elapsed;
        unsigned distinct, paths;
        struct timespec ts = { 1, 0 };
        nanosleep(&ts, NULL);
        if (ax360rt_entry_returned
            || __atomic_load_n(&ax360rt_crash_state,
                               __ATOMIC_ACQUIRE) == 2) {
            /* Boot finished/crashed: stop heartbeating and clear
             * the status so UI shows the final CRASH/returned
             * line, not a forever-"Booting"/false HANG?. */
            pthread_mutex_lock(&ax360rt_status_lock);
            ax360rt_boot_status_buf[0] = '\0';
            pthread_mutex_unlock(&ax360rt_status_lock);
            return NULL;
        }
        elapsed = ax360rt_elapsed_sec();
        /* Progress = a new distinct import or a new HLE file
         * path. Raw call counts do NOT count: polling
         * KeQueryPerformanceCounter inflates them forever, and
         * a pure direct-call spin touches no hooks at all. */
        distinct = __atomic_load_n(&ax360rt_seen_external_count,
                                   __ATOMIC_RELAXED);
        paths = (&applex360_hle_path_count)
            ? applex360_hle_path_count : 0;
        if (distinct != seen_distinct || paths != seen_paths) {
            if (ax360rt_hang_secs)
                fprintf(stderr, "[applex360] progress resumed "
                                "after %llds no-progress\n",
                        elapsed - last_progress);
            seen_distinct = distinct;
            seen_paths = paths;
            last_progress = elapsed;
            ax360rt_hang_secs = 0;
        } else if (elapsed >= hang_after
                   && elapsed - last_progress >= hang_after) {
            ax360rt_hang_secs = elapsed - last_progress;
            if (elapsed - last_hang_dump >= 30) {
                last_hang_dump = elapsed;
                fprintf(stderr, "[applex360] HANG? no progress "
                                "for %llds (distinct=%u "
                                "paths=%u) — diag dump, guest "
                                "NOT killed (loading can look "
                                "identical)\n",
                        ax360rt_hang_secs, distinct, paths);
                ax360rt_diag_dump("hang watchdog");
                fflush(stderr);
            }
        }
        ax360rt_refresh_boot_status();
        elapsed = ax360rt_elapsed_sec();
        if (elapsed - last_logged
            >= (elapsed < 120 ? 5 : 60)) {
            last_logged = elapsed;
            fprintf(stderr, "[applex360] heartbeat %s\n",
                    ax360rt_boot_status_buf);
            fflush(stderr);
        }
        /* Bound the log: a guest DbgPrint flood must not fill
         * the phone. Heartbeats/status keep working via the
         * status line; fd 2 is diverted once, loudly first. */
        if (ax360rt_log_fd >= 0) {
            struct stat st;
            if (fstat(ax360rt_log_fd, &st) == 0
                && st.st_size > 32 * 1024 * 1024) {
                int nullfd = open("/dev/null", O_WRONLY);
                fprintf(stderr, "[applex360] boot log over "
                                "32 MiB — stderr diverted to "
                                "/dev/null, heartbeat status "
                                "continues in UI\n");
                fflush(stderr);
                if (nullfd >= 0) {
                    dup2(nullfd, STDERR_FILENO);
                    close(nullfd);
                }
                close(ax360rt_log_fd);
                ax360rt_log_fd = -2; /* capped */
            }
        }
    }
    return NULL;
}

static void ax360rt_start_watchdog(void) {
    pthread_t th;
    clock_gettime(CLOCK_MONOTONIC, &ax360rt_boot_start);
    ax360rt_refresh_boot_status();
    if (pthread_create(&th, NULL, ax360rt_watchdog_main, NULL)
        == 0)
        pthread_detach(th);
    else
        fprintf(stderr, "[applex360] boot: watchdog thread "
                        "failed to start (diag only)\n");
}

/* Bounded append-only buffer; always NUL-terminated, truncates
 * instead of overflowing. Safe to use from the signal handler. */
typedef struct {
    char *buf;
    size_t cap;
    size_t len;
} Ax360Buf;

static void ax360rt_buf_init(Ax360Buf *b, char *buf, size_t cap,
                             size_t len) {
    b->buf = buf;
    b->cap = cap;
    b->len = len < cap ? len : (cap ? cap - 1 : 0);
    if (cap) buf[b->len] = '\0';
}
static void ax360rt_buf_puts(Ax360Buf *b, const char *s) {
    if (!s) s = "?";
    while (*s && b->len + 1 < b->cap) b->buf[b->len++] = *s++;
    if (b->cap) b->buf[b->len] = '\0';
}
static void ax360rt_buf_hex(Ax360Buf *b, uint64_t v, int digits) {
    char tmp[17];
    int i;
    for (i = digits - 1; i >= 0; i--) {
        tmp[i] = "0123456789abcdef"[v & 0xF];
        v >>= 4;
    }
    tmp[digits] = '\0';
    ax360rt_buf_puts(b, tmp);
}
static void ax360rt_buf_dec(Ax360Buf *b, unsigned v) {
    char tmp[12];
    int i = (int)sizeof(tmp) - 1;
    tmp[i] = '\0';
    if (v == 0) tmp[--i] = '0';
    while (v) {
        tmp[--i] = (char)('0' + v % 10);
        v /= 10;
    }
    ax360rt_buf_puts(b, tmp + i);
}
static void ax360rt_write_all(int fd, const char *buf, size_t len) {
    while (len) {
        ssize_t n = write(fd, buf, len);
        if (n <= 0) return;
        buf += n;
        len -= (size_t)n;
    }
}

/* Nearest dispatch entry at or below va. 0 when none. */
static int ax360rt_nearest(uint32_t va, uint32_t *sub,
                           uint32_t *offset) {
    size_t lo = 0, hi = ax360rt_dispatch_count;
    if (!ax360rt_dispatch || ax360rt_dispatch_count == 0
        || va < ax360rt_dispatch[0].guestAddr)
        return 0;
    while (lo + 1 < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ax360rt_dispatch[mid].guestAddr <= va) lo = mid;
        else hi = mid;
    }
    *sub = ax360rt_dispatch[lo].guestAddr;
    *offset = va - ax360rt_dispatch[lo].guestAddr;
    return 1;
}
static void ax360rt_buf_nearest(Ax360Buf *b, uint32_t va) {
    uint32_t sub, offset;
    ax360rt_buf_puts(b, "sub_");
    if (!ax360rt_nearest(va, &sub, &offset)) {
        ax360rt_buf_puts(b, "????????");
        return;
    }
    ax360rt_buf_hex(b, sub, 8);
    ax360rt_buf_puts(b, "+0x");
    ax360rt_buf_hex(b, offset, 8);
}

/* Guest VA region name for data-fault diag: nearest=sub_ is
 * meaningless below the image (always ????????), name the
 * memory window instead. */
static const char *ax360rt_region_name(uint32_t va) {
    if (va < 0x40000000u) return "virtual-4k";
    if (va < 0x60000000u) return "heap-arena";
    if (va < 0x70000000u) return "virtual-64k";
    if (va < 0x80000000u) return "system/mmio";
    if (va < 0xA0000000u) return "image";
    if (va < 0xC0000000u) return "phys-cached";
    if (va < 0xE0000000u) return "phys-wc";
    return "phys-4k/system";
}
static void ax360rt_buf_last_indirect(Ax360Buf *b) {
    unsigned pos = __atomic_load_n(&ax360rt_trace_pos,
                                   __ATOMIC_RELAXED);
    uint32_t target;
    ax360rt_buf_puts(b, " lastIndirect=");
    if (pos == 0) {
        ax360rt_buf_puts(b, "none");
        return;
    }
    target = ax360rt_trace[(pos - 1) % AX360RT_TRACE_LEN];
    ax360rt_buf_puts(b, "0x");
    ax360rt_buf_hex(b, target, 8);
    ax360rt_buf_puts(b, " (");
    ax360rt_buf_nearest(b, target);
    ax360rt_buf_puts(b, ")");
}
static const char *ax360rt_signal_name(int sig) {
    switch (sig) {
    case SIGSEGV: return "SIGSEGV";
    case SIGBUS: return "SIGBUS";
    case SIGILL: return "SIGILL";
    case SIGFPE: return "SIGFPE";
    case SIGABRT: return "SIGABRT";
    case SIGTRAP: return "SIGTRAP";
    default: return "SIG?";
    }
}


/* Host PC from signal ucontext (arm64 Darwin/Linux, x86_64
 * host tests). 0 when unavailable. */
static uintptr_t ax360rt_context_pc(void *uctx) {
#if defined(__APPLE__) && defined(__arm64__)
    ucontext_t *uc = (ucontext_t *)uctx;
    return uc && uc->uc_mcontext
        ? (uintptr_t)uc->uc_mcontext->__ss.__pc : 0;
#elif defined(__linux__) && defined(__aarch64__)
    ucontext_t *uc = (ucontext_t *)uctx;
    return uc ? (uintptr_t)uc->uc_mcontext.pc : 0;
#elif defined(__linux__) && defined(__x86_64__)
    ucontext_t *uc = (ucontext_t *)uctx;
    return uc ? (uintptr_t)uc->uc_mcontext.gregs[REG_RIP] : 0;
#else
    (void)uctx;
    return 0;
#endif
}
static void ax360rt_buf_last_hle(Ax360Buf *b) {
    if (ax360rt_last_external[0]) {
        ax360rt_buf_puts(b, " lastExternal=");
        ax360rt_buf_puts(b, ax360rt_last_external);
    }
    if (&applex360_last_hle_path && applex360_last_hle_path[0]) {
        ax360rt_buf_puts(b, " lastHLEPath=");
        ax360rt_buf_puts(b, applex360_last_hle_path);
        if (&applex360_hle_path_count) {
            ax360rt_buf_puts(b, " (#");
            ax360rt_buf_dec(b, applex360_hle_path_count);
            ax360rt_buf_puts(b, ")");
        }
    }
}
/* Map a GuestCode.dylib host PC back to nearest dispatch entry
 * (dispatch sorted by guest addr, so linear scan for max
 * textOffset <= pc-base; 133k entries is trivial in handler). */
static void ax360rt_buf_guest_code(Ax360Buf *b, uintptr_t pc) {
    uint64_t off, best = 0;
    uint32_t sub = 0;
    size_t i;
    int found = 0;
    if (!pc || !ax360rt_dylib_base || pc < ax360rt_dylib_base)
        return;
    off = (uint64_t)(pc - ax360rt_dylib_base);
    if (off > AX360RT_MAX_TEXT_OFFSET) return;
    {
        const uint32_t *insn = (const uint32_t *)pc;
        if (*insn == 0xD4206C20u) { /* data trap, see Arm64Backend */
            ax360rt_buf_puts(b, " guestPC=0x");
            ax360rt_buf_hex(b, insn[1], 8);
            ax360rt_buf_puts(b, " ppcWord=0x");
            ax360rt_buf_hex(b, insn[2], 8);
        }
    }
    for (i = 0; i < ax360rt_dispatch_count; i++) {
        uint64_t t = ax360rt_dispatch[i].textOffset;
        if (t <= off && (!found || t >= best)) {
            best = t; sub = ax360rt_dispatch[i].guestAddr;
            found = 1;
        }
    }
    ax360rt_buf_puts(b, " hostPC=0x");
    ax360rt_buf_hex(b, pc, 16);
    ax360rt_buf_puts(b, " guestCode=");
    if (!found) { ax360rt_buf_puts(b, "sub_????????"); return; }
    ax360rt_buf_puts(b, "sub_");
    ax360rt_buf_hex(b, sub, 8);
    ax360rt_buf_puts(b, "+0x");
    ax360rt_buf_hex(b, off - best, 8);
}

/* Append "SIGSEGV(11) fault=0x.. guestVA=0x.. section=.text
 * nearest=sub_..+0x.. lastIndirect=.." to the summary buffer. */
static void ax360rt_summary_append_signal(Ax360Buf *b, int sig,
                                          const void *fault,
                                          uintptr_t pc, int first) {
    size_t i;
    if (!first) ax360rt_buf_puts(b, "; ");
    ax360rt_buf_puts(b, ax360rt_signal_name(sig));
    ax360rt_buf_puts(b, "(");
    ax360rt_buf_dec(b, (unsigned)sig);
    ax360rt_buf_puts(b, ") fault=0x");
    ax360rt_buf_hex(b, (uint64_t)(uintptr_t)fault, 16);
    if (ax360rt_guest_base && fault
        && (const uint8_t *)fault >= ax360rt_guest_base
        && (const uint8_t *)fault
               < ax360rt_guest_base + AX360RT_GUEST_SPACE) {
        uint32_t va = (uint32_t)((const uint8_t *)fault
                                 - ax360rt_guest_base);
        ax360rt_buf_puts(b, " guestVA=0x");
        ax360rt_buf_hex(b, va, 8);
        for (i = 0; i < ax360rt_section_count; i++) {
            const Ax360Section *s = &ax360rt_sections[i];
            if (va >= s->va && va - s->va < s->span) {
                ax360rt_buf_puts(b, " section=");
                ax360rt_buf_puts(b, s->name);
                break;
            }
        }
        {
            uint32_t sub, offset;
            if (ax360rt_nearest(va, &sub, &offset)
                && offset <= 0x2000000u) {
                ax360rt_buf_puts(b, " nearest=");
                ax360rt_buf_nearest(b, va);
            } else {
                ax360rt_buf_puts(b, " region=");
                ax360rt_buf_puts(b, ax360rt_region_name(va));
            }
        }
    } else {
        ax360rt_buf_puts(b, " guestVA=n/a");
    }
    ax360rt_buf_guest_code(b, pc);
    ax360rt_buf_last_indirect(b);
    ax360rt_buf_last_hle(b);
}

/* Loud stub, normal context, just before abort(): record what
 * was hit so the recovered summary names the stub, not only
 * SIGABRT. Handler appends the signal part and finalizes. */
static void ax360rt_record_loud_stub(const char *detail,
                                     uint32_t addr) {
    int expected = 0;
    Ax360Buf b;
    if (!__atomic_compare_exchange_n(&ax360rt_crash_state, &expected,
                                     3, 0, __ATOMIC_ACQ_REL,
                                     __ATOMIC_RELAXED))
        return; /* first crash already recorded/building */
    ax360rt_buf_init(&b, ax360rt_crash_summary,
                     sizeof(ax360rt_crash_summary), 0);
    ax360rt_buf_puts(&b, detail);
    ax360rt_buf_puts(&b, " nearest=");
    ax360rt_buf_nearest(&b, addr);
    ax360rt_buf_last_indirect(&b);
    ax360rt_crash_summary_len = b.len;
    __atomic_store_n(&ax360rt_crash_state, 1, __ATOMIC_RELEASE);
}

/* Handler context: claim the summary (fresh, or the loud-stub
 * pending one) and finalize it for ax360rt_crash_status(). */
static void ax360rt_finalize_crash_summary(int sig,
                                           const void *fault,
                                           uintptr_t pc) {
    int state = __atomic_load_n(&ax360rt_crash_state,
                                __ATOMIC_ACQUIRE);
    Ax360Buf b;
    if (state == 2 || state == 3) return; /* first crash wins */
    if (!__atomic_compare_exchange_n(&ax360rt_crash_state, &state,
                                     3, 0, __ATOMIC_ACQ_REL,
                                     __ATOMIC_RELAXED))
        return;
    ax360rt_buf_init(&b, ax360rt_crash_summary,
                     sizeof(ax360rt_crash_summary),
                     state == 1 ? ax360rt_crash_summary_len : 0);
    ax360rt_summary_append_signal(&b, sig, fault, pc,
                                  state == 0);
    ax360rt_crash_summary_len = b.len;
    __atomic_store_n(&ax360rt_crash_state, 2, __ATOMIC_RELEASE);
}

/* Full dump, same lines the old stderr-only handler printed. */
static size_t ax360rt_build_diag_dump(char *out, size_t cap,
                                      int sig, const void *fault,
                                      uintptr_t pc) {
    Ax360Buf b;
    size_t i;
    unsigned shown, start, pos;
    ax360rt_buf_init(&b, out, cap, 0);
    ax360rt_buf_puts(&b, "\n[applex360] crash diag: signal=");
    ax360rt_buf_hex(&b, (uint64_t)sig, 2);
    ax360rt_buf_puts(&b, " fault=0x");
    ax360rt_buf_hex(&b, (uint64_t)(uintptr_t)fault, 16);
    ax360rt_buf_puts(&b, " guest_base=0x");
    ax360rt_buf_hex(&b, (uint64_t)(uintptr_t)ax360rt_guest_base, 16);
    ax360rt_buf_puts(&b, " image_base=0x");
    ax360rt_buf_hex(&b, ax360rt_image_base, 8);
    ax360rt_buf_puts(&b, " entry=0x");
    ax360rt_buf_hex(&b, ax360rt_entry, 8);
    ax360rt_buf_guest_code(&b, pc);
    ax360rt_buf_puts(&b, "\n");
    if (ax360rt_guest_base && fault
        && (const uint8_t *)fault >= ax360rt_guest_base
        && (const uint8_t *)fault
               < ax360rt_guest_base + AX360RT_GUEST_SPACE) {
        uint32_t va = (uint32_t)((const uint8_t *)fault
                                 - ax360rt_guest_base);
        ax360rt_buf_puts(&b, "[applex360] guest VA=0x");
        ax360rt_buf_hex(&b, va, 8);
        ax360rt_buf_puts(&b, " nearest ");
        ax360rt_buf_nearest(&b, va);
        {
            uint32_t sub, offset;
            if (!ax360rt_nearest(va, &sub, &offset))
                ax360rt_buf_puts(&b, " (no dispatch entry <= va)");
        }
        ax360rt_buf_puts(&b, "\n");
        for (i = 0; i < ax360rt_section_count; i++) {
            const Ax360Section *s = &ax360rt_sections[i];
            if (va >= s->va && va - s->va < s->span) {
                ax360rt_buf_puts(&b, "[applex360] section ");
                ax360rt_buf_puts(&b, s->name);
                ax360rt_buf_puts(&b, " va=0x");
                ax360rt_buf_hex(&b, s->va, 8);
                ax360rt_buf_puts(&b, " offset=0x");
                ax360rt_buf_hex(&b, va - s->va, 8);
                ax360rt_buf_puts(&b, "\n");
                break;
            }
        }
        if (i == ax360rt_section_count)
            ax360rt_buf_puts(&b, "[applex360] guest VA outside all "
                                 "image sections "
                                 "(uncommitted/MMIO?)\n");
    } else if (fault) {
        ax360rt_buf_puts(&b, "[applex360] fault outside guest "
                             "address space (host bug?)\n");
    }
    pos = __atomic_load_n(&ax360rt_trace_pos, __ATOMIC_RELAXED);
    shown = pos < 16 ? pos : 16;
    start = pos - shown;
    ax360rt_buf_puts(&b, "[applex360] indirect-call trace "
                         "(oldest..newest):\n");
    for (i = 0; i < shown; i++) {
        uint32_t t = ax360rt_trace[(start + i) % AX360RT_TRACE_LEN];
        ax360rt_buf_puts(&b, "  -> 0x");
        ax360rt_buf_hex(&b, t, 8);
        ax360rt_buf_puts(&b, " ");
        ax360rt_buf_nearest(&b, t);
        ax360rt_buf_puts(&b, "\n");
    }
    if (shown == 0) ax360rt_buf_puts(&b, "  (none recorded)\n");
    return b.len;
}

/* Cache $APPLEX360_CRASH_LOG in normal context so the handler
 * does not need getenv (not async-signal-safe). Called at
 * handler install and at every boot attempt. */
static void ax360rt_refresh_crash_log_path(void) {
    const char *path = getenv("APPLEX360_CRASH_LOG");
    size_t i = 0;
    if (!path) path = "";
    while (path[i] && i + 1 < sizeof(ax360rt_crash_log_path)) {
        ax360rt_crash_log_path[i] = path[i];
        i++;
    }
    ax360rt_crash_log_path[i] = '\0';
}

/* Append summary + dump to the crash log, if configured. */
static void ax360rt_append_crash_log(const char *dump,
                                     size_t dump_len) {
    const char *path = ax360rt_crash_log_path;
    char payload[sizeof(ax360rt_crash_summary) + 4096 + 64];
    Ax360Buf b;
    int fd;
    if (!path[0]) path = getenv("APPLEX360_CRASH_LOG");
    if (!path || !path[0]) return;
    ax360rt_buf_init(&b, payload, sizeof(payload), 0);
    if (__atomic_load_n(&ax360rt_crash_state, __ATOMIC_ACQUIRE) == 2) {
        ax360rt_buf_puts(&b, "[applex360] crash summary: ");
        ax360rt_buf_puts(&b, ax360rt_crash_summary);
        ax360rt_buf_puts(&b, "\n");
    }
    if (dump_len > sizeof(payload) - b.len - 1)
        dump_len = sizeof(payload) - b.len - 1;
    memcpy(payload + b.len, dump, dump_len);
    b.len += dump_len;
    payload[b.len] = '\0';
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    ax360rt_write_all(fd, payload, b.len);
    close(fd);
}

static void ax360rt_crash_handler(int sig, siginfo_t *info,
                                  void *uctx) {
    char dump[4096];
    size_t dump_len;
    const void *fault = info ? info->si_addr : NULL;
    uintptr_t pc = ax360rt_context_pc(uctx);
    Ax360Recovery *rec;
    /* BRK: si_addr is the trapping instruction on Darwin. */
    if (!pc && sig == SIGTRAP && fault)
        pc = (uintptr_t)fault;
    if (ax360rt_in_handler) {
        /* Fault inside the handler itself: die honestly rather
         * than loop or longjmp on half-built state. */
        signal(sig, SIG_DFL);
        raise(sig);
        _exit(128 + sig);
    }
    ax360rt_in_handler = 1;
    ax360rt_finalize_crash_summary(sig, fault, pc);
    dump_len = ax360rt_build_diag_dump(dump, sizeof(dump), sig,
                                       fault, pc);
    if (!ax360rt_in_diag)
        ax360rt_write_all(STDERR_FILENO, dump, dump_len);
    if (ax360rt_stderr_in_log && ax360rt_log_fd != -2) {
        /* fd 2 IS the crash log: one summary line, no duplicate
         * dump appended through a second open. */
        if (__atomic_load_n(&ax360rt_crash_state,
                            __ATOMIC_ACQUIRE) == 2) {
            ax360rt_write_all(STDERR_FILENO,
                              "[applex360] crash summary: ", 27);
            ax360rt_write_all(STDERR_FILENO,
                              ax360rt_crash_summary,
                              ax360rt_crash_summary_len);
            ax360rt_write_all(STDERR_FILENO, "\n", 1);
        }
        if (ax360rt_in_diag)
            ax360rt_write_all(STDERR_FILENO, dump, dump_len);
    } else {
        ax360rt_append_crash_log(dump, dump_len);
    }
    rec = ax360rt_recovery_tls;
    ax360rt_in_diag = 0;
    ax360rt_in_handler = 0;
    if (rec && rec->armed) {
        rec->armed = 0;
        siglongjmp(rec->env, 1);
    }
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}

static void ax360rt_install_crash_diag(void) {
    static int installed;
    struct sigaction sa;
    /* SIGTRAP: guest BRK #0x360 (padding/data executed, hook
     * veneer null) — beta-82 ips EXC_BREAKPOINT brk 864 killed
     * the app because this was missing. */
    int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT,
                   SIGTRAP };
    size_t i;
    ax360rt_refresh_crash_log_path();
    if (installed) return;
    installed = 1;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = ax360rt_crash_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
        sigaction(sigs[i], &sa, NULL);
}

void ax360rt_diag_dump(const char *why) {
    char dump[4096];
    size_t dump_len;
    Ax360Buf b;
    char header[256];
    ax360rt_buf_init(&b, header, sizeof(header), 0);
    ax360rt_buf_puts(&b, "[applex360] diag dump: ");
    ax360rt_buf_puts(&b, why ? why : "?");
    ax360rt_write_all(STDERR_FILENO, header, b.len);
    dump_len = ax360rt_build_diag_dump(dump, sizeof(dump), 0,
                                       NULL, 0);
    ax360rt_write_all(STDERR_FILENO, dump, dump_len);
}

static void ax360rt_fatal(const char *what, uint32_t addr) {
    char detail[320];
    snprintf(detail, sizeof(detail), "loud stub: %s addr=0x%08x",
             what, addr);
    fprintf(stderr, "[applex360] FATAL: %s addr=0x%08x\n", what,
            addr);
    fflush(stderr);
    ax360rt_refresh_crash_log_path();
    ax360rt_record_loud_stub(detail, addr);
    ax360rt_diag_dump(what);
    ax360rt_in_diag = 1; /* handler: log + recover, no re-dump */
    abort();
}

/* Indirect-dispatch failure: same loud fatal as ax360rt_fatal, but
 * the log line and the recorded crash detail carry the dispatch
 * context needed to tell version skew / a truncated range table
 * from a genuinely missing body: the target, the nearest row at
 * or below it (start + its endGuestAddr; 0/0 when no row is at or
 * below the target), whether an exact row exists, and both format
 * versions. Diagnostics only — the nearest row is NEVER executed
 * as a guess. */
static void ax360rt_fatal_indirect(uint32_t target) {
    char detail[640];
    uint32_t nearest_start = 0, nearest_end = 0;
    int row_found = 0;
    if (ax360rt_dispatch && ax360rt_dispatch_count
        && target >= ax360rt_dispatch[0].guestAddr) {
        size_t lo = 0, hi = ax360rt_dispatch_count;
        while (lo + 1 < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (ax360rt_dispatch[mid].guestAddr <= target) lo = mid;
            else hi = mid;
        }
        nearest_start = ax360rt_dispatch[lo].guestAddr;
        nearest_end = ax360rt_dispatch[lo].endGuestAddr;
        row_found = nearest_start == target;
    }
    snprintf(detail, sizeof(detail),
             "loud stub: indirect call to untranslated target "
             "addr=0x%08x target_guest_va=0x%08x "
             "nearest_body_start=0x%08x "
             "nearest_body_end=0x%08x dispatch_row_found=%d "
             "runtime_format_version=%u dylib_format_version=%u "
             "dispatch_row_count=%u range_bodies=%u "
             "max_body=0x%08x",
             target, target, nearest_start, nearest_end, row_found,
             AX360RT_TITLE_VERSION, ax360rt_dylib_format_version,
             ax360rt_dispatch_count, ax360rt_range_body_count,
             ax360rt_max_body_size);
    fprintf(stderr, "[applex360] FATAL: %s\n", detail);
    fflush(stderr);
    ax360rt_refresh_crash_log_path();
    ax360rt_record_loud_stub(detail, target);
    ax360rt_diag_dump("indirect call to untranslated target");
    ax360rt_in_diag = 1; /* handler: log + recover, no re-dump */
    abort();
}

/* ---- dispatch / imports lookup ------------------------------------ */
static AppleX360NativeSub ax360rt_dispatch_lookup(uint32_t target) {
    size_t lo = 0, hi = ax360rt_dispatch_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint32_t addr = ax360rt_dispatch[mid].guestAddr;
        if (addr == target)
            return (AppleX360NativeSub)(ax360rt_dylib_base
                   + (uintptr_t)ax360rt_dispatch[mid].textOffset);
        if (addr < target) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static const Ax360Import *ax360rt_import_lookup(uint32_t thunk) {
    size_t lo = 0, hi = ax360rt_import_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ax360rt_imports[mid].thunk == thunk)
            return &ax360rt_imports[mid];
        if (ax360rt_imports[mid].thunk < thunk) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static int ax360rt_weak_stubs(void) {
    const char *v = getenv("APPLEX360_WEAK_STUBS");
    return v && v[0] == '1' && v[1] == '\0';
}

/* ---- runtime hooks ------------------------------------------------- */
void ax360rt_call_indirect(PPCContext *ctx, uint8_t *base,
                           uint32_t target) {
    AppleX360NativeSub fn;
    unsigned long long n = __atomic_fetch_add(
        &ax360rt_indirect_count, 1, __ATOMIC_RELAXED) + 1;
    ax360rt_trace_push(target);
    if (n <= 16)
        fprintf(stderr, "[applex360] indirect #%llu -> "
                        "0x%08x\n", n, target);
    /* A same-target indirect poll loop must not starve the
     * thread it is waiting on (beta-88 hot hang). Yielding is
     * always semantically safe. */
    if ((n & 8191) == 0) sched_yield();
    /* Imports first: a thunk inside a .pdata range also has a
     * dispatch entry, which would loop back into the thunk. */
    if (ax360rt_import_lookup(target)) {
        ax360rt_external(ctx, base, target);
        return;
    }
    fn = ax360rt_dispatch_lookup(target);
    if (fn) {
        fn(ctx, base, target);
        return;
    }
    /* Range dispatch (beta-99): a computed/runtime-built
     * function pointer can land inside a translated body
     * (base+0x1c alternate entry) without ever being a static
     * discovery candidate, so it has no exact dispatch row.
     * Bodies dispatch on x2 via a jump table covering every
     * aligned pc in [guestAddr, endGuestAddr]; route the miss
     * to the smallest containing body. Anything else stays a
     * loud fatal -- never a nearest-entry guess. */
    if ((target & 3) == 0 && ax360rt_dispatch_count) {
        size_t lo = 0, hi = ax360rt_dispatch_count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (ax360rt_dispatch[mid].guestAddr <= target)
                lo = mid + 1;
            else
                hi = mid;
        }
        /* Walk back over entries that could contain target;
         * bounded so a pathological table cannot spin here.
         * Bodies are <= 64KiB clusters / .pdata ranges, but a
         * large .pdata body can span many wrapper rows. */
        size_t best = (size_t)-1;
        uint32_t best_size = 0xFFFFFFFFu;
        size_t i = lo;
        while (i > 0) {
            const AppleX360DispatchEntry *e =
                &ax360rt_dispatch[--i];
            /* No earlier body can reach target once starts are
             * more than the largest body size below it. */
            if (target - e->guestAddr > ax360rt_max_body_size)
                break;
            if (e->endGuestAddr > e->guestAddr
                && target <= e->endGuestAddr
                && e->endGuestAddr - e->guestAddr < best_size) {
                best = i;
                best_size = e->endGuestAddr - e->guestAddr;
            }
        }
        if (best != (size_t)-1) {
            fn = (AppleX360NativeSub)(ax360rt_dylib_base
                 + (uintptr_t)ax360rt_dispatch[best].textOffset);
            fn(ctx, base, target);
            return;
        }
    }
    ax360rt_fatal_indirect(target);
}

void ax360rt_trap(PPCContext *ctx, uint8_t *base, uint32_t pc,
                  uint32_t word) {
    unsigned n = (unsigned)__atomic_fetch_add(
        &ax360rt_trap_count, 1, __ATOMIC_RELAXED);
    (void)ctx; (void)base;
    /* Guest trap handler is not modelled: log and continue, never
     * silently dropped. Rate-limited so a trap loop stays readable. */
    if (n < 64 || (n % 1024) == 0)
        fprintf(stderr, "[applex360] trap pc=0x%08x word=0x%08x "
                        "(#%u, logged, continuing)\n", pc, word, n + 1);
}

void ax360rt_external(PPCContext *ctx, uint8_t *base,
                      uint32_t guestAddr) {
    const Ax360Import *imp = ax360rt_import_lookup(guestAddr);
    unsigned long long n = __atomic_fetch_add(
        &ax360rt_external_count, 1, __ATOMIC_RELAXED) + 1;
    if ((n & 8191) == 0) sched_yield(); /* poll-loop fairness */
    if (imp && imp->is_function && imp->impl) {
        if (guestAddr != ax360rt_last_external_addr) {
            unsigned i, seen;
            ax360rt_last_external_addr = guestAddr;
            snprintf(ax360rt_last_external,
                     sizeof(ax360rt_last_external),
                     "%s:%s#%u@0x%08x", imp->library,
                     imp->name[0] ? imp->name : "?",
                     imp->ordinal, guestAddr);
            /* First call of each distinct import is boot
             * evidence; repeats are counted, not logged. */
            seen = __atomic_load_n(&ax360rt_seen_external_count,
                                   __ATOMIC_RELAXED);
            for (i = 0; i < seen && i < 256; i++)
                if (ax360rt_seen_external[i] == guestAddr) break;
            if (i == seen && seen < 256) {
                ax360rt_seen_external[seen] = guestAddr;
                __atomic_store_n(&ax360rt_seen_external_count,
                                 seen + 1, __ATOMIC_RELAXED);
                fprintf(stderr, "[applex360] external #%llu "
                                "first %s\n", n,
                        ax360rt_last_external);
            }
        }
        imp->impl(ctx, base);
        return;
    }
    if (ax360rt_weak_stubs()) {
        static uint32_t warned[64];
        static unsigned warned_count;
        unsigned i;
        for (i = 0; i < warned_count && i < 64; i++)
            if (warned[i] == guestAddr) break;
        if (i == warned_count && warned_count < 64) {
            warned[warned_count++] = guestAddr;
            fprintf(stderr, "[applex360] WEAK STUB (bring-up only, "
                            "APPLEX360_WEAK_STUBS=1): %s ordinal %u "
                            "name=%s thunk=0x%08x returning 0\n",
                    imp ? imp->library : "?", imp ? imp->ordinal : 0,
                    imp && imp->name[0] ? imp->name : "?",
                    guestAddr);
        }
        ctx->r[3] = 0;
        return;
    }
    {
        char detail[384];
        if (!imp)
            snprintf(detail, sizeof(detail),
                     "loud HLE stub: external sub_%08x is not in "
                     "imports.bin — unresolved target, not "
                     "implemented", guestAddr);
        else if (!imp->is_function)
            snprintf(detail, sizeof(detail),
                     "loud HLE stub: %s ordinal %u name=%s "
                     "thunk=0x%08x is a VARIABLE import called "
                     "as a function",
                     imp->library, imp->ordinal,
                     imp->name[0] ? imp->name : "?", guestAddr);
        else
            snprintf(detail, sizeof(detail),
                     "loud HLE stub: %s ordinal %u name=%s "
                     "thunk=0x%08x — not implemented yet",
                     imp->library, imp->ordinal,
                     imp->name[0] ? imp->name : "?", guestAddr);
        fprintf(stderr, "[applex360] %s\n", detail);
        fflush(stderr);
        ax360rt_refresh_crash_log_path();
        ax360rt_record_loud_stub(detail, guestAddr);
    }
    ax360rt_diag_dump("unresolved HLE external");
    ax360rt_in_diag = 1; /* handler: log + recover, no re-dump */
    abort();
}

/* ---- PE parse / load ----------------------------------------------
 * Little-endian PE32 headers (same fields PeInfo.swift reads):
 * e_lfanew @0x3C, COFF at pe+4, optional header at pe+24,
 * entryRVA @opt+16, imageBase @opt+28, sizeOfHeaders @opt+60,
 * 40-byte section records after the optional header. */
static uint16_t ax360rt_le16(const uint8_t *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}
static uint32_t ax360rt_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

typedef struct {
    uint32_t image_base;
    uint32_t entry;
    uint32_t size_of_headers;
} Ax360PeInfo;

static int ax360rt_parse_pe(const uint8_t *image, size_t size,
                            Ax360PeInfo *out) {
    size_t pe, opt, i;
    uint16_t count, opt_size;
    if (size < 0x40) return -1;
    pe = ax360rt_le32(image + 0x3C);
    if (pe + 24 > size || memcmp(image + pe, "PE\0\0", 4) != 0)
        return -1;
    count = ax360rt_le16(image + pe + 6);
    opt_size = ax360rt_le16(image + pe + 20);
    opt = pe + 24;
    if (count == 0 || count > AX360RT_MAX_SECTIONS) return -1;
    if (opt + opt_size + (size_t)count * 40 > size) return -1;
    if (opt_size < 64 || ax360rt_le16(image + opt) != 0x10B)
        return -1; /* PE32 only, like PeInfo.swift's field offsets */
    out->entry = ax360rt_le32(image + opt + 16);
    out->image_base = ax360rt_le32(image + opt + 28);
    out->size_of_headers = ax360rt_le32(image + opt + 60);
    out->entry += out->image_base;
    ax360rt_section_count = count;
    for (i = 0; i < count; i++) {
        const uint8_t *s = image + opt + opt_size + i * 40;
        Ax360Section *d = &ax360rt_sections[i];
        uint32_t vsize = ax360rt_le32(s + 8);
        memcpy(d->name, s, 8);
        d->name[8] = '\0';
        d->va = out->image_base + ax360rt_le32(s + 12);
        d->raw_size = ax360rt_le32(s + 16);
        /* Flat XEX image: bytes sit at the RVA, not at the
         * header's file-layout raw pointer. */
        d->raw_offset = ax360rt_le32(s + 12);
        d->span = vsize > d->raw_size ? vsize : d->raw_size;
        if (d->span && (uint64_t)d->va + d->span > 0x100000000ull)
            return -1;
        /* basefile.pe is the XEX-loaded flat image, not a
         * file-layout PE: Deadpool's .reloc section starts inside
         * the 24,477,696-byte image but its declared raw size runs
         * well past EOF (relocations are not part of the loaded
         * image tail). Rejecting that made boot fail -5 before any
         * guest code ran. Copy the raw prefix that is present and
         * leave the rest of the committed span zero, exactly like
         * a virtual-size/BSS tail. A section whose raw data starts
         * entirely past EOF is still malformed and fails loudly. */
        if (d->raw_size && d->raw_offset > size) return -1;
        d->copy_size = d->raw_size;
        if ((uint64_t)d->raw_offset + d->copy_size > size)
            d->copy_size = (uint32_t)(size - d->raw_offset);
    }
    return 0;
}

static int ax360rt_commit(uint8_t *base, uint32_t va, uint32_t size) {
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t start, end;
    if (page <= 0) page = 4096;
    start = (uintptr_t)(base + va) & ~((uintptr_t)page - 1);
    end = (uintptr_t)(base + va + size + page - 1)
          & ~((uintptr_t)page - 1);
    return mprotect((void *)start, end - start,
                    PROT_READ | PROT_WRITE);
}

/* Commit + copy each section in guest (big-endian) byte order;
 * virtual tail beyond raw size stays zero (BSS). Headers committed
 * at imageBase too so guest header reads don't fault. */
static int ax360rt_load_image(uint8_t *base, const uint8_t *image,
                              size_t size, const Ax360PeInfo *pe) {
    size_t i;
    if (pe->size_of_headers && pe->size_of_headers <= size
        && pe->size_of_headers <= 0x100000u) {
        if (ax360rt_commit(base, pe->image_base,
                           pe->size_of_headers) != 0)
            return -1;
        memcpy(base + pe->image_base, image, pe->size_of_headers);
    }
    for (i = 0; i < ax360rt_section_count; i++) {
        const Ax360Section *s = &ax360rt_sections[i];
        if (s->span == 0) continue;
        if (ax360rt_commit(base, s->va, s->span) != 0) return -1;
        if (s->copy_size)
            memcpy(base + s->va, image + s->raw_offset,
                   s->copy_size);
        if (s->copy_size < s->raw_size)
            fprintf(stderr, "[applex360] boot: section %s raw data "
                            "truncated in flat image: copied %u of "
                            "%u bytes, tail zero-filled\n",
                    s->name, s->copy_size, s->raw_size);
    }
    return 0;
}

static int ax360rt_va_in_sections(uint32_t va, uint32_t size) {
    size_t i;
    for (i = 0; i < ax360rt_section_count; i++) {
        const Ax360Section *s = &ax360rt_sections[i];
        if (va >= s->va && va - s->va <= s->span
            && size <= s->span - (va - s->va))
            return 1;
    }
    return 0;
}

/* ---- imports.bin ---------------------------------------------------
 * Format (guest/README.md is the spec; writer helper in
 * tools/sync_guest_runtime.py): little-endian, 32-byte header
 * {char magic[4]="AXIM", u32 version=1, u32 count, u32 entrySize=32,
 *  u32 stringTableOffset, u32 stringTableSize, u32 reserved,
 *  u32 reserved}, then count 32-byte entries sorted by thunkAddress
 * {u32 thunkAddress, u32 ordinal, u32 flags (bit0 isFunction),
 *  u32 libraryOffset, u32 libraryLength, u32 nameOffset,
 *  u32 nameLength, u32 valueAddress}, then a NUL-terminated string
 * table (offsets relative to its start, lengths exclude the NUL;
 * nameLength 0 = unknown name). */
static char *ax360rt_dup_string(const uint8_t *table, uint32_t table_size,
                                uint32_t offset, uint32_t length) {
    char *out;
    uint32_t i;
    if (offset > table_size || length > table_size - offset)
        return NULL;
    if (offset + length >= table_size
        || table[offset + length] != '\0')
        return NULL;
    for (i = 0; i < length; i++) {
        uint8_t c = table[offset + i];
        if (c < 0x20 || c > 0x7E) return NULL;
    }
    out = (char *)malloc(length + 1);
    if (!out) return NULL;
    memcpy(out, table + offset, length);
    out[length] = '\0';
    return out;
}

static int ax360rt_parse_imports(const char *path) {
    FILE *f;
    long file_size;
    uint8_t *data = NULL;
    uint32_t count, entry_size, str_off, str_size, i;
    int rc = -1;
    f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0 || (file_size = ftell(f)) < 32
        || file_size > (long)AX360RT_MAX_IMPORTS_BYTES
        || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
    data = (uint8_t *)malloc((size_t)file_size);
    if (!data || fread(data, 1, (size_t)file_size, f)
                     != (size_t)file_size) {
        fclose(f);
        free(data);
        return -1;
    }
    fclose(f);
    if (memcmp(data, "AXIM", 4) != 0 || ax360rt_le32(data + 4) != 1)
        goto done;
    count = ax360rt_le32(data + 8);
    entry_size = ax360rt_le32(data + 12);
    str_off = ax360rt_le32(data + 16);
    str_size = ax360rt_le32(data + 20);
    if (count > AX360RT_MAX_IMPORTS || entry_size != 32) goto done;
    if ((uint64_t)32 + (uint64_t)count * 32 > (uint64_t)file_size)
        goto done;
    if (str_off < 32 + count * 32u || str_off > (uint32_t)file_size
        || str_size > (uint32_t)file_size - str_off)
        goto done;
    ax360rt_imports = (Ax360Import *)calloc(
        count ? count : 1, sizeof(Ax360Import));
    if (!ax360rt_imports) goto done;
    ax360rt_import_count = count;
    for (i = 0; i < count; i++) {
        const uint8_t *e = data + 32 + (size_t)i * 32;
        Ax360Import *imp = &ax360rt_imports[i];
        uint32_t flags = ax360rt_le32(e + 8);
        imp->thunk = ax360rt_le32(e);
        imp->value = ax360rt_le32(e + 28);
        imp->ordinal = ax360rt_le32(e + 4);
        imp->is_function = (flags & 1u) != 0;
        if (imp->thunk == 0 || (flags & ~1u) != 0) goto done;
        if (i && imp->thunk <= ax360rt_imports[i - 1].thunk)
            goto done; /* must be strictly sorted, no duplicates */
        imp->library = ax360rt_dup_string(
            data + str_off, str_size,
            ax360rt_le32(e + 12), ax360rt_le32(e + 16));
        imp->name = ax360rt_dup_string(
            data + str_off, str_size,
            ax360rt_le32(e + 20), ax360rt_le32(e + 24));
        if (!imp->library || !imp->library[0] || !imp->name)
            goto done;
        imp->impl = (imp->is_function && imp->name[0])
            ? ax360rt_hle_lookup(imp->name) : NULL;
    }
    rc = 0;
done:
    free(data);
    if (rc != 0 && ax360rt_imports) {
        for (i = 0; i < ax360rt_import_count; i++) {
            free(ax360rt_imports[i].library);
            free(ax360rt_imports[i].name);
        }
        free(ax360rt_imports);
        ax360rt_imports = NULL;
        ax360rt_import_count = 0;
    }
    return rc;
}

/* ---- boot ---------------------------------------------------------- */
int ax360rt_boot(const uint8_t *image, size_t size,
                 const char *dylibPath, const char *importsPath) {
    void *handle;
    const AppleX360TitleInfo *info;
    AppleX360SetHooksFn set_hooks;
    Ax360PeInfo pe;
    Dl_info dl;
    PPCContext *ctx;
    size_t i, fn_imports = 0, var_imports = 0, resolved = 0;
    static const AppleX360RuntimeHooks hooks = {
        ax360rt_call_indirect, ax360rt_trap, ax360rt_external
    };

    if (!image || size == 0 || !dylibPath || !dylibPath[0]
        || !importsPath || !importsPath[0])
        return ax360rt_fail(AX360RT_ERR_ARGS,
                            "boot arguments missing (image/dylib/"
                            "imports path)");
    if (__atomic_exchange_n(&ax360rt_boot_state, 1,
                            __ATOMIC_ACQ_REL) != 0)
        return ax360rt_fail(AX360RT_ERR_ALREADY,
                            "guest boot already ran or is running");
    ax360rt_error[0] = '\0';
    ax360rt_install_crash_diag();
    ax360rt_open_boot_log();
    fprintf(stderr, "[applex360] boot: runtime up, dylib=%s "
                    "imports=%s image=%zu bytes\n",
            dylibPath, importsPath, size);
    if (ax360rt_weak_stubs())
        fprintf(stderr, "[applex360] boot: WARNING "
                        "APPLEX360_WEAK_STUBS=1 — unresolved HLE "
                        "externals log + return 0 (bring-up only, "
                        "NOT a playable claim)\n");

    if (access(dylibPath, F_OK) != 0) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_NO_DYLIB,
                            "runtime-no-code: %s absent — on-device "
                            "linker has not packaged GuestCode.dylib",
                            dylibPath);
    }
    dlerror();
    handle = dlopen(dylibPath, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char *err = dlerror();
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_DLOPEN,
                            "dlopen GuestCode.dylib failed: %s",
                            err ? err : "(no dlerror)");
    }
    info = (const AppleX360TitleInfo *)dlsym(handle,
                                             "applex360_title_info");
    ax360rt_dispatch = (const AppleX360DispatchEntry *)dlsym(
        handle, "applex360_dispatch_table");
    set_hooks = (AppleX360SetHooksFn)dlsym(
        handle, "applex360_set_runtime_hooks");
    if (!info || !ax360rt_dispatch || !set_hooks) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_TITLE_INFO,
                            "GuestCode.dylib missing exports "
                            "(title_info=%p dispatch=%p set_hooks=%p)",
                            (void *)info, (void *)ax360rt_dispatch,
                            (void *)set_hooks);
    }
    if (dladdr((void *)ax360rt_dispatch, &dl) == 0 || !dl.dli_fbase) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_TITLE_INFO,
                            "dladdr on dispatch table failed — "
                            "cannot resolve textOffsets");
    }
    ax360rt_dylib_base = (uintptr_t)dl.dli_fbase;
    /* Record before validation so a version-skew rejection (and
     * any later diag) names the dylib's declared format. */
    ax360rt_dylib_format_version = info->version;

    if (ax360rt_parse_pe(image, size, &pe) != 0) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_IMAGE,
                            "basefile.pe PE parse failed "
                            "(%zu bytes)", size);
    }
    ax360rt_image_base = pe.image_base;
    ax360rt_entry = pe.entry;

    if (info->magic != AX360RT_TITLE_MAGIC
        || info->version != AX360RT_TITLE_VERSION
        || info->dispatchCount == 0
        || info->imageBase != pe.image_base
        || info->entry != pe.entry) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(
            AX360RT_ERR_TITLE_INFO,
            "bad title info: magic=0x%08x version=%u "
            "runtime_format_version=%u dylib_format_version=%u "
            "entry=0x%08x "
            "(PE 0x%08x) imageBase=0x%08x (PE 0x%08x) dispatch=%u",
            info->magic, info->version, AX360RT_TITLE_VERSION,
            ax360rt_dylib_format_version, info->entry, pe.entry,
            info->imageBase, pe.image_base, info->dispatchCount);
    }
    ax360rt_dispatch_count = info->dispatchCount;
    for (i = 0; i < ax360rt_dispatch_count; i++) {
        const AppleX360DispatchEntry *e = &ax360rt_dispatch[i];
        if (e->textOffset == 0
            || e->textOffset > AX360RT_MAX_TEXT_OFFSET
            || (e->endGuestAddr
                && (e->endGuestAddr <= e->guestAddr
                    || (e->endGuestAddr & 3)))
            || (i && e->guestAddr
                         <= ax360rt_dispatch[i - 1].guestAddr)) {
            __atomic_store_n(&ax360rt_boot_state, 0,
                             __ATOMIC_RELEASE);
            return ax360rt_fail(AX360RT_ERR_TITLE_INFO,
                                "dispatch table not strictly "
                                "sorted / bad textOffset at %zu "
                                "(guest=0x%08x offset=0x%llx)",
                                i, e->guestAddr,
                                (unsigned long long)e->textOffset);
        }
    }
    ax360rt_max_body_size = 0;
    ax360rt_range_body_count = 0;
    for (i = 0; i < ax360rt_dispatch_count; i++) {
        const AppleX360DispatchEntry *e = &ax360rt_dispatch[i];
        if (e->endGuestAddr > e->guestAddr) {
            ax360rt_range_body_count++;
            if (e->endGuestAddr - e->guestAddr
                    > ax360rt_max_body_size)
                ax360rt_max_body_size =
                    e->endGuestAddr - e->guestAddr;
        }
    }
    if (!ax360rt_dispatch_lookup(pe.entry)) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_TITLE_INFO,
                            "entry 0x%08x not in dispatch table",
                            pe.entry);
    }
    fprintf(stderr, "[applex360] boot: title ok entry=0x%08x "
                    "imageBase=0x%08x dispatch=%u externals=%u "
                    "sections=%zu runtime_format_version=%u "
                    "dylib_format_version=%u "
                    "dispatch_row_count=%u range_bodies=%u "
                    "max_body=0x%08x\n",
            info->entry, info->imageBase, info->dispatchCount,
            info->externalCount, ax360rt_section_count,
            AX360RT_TITLE_VERSION, ax360rt_dylib_format_version,
            ax360rt_dispatch_count, ax360rt_range_body_count,
            ax360rt_max_body_size);

    if (ax360rt_parse_imports(importsPath) != 0) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_IMPORTS,
                            "imports.bin missing or malformed: %s",
                            importsPath);
    }
    for (i = 0; i < ax360rt_import_count; i++) {
        if (ax360rt_imports[i].is_function) {
            fn_imports++;
            if (ax360rt_imports[i].impl) resolved++;
        } else {
            var_imports++;
        }
    }
    fprintf(stderr, "[applex360] boot: imports=%zu (function=%zu "
                    "resolved=%zu loud=%zu, variable=%zu) "
                    "hleRegistry=%zu\n",
            ax360rt_import_count, fn_imports, resolved,
            fn_imports - resolved, var_imports,
            ax360rt_hle_registry_count());

    set_hooks(&hooks);
    fprintf(stderr, "[applex360] boot: runtime hooks set\n");

    /* From here on failure leaves the reservation behind: no retry. */
    ax360rt_guest_base = (uint8_t *)mmap(
        NULL, AX360RT_GUEST_SPACE, PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ax360rt_guest_base == MAP_FAILED) {
        ax360rt_guest_base = NULL;
        return ax360rt_fail(AX360RT_ERR_RESERVE,
                            "4 GiB guest reservation failed: %s "
                            "(entitlements stripped by signer?)",
                            strerror(errno));
    }
    fprintf(stderr, "[applex360] boot: guest space reserved at %p\n",
            (void *)ax360rt_guest_base);
    if (ax360rt_load_image(ax360rt_guest_base, image, size, &pe) != 0)
        return ax360rt_fail(AX360RT_ERR_IMAGE,
                            "PE section commit/load failed: %s",
                            strerror(errno));
    fprintf(stderr, "[applex360] boot: image loaded (%zu sections)\n",
            ax360rt_section_count);

    ctx = (PPCContext *)calloc(1, sizeof(PPCContext));
    if (!ctx)
        return ax360rt_fail(AX360RT_ERR_RESERVE,
                            "PPCContext allocation failed");
    ax360rt_hle_init(ctx, ax360rt_guest_base);
    /* Beta-94 (PR #1, merged c4bdb7d): r13 must point at a complete
     * KPCR/KTHREAD/TLS block before any guest code runs — a zeroed
     * PCR was the beta-93 null+0x14C crash. */
    if (!ctx->r[1] || !ctx->r[13])
        return ax360rt_fail(AX360RT_ERR_RESERVE,
                            "HLE init left r1=0x%08llx r13=0x%08llx "
                            "(stack/PCR allocation failed) — "
                            "refusing to dispatch guest entry "
                            "without a complete KPCR/KTHREAD",
                            (unsigned long long)ctx->r[1],
                            (unsigned long long)ctx->r[13]);
    {
        unsigned patched = 0;
        for (i = 0; i < ax360rt_import_count; i++) {
            const Ax360Import *imp = &ax360rt_imports[i];
            /* Thunk fix: kernel patches a function import's
             * descriptor (value) slot with the thunk address;
             * guest code loading a function pointer reads the
             * value slot, then bctrls it. Unpatched it reads
             * the raw record word (type<<24|ordinal) and calls
             * a tiny bogus address. Patch value = thunk so
             * indirect calls route via import lookup to HLE. */
            if (!imp->is_function || !imp->value
                || imp->value == imp->thunk)
                continue;
            if (!ax360rt_va_in_sections(imp->value, 4))
                return ax360rt_fail(AX360RT_ERR_IMPORTS,
                    "function import %s ordinal %u name=%s "
                    "value slot 0x%08x outside image sections "
                    "— refusing to patch",
                    imp->library, imp->ordinal,
                    imp->name[0] ? imp->name : "?", imp->value);
            PPC_STORE32(ax360rt_guest_base, imp->value,
                        imp->thunk);
            patched++;
        }
        fprintf(stderr, "[applex360] boot: thunk value slots "
                        "patched=%u\n", patched);
    }
    for (i = 0; i < ax360rt_import_count; i++) {
        const Ax360Import *imp = &ax360rt_imports[i];
        if (imp->is_function) continue;
        if (!ax360rt_va_in_sections(imp->thunk, 4))
            return ax360rt_fail(AX360RT_ERR_IMPORTS,
                                "variable import %s ordinal %u "
                                "name=%s slot 0x%08x outside image "
                                "sections — refusing to patch",
                                imp->library, imp->ordinal,
                                imp->name[0] ? imp->name : "?",
                                imp->thunk);
        ax360rt_hle_patch_variable_slot(ax360rt_guest_base,
                                        imp->thunk);
    }
    fprintf(stderr, "[applex360] boot: HLE init done r1=0x%08llx "
                    "r13=0x%08llx variableSlots=%zu\n",
            (unsigned long long)ctx->r[1],
            (unsigned long long)ctx->r[13], var_imports);
    fprintf(stderr, "[applex360] boot: dispatching entry 0x%08x "
                    "(first loud stub / crash diag is the "
                    "expected bring-up evidence; playable:false)\n",
            pe.entry);
    fflush(stderr);
    ax360rt_start_watchdog();
    /* Guard the entry dispatch: a guest fault / loud-stub abort
     * is recovered here and reported, not fatal to the app.
     * ax360rt_boot_state deliberately stays 1 (poisoned): the
     * siglongjmp may have skipped HLE mutex unlocks, so a
     * same-process retry could deadlock or run on corrupt state.
     * Relaunch the app to retry. */
    {
        Ax360Recovery rec;
        AX360RT_GUARD_BEGIN(rec);
        ax360rt_call_indirect(ctx, ax360rt_guest_base, pe.entry);
        AX360RT_GUARD_RECOVERED(rec);
        {
            const char *summary = ax360rt_crash_status();
            return ax360rt_fail(
                AX360RT_ERR_CRASH,
                "guest crash recovered: %s — relaunch app to "
                "retry (boot state poisoned; HLE mutexes may be "
                "locked, same-process retry unsafe); "
                "playable:false",
                summary ? summary
                        : "unknown guest crash (see crash log)");
        }
        AX360RT_GUARD_END(rec);
    }
    ax360rt_entry_returned = 1;
    ax360rt_refresh_boot_status();
    fprintf(stderr, "[applex360] boot: guest entry returned "
                    "r3=0x%08llx\n",
            (unsigned long long)ctx->r[3]);
    /* Entry returning after a guest-thread crash was recovered
     * is still a crash, never a clean/playable boot. */
    if (ax360rt_crash_status())
        return ax360rt_fail(
            AX360RT_ERR_CRASH,
            "guest crash recovered on a guest thread: %s — "
            "relaunch app to retry (boot state poisoned; HLE "
            "mutexes may be locked, same-process retry unsafe); "
            "playable:false",
            ax360rt_crash_status());
    return AX360RT_OK;
}
