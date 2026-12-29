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
 */
#if defined(__linux__)
#define _GNU_SOURCE 1 /* dladdr */
#endif
#include "ax360rt.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <signal.h>
#include <sys/mman.h>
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
static uintptr_t ax360rt_dylib_base;
static int ax360rt_boot_state; /* 0 idle, 1 booting/booted */
static char ax360rt_error[512];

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

/* ---- crash diagnostics ---------------------------------------------
 * Adapted generically from Runtime.swift's generated handler:
 * fault address, guest VA, containing section, nearest dispatch
 * symbol, recent indirect-call trace. write(2) + manual hex only
 * in the handler (async-signal-safe enough), then re-raise. */
static uint32_t ax360rt_trace[AX360RT_TRACE_LEN];
static unsigned ax360rt_trace_pos;
static volatile sig_atomic_t ax360rt_in_diag;

static void ax360rt_trace_push(uint32_t target) {
    unsigned pos = __atomic_fetch_add(&ax360rt_trace_pos, 1,
                                      __ATOMIC_RELAXED);
    ax360rt_trace[pos % AX360RT_TRACE_LEN] = target;
}

static void ax360rt_diag_write(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    (void)!write(STDERR_FILENO, s, n);
}
static void ax360rt_diag_hex(uint64_t v, int digits) {
    char buf[17];
    int i;
    for (i = digits - 1; i >= 0; i--) {
        buf[i] = "0123456789abcdef"[v & 0xF];
        v >>= 4;
    }
    buf[digits] = 0;
    ax360rt_diag_write(buf);
}
/* Nearest dispatch entry at or below va: sub_XXXXXXXX+0xOFFSET. */
static void ax360rt_diag_nearest(uint32_t va) {
    size_t lo = 0, hi = ax360rt_dispatch_count;
    ax360rt_diag_write("sub_");
    if (!ax360rt_dispatch || ax360rt_dispatch_count == 0
        || va < ax360rt_dispatch[0].guestAddr) {
        ax360rt_diag_write("???????? (no dispatch entry <= va)");
        return;
    }
    while (lo + 1 < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ax360rt_dispatch[mid].guestAddr <= va) lo = mid;
        else hi = mid;
    }
    ax360rt_diag_hex(ax360rt_dispatch[lo].guestAddr, 8);
    ax360rt_diag_write("+0x");
    ax360rt_diag_hex(va - ax360rt_dispatch[lo].guestAddr, 8);
}

static void ax360rt_diag_dump_sig(int sig, const void *fault) {
    size_t i;
    unsigned shown, start, pos;
    ax360rt_diag_write("\n[applex360] crash diag: signal=");
    ax360rt_diag_hex((uint64_t)sig, 2);
    ax360rt_diag_write(" fault=0x");
    ax360rt_diag_hex((uint64_t)(uintptr_t)fault, 16);
    ax360rt_diag_write(" guest_base=0x");
    ax360rt_diag_hex((uint64_t)(uintptr_t)ax360rt_guest_base, 16);
    ax360rt_diag_write(" image_base=0x");
    ax360rt_diag_hex(ax360rt_image_base, 8);
    ax360rt_diag_write(" entry=0x");
    ax360rt_diag_hex(ax360rt_entry, 8);
    ax360rt_diag_write("\n");
    if (ax360rt_guest_base && fault
        && (const uint8_t *)fault >= ax360rt_guest_base
        && (const uint8_t *)fault
               < ax360rt_guest_base + AX360RT_GUEST_SPACE) {
        uint32_t va = (uint32_t)((const uint8_t *)fault
                                 - ax360rt_guest_base);
        ax360rt_diag_write("[applex360] guest VA=0x");
        ax360rt_diag_hex(va, 8);
        ax360rt_diag_write(" nearest ");
        ax360rt_diag_nearest(va);
        ax360rt_diag_write("\n");
        for (i = 0; i < ax360rt_section_count; i++) {
            const Ax360Section *s = &ax360rt_sections[i];
            if (va >= s->va && va - s->va < s->span) {
                ax360rt_diag_write("[applex360] section ");
                ax360rt_diag_write(s->name);
                ax360rt_diag_write(" va=0x");
                ax360rt_diag_hex(s->va, 8);
                ax360rt_diag_write(" offset=0x");
                ax360rt_diag_hex(va - s->va, 8);
                ax360rt_diag_write("\n");
                break;
            }
        }
        if (i == ax360rt_section_count)
            ax360rt_diag_write("[applex360] guest VA outside all "
                               "image sections (uncommitted/MMIO?)\n");
    } else if (fault) {
        ax360rt_diag_write("[applex360] fault outside guest address "
                           "space (host bug?)\n");
    }
    pos = __atomic_load_n(&ax360rt_trace_pos, __ATOMIC_RELAXED);
    shown = pos < 16 ? pos : 16;
    start = pos - shown;
    ax360rt_diag_write("[applex360] indirect-call trace "
                       "(oldest..newest):\n");
    for (i = 0; i < shown; i++) {
        uint32_t t = ax360rt_trace[(start + i) % AX360RT_TRACE_LEN];
        ax360rt_diag_write("  -> 0x");
        ax360rt_diag_hex(t, 8);
        ax360rt_diag_write(" ");
        ax360rt_diag_nearest(t);
        ax360rt_diag_write("\n");
    }
    if (shown == 0) ax360rt_diag_write("  (none recorded)\n");
}

static void ax360rt_crash_handler(int sig, siginfo_t *info,
                                  void *uctx) {
    (void)uctx;
    if (!ax360rt_in_diag) {
        ax360rt_in_diag = 1;
        ax360rt_diag_dump_sig(sig, info ? info->si_addr : NULL);
    }
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}

static void ax360rt_install_crash_diag(void) {
    static int installed;
    struct sigaction sa;
    int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT };
    size_t i;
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
    ax360rt_diag_write("[applex360] diag dump: ");
    ax360rt_diag_write(why ? why : "?");
    ax360rt_diag_dump_sig(0, NULL);
}

static void ax360rt_fatal(const char *what, uint32_t addr) {
    fprintf(stderr, "[applex360] FATAL: %s addr=0x%08x\n", what, addr);
    fflush(stderr);
    ax360rt_diag_dump(what);
    ax360rt_in_diag = 1; /* handler re-raises without re-dumping */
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
    ax360rt_trace_push(target);
    fn = ax360rt_dispatch_lookup(target);
    if (fn) {
        fn(ctx, base, target);
        return;
    }
    /* Import thunks reached indirectly route to HLE, not fatal. */
    if (ax360rt_import_lookup(target)) {
        ax360rt_external(ctx, base, target);
        return;
    }
    ax360rt_fatal("indirect call to untranslated target", target);
}

void ax360rt_trap(PPCContext *ctx, uint8_t *base, uint32_t pc,
                  uint32_t word) {
    static unsigned trap_count;
    unsigned n = __atomic_fetch_add(&trap_count, 1, __ATOMIC_RELAXED);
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
    if (imp && imp->is_function && imp->impl) {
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
    if (!imp)
        fprintf(stderr, "[applex360] HLE stub hit: external "
                        "sub_%08x is not in imports.bin — "
                        "unresolved target, not implemented\n",
                guestAddr);
    else if (!imp->is_function)
        fprintf(stderr, "[applex360] HLE stub hit: %s ordinal %u "
                        "name=%s thunk=0x%08x is a VARIABLE import "
                        "called as a function\n",
                imp->library, imp->ordinal,
                imp->name[0] ? imp->name : "?", guestAddr);
    else
        fprintf(stderr, "[applex360] HLE stub hit: %s ordinal %u "
                        "name=%s thunk=0x%08x — not implemented yet\n",
                imp->library, imp->ordinal,
                imp->name[0] ? imp->name : "?", guestAddr);
    fflush(stderr);
    ax360rt_diag_dump("unresolved HLE external");
    ax360rt_in_diag = 1;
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
        d->raw_offset = ax360rt_le32(s + 20);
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
 *  u32 nameLength, u32 reserved}, then a NUL-terminated string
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
            "bad title info: magic=0x%08x version=%u entry=0x%08x "
            "(PE 0x%08x) imageBase=0x%08x (PE 0x%08x) dispatch=%u",
            info->magic, info->version, info->entry, pe.entry,
            info->imageBase, pe.image_base, info->dispatchCount);
    }
    ax360rt_dispatch_count = info->dispatchCount;
    for (i = 0; i < ax360rt_dispatch_count; i++) {
        const AppleX360DispatchEntry *e = &ax360rt_dispatch[i];
        if (e->textOffset == 0
            || e->textOffset > AX360RT_MAX_TEXT_OFFSET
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
    if (!ax360rt_dispatch_lookup(pe.entry)) {
        __atomic_store_n(&ax360rt_boot_state, 0, __ATOMIC_RELEASE);
        return ax360rt_fail(AX360RT_ERR_TITLE_INFO,
                            "entry 0x%08x not in dispatch table",
                            pe.entry);
    }
    fprintf(stderr, "[applex360] boot: title ok entry=0x%08x "
                    "imageBase=0x%08x dispatch=%u externals=%u "
                    "sections=%zu\n",
            info->entry, info->imageBase, info->dispatchCount,
            info->externalCount, ax360rt_section_count);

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
    ax360rt_call_indirect(ctx, ax360rt_guest_base, pe.entry);
    fprintf(stderr, "[applex360] boot: guest entry returned "
                    "r3=0x%08llx\n",
            (unsigned long long)ctx->r[3]);
    return AX360RT_OK;
}
