/* AppleX360 generic guest runtime (Build A, docs/LINK.md).
 *
 * Always linked into the guest template. Boots the on-device
 * linker's Frameworks/GuestCode.dylib against GameData/basefile.pe
 * + GameData/imports.bin. Title-agnostic: no per-title tables.
 *
 * Symbol prefix ax360rt_ everywhere so this runtime coexists with
 * the Mac-route generated runtime.c/hle.c objects (applex360_boot /
 * ppc_call_indirect / applex360_hle_init) when tools/
 * package_guest_ipa.sh links them into the same guest executable.
 * The only shared names are the weak GPU hooks
 * (applex360_gpu_draw/present/resolve, applex360_shader_loaded),
 * which GuestRaster.swift overrides with strong definitions.
 *
 * Compile stays orange / playable:false until a signed guest IPA
 * boots to its first loud stub or crash-diag line on device.
 *
 * Crash recovery: guest code runs under a sigsetjmp guard (below).
 * A fault / loud-stub abort inside the guard is recovered in
 * process and surfaced via ax360rt_crash_status() + the
 * $APPLEX360_CRASH_LOG file instead of killing the guest app with
 * only invisible stderr diag. Recovery is NOT a resume: the
 * siglongjmp may skip HLE mutex unlocks, so the process is
 * poisoned afterwards — no same-process retry, relaunch to retry.
 */
#ifndef AX360RT_H
#define AX360RT_H

/* sigjmp_buf/sigsetjmp are POSIX: glibc hides them under strict
 * -std=c11 without a feature macro (Darwin always exposes them).
 * Only effective when this header precedes other libc headers. */
#if defined(__linux__) && !defined(_GNU_SOURCE) \
    && !defined(_POSIX_C_SOURCE) && !defined(_DEFAULT_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>

/* Darwin spells it MAP_ANON; Linux MAP_ANONYMOUS. */
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ---- PPC context --------------------------------------------------
 * Exact layout of Translator.swift's generated preamble (and the
 * ARM64 backend's native sub ABI): r[i] at i*8, f[i] at 256+i*8,
 * vr[i] at 512+i*16, lr 2560, ctr 2568, cr 2576, xer 2580,
 * fpscr 2584, vscr 2588, sr 2592, msr 2656, res_addr 2664,
 * res_val 2672, res_valid 2680, sizeof 2688. The static asserts
 * below pin it; native code in GuestCode.dylib addresses fields
 * by these offsets. */
typedef union PPCVec {
    float f[4];        /* f[0] = guest leftmost (element 0) */
    uint32_t w[4];
    uint16_t h[8];
    uint8_t b[16];
    uint64_t d[2];
} PPCVec;

typedef struct PPCContext {
    uint64_t r[32];
    double f[32];
    PPCVec vr[128];    /* VMX128 register file */
    uint64_t lr;
    uint64_t ctr;
    uint32_t cr;   /* CR0 LT is bit 31, GT bit 30, EQ bit 29, ... */
    uint32_t xer;  /* SO=bit31, OV=bit30, CA=bit29 */
    uint32_t fpscr;
    uint32_t vscr;
    uint32_t sr[16];   /* segment registers (mtsr/mfsr) */
    uint64_t msr;      /* machine state (mfmsr/mtmsr) */
    uint32_t res_addr; /* lwarx/stwcx. reservation (1-thread) */
    uint64_t res_val;
    int res_valid;
} PPCContext;

_Static_assert(offsetof(PPCContext, r) == 0, "r offset");
_Static_assert(offsetof(PPCContext, f) == 256, "f offset");
_Static_assert(offsetof(PPCContext, vr) == 512, "vr offset");
_Static_assert(offsetof(PPCContext, lr) == 2560, "lr offset");
_Static_assert(offsetof(PPCContext, ctr) == 2568, "ctr offset");
_Static_assert(offsetof(PPCContext, cr) == 2576, "cr offset");
_Static_assert(offsetof(PPCContext, xer) == 2580, "xer offset");
_Static_assert(offsetof(PPCContext, fpscr) == 2584, "fpscr offset");
_Static_assert(offsetof(PPCContext, vscr) == 2588, "vscr offset");
_Static_assert(offsetof(PPCContext, sr) == 2592, "sr offset");
_Static_assert(offsetof(PPCContext, msr) == 2656, "msr offset");
_Static_assert(offsetof(PPCContext, res_addr) == 2664, "res_addr");
_Static_assert(offsetof(PPCContext, res_val) == 2672, "res_val");
_Static_assert(offsetof(PPCContext, res_valid) == 2680, "res_valid");
_Static_assert(sizeof(PPCContext) == 2688, "PPCContext size");

/* Big-endian guest memory: volatile + byte swap on every access.
 * Identical semantics to the Translator.swift preamble macros the
 * HLE core was generated against. */
static inline uint32_t PPC_LOAD32(uint8_t *base, uint32_t ea) {
    volatile uint32_t v = *(volatile uint32_t *)(base + ea);
    return __builtin_bswap32(v);
}
static inline void PPC_STORE32(uint8_t *base, uint32_t ea, uint32_t v) {
    *(volatile uint32_t *)(base + ea) = __builtin_bswap32(v);
}
static inline uint16_t PPC_LOAD16(uint8_t *base, uint32_t ea) {
    volatile uint16_t v = *(volatile uint16_t *)(base + ea);
    return __builtin_bswap16(v);
}
static inline void PPC_STORE16(uint8_t *base, uint32_t ea, uint16_t v) {
    *(volatile uint16_t *)(base + ea) = __builtin_bswap16(v);
}
static inline uint8_t PPC_LOAD8(uint8_t *base, uint32_t ea) {
    return *(volatile uint8_t *)(base + ea);
}
static inline void PPC_STORE8(uint8_t *base, uint32_t ea, uint8_t v) {
    *(volatile uint8_t *)(base + ea) = v;
}
static inline uint64_t PPC_LOAD64(uint8_t *base, uint32_t ea) {
    volatile uint64_t v = *(volatile uint64_t *)(base + ea);
    return __builtin_bswap64(v);
}
static inline void PPC_STORE64(uint8_t *base, uint32_t ea, uint64_t v) {
    *(volatile uint64_t *)(base + ea) = __builtin_bswap64(v);
}
/* Byte-reversed (little-endian) accesses: lhbrx/lwbrx/ldbrx. */
static inline uint64_t PPC_LOAD64R(uint8_t *base, uint32_t ea) {
    return *(volatile uint64_t *)(base + ea);
}
static inline void PPC_STORE64R(uint8_t *base, uint32_t ea, uint64_t v) {
    *(volatile uint64_t *)(base + ea) = v;
}
static inline uint32_t PPC_LOAD32R(uint8_t *base, uint32_t ea) {
    return *(volatile uint32_t *)(base + ea);
}
static inline void PPC_STORE32R(uint8_t *base, uint32_t ea, uint32_t v) {
    *(volatile uint32_t *)(base + ea) = v;
}
static inline uint16_t PPC_LOAD16R(uint8_t *base, uint32_t ea) {
    return *(volatile uint16_t *)(base + ea);
}
static inline void PPC_STORE16R(uint8_t *base, uint32_t ea, uint16_t v) {
    *(volatile uint16_t *)(base + ea) = v;
}

/* ---- GuestCode.dylib contract (fixed; linker agent mirrors) -----
 * Native sub ABI: void sub(ctx x0, base x1, uint32 target x2).
 * The dylib has zero undefined symbols; it exports exactly:
 *   applex360_title_info, applex360_dispatch_table,
 *   applex360_set_runtime_hooks
 * Dispatch entries are sorted by guestAddr; textOffset is relative
 * to the dylib mach-header base (dladdr dli_fbase). */
#define AX360RT_TITLE_MAGIC 0x41583336u /* "AX36" */
/* Dispatch format version. v1: dispatch entry's second word was
 * reserved/0. v2 (beta-99 range dispatch): that word is
 * endGuestAddr (body end, 0 = wrapper). The bump is load-bearing:
 * without it an old runtime silently ignored range bodies in a new
 * dylib and a new runtime read reserved=0 as "no body" in an old
 * dylib, so version skew was indistinguishable from a missing body
 * (recurring indirect-call fatal). Boot rejects any mismatch. */
#define AX360RT_TITLE_VERSION 2u

typedef struct {
    uint32_t magic;         /* AX360RT_TITLE_MAGIC */
    uint32_t version;       /* AX360RT_TITLE_VERSION */
    uint32_t entry;         /* guest VA of entry point */
    uint32_t imageBase;     /* guest VA of PE image base */
    uint32_t dispatchCount; /* entries in applex360_dispatch_table */
    uint32_t externalCount; /* distinct external sub_ targets */
} AppleX360TitleInfo;

typedef struct {
    uint32_t guestAddr;
    uint32_t endGuestAddr;  /* body end for range dispatch, 0=wrapper */
    uint64_t textOffset;    /* from dylib mach-header base */
} AppleX360DispatchEntry;

typedef void (*AppleX360NativeSub)(PPCContext *ctx, uint8_t *base,
                                   uint32_t target);

/* Hook order is contractual. call_indirect: guest indirect/virtual
 * call. trap: twi/tdi whose condition fired (log-and-continue).
 * external: direct call to an external sub_ (HLE import thunk or
 * unresolved target), guestAddr is that sub_'s guest address. */
typedef struct {
    void (*call_indirect)(PPCContext *ctx, uint8_t *base,
                          uint32_t target);
    void (*trap)(PPCContext *ctx, uint8_t *base, uint32_t pc,
                 uint32_t word);
    void (*external)(PPCContext *ctx, uint8_t *base,
                     uint32_t guestAddr);
} AppleX360RuntimeHooks;

typedef void (*AppleX360SetHooksFn)(const AppleX360RuntimeHooks *hooks);

/* ---- Boot ---------------------------------------------------------
 * Returns 0 only if the guest entry point returned. Negative codes
 * are distinct per failure stage; ax360rt_last_error() carries the
 * human line (incl. dlerror() text) for GuestBoot to surface. */
enum {
    AX360RT_OK = 0,
    AX360RT_ERR_NO_DYLIB = -1,    /* runtime-no-code: file absent */
    AX360RT_ERR_DLOPEN = -2,      /* dlopen failed (dlerror kept) */
    AX360RT_ERR_TITLE_INFO = -3,  /* missing/bad dylib exports */
    AX360RT_ERR_RESERVE = -4,     /* 4 GiB reservation failed */
    AX360RT_ERR_IMAGE = -5,       /* PE parse/commit/load failed */
    AX360RT_ERR_IMPORTS = -6,     /* imports.bin missing/bad */
    AX360RT_ERR_ALREADY = -7,     /* boot already ran/running */
    AX360RT_ERR_ARGS = -8,        /* null/empty arguments */
    AX360RT_ERR_CRASH = -9        /* guest crash recovered in
                                   * process; see crash status.
                                   * Boot state stays poisoned:
                                   * relaunch app to retry. */
};

int ax360rt_boot(const uint8_t *image, size_t size,
                 const char *dylibPath, const char *importsPath);
const char *ax360rt_last_error(void);

/* One-line summary of the first recovered (or fatal) guest crash:
 * signal, fault address, guest VA + section when the fault is in
 * guest space, nearest dispatch sub_+offset, last indirect-call
 * target; loud stubs name the stub instead. NULL when no crash
 * has been recorded. The buffer is static and never freed; later
 * crashes append to the crash log but do not replace the first
 * summary (root cause wins over cascade). */
const char *ax360rt_crash_status(void);

/* Live boot heartbeat, NULL before entry dispatch. Updated once a
 * second by the watchdog thread while the guest runs: elapsed,
 * indirect/external call counts, last external import, last HLE
 * file path. A hang (beta-88: black screen, hot phone, empty log)
 * must be distinguishable in the UI and the log from slow loading:
 * frozen counts = guest spinning in its own code or blocked in a
 * wait; exploding counts with one lastExternal = poll loop on that
 * import. Never a playable claim. */
const char *ax360rt_boot_status(void);

/* ---- crash recovery guard -----------------------------------------
 * Per-thread sigsetjmp recovery point. The crash handler
 * (ax360rt_runtime.c) siglongjmps to the innermost armed guard on
 * the faulting thread; with none armed it re-raises as before.
 *
 *   Ax360Recovery rec;
 *   AX360RT_GUARD_BEGIN(rec);
 *       guest_code();            // fault/abort lands below
 *   AX360RT_GUARD_RECOVERED(rec);
 *       recovery_code();         // only on crash
 *   AX360RT_GUARD_END(rec);
 *
 * Locals modified between BEGIN and a crash are indeterminate in
 * the recovery block unless volatile (setjmp rules); `prev` is
 * written before sigsetjmp precisely so it survives. Recovery
 * poisons the process (HLE mutexes may stay locked): report the
 * diag, never retry guest code in-process. */
typedef struct Ax360Recovery {
    sigjmp_buf env;
    struct Ax360Recovery *prev;
    volatile sig_atomic_t armed;
} Ax360Recovery;

/* Innermost armed guard on this thread; defined in
 * ax360rt_runtime.c, touched only via the macros + handler. */
extern _Thread_local Ax360Recovery *ax360rt_recovery_tls;

#define AX360RT_GUARD_BEGIN(rec)                                     \
    do {                                                             \
        (rec).prev = ax360rt_recovery_tls;                           \
        (rec).armed = 0;                                             \
        if (sigsetjmp((rec).env, 1) == 0) {                          \
            (rec).armed = 1;                                         \
            ax360rt_recovery_tls = &(rec);
#define AX360RT_GUARD_RECOVERED(rec)                                 \
            ax360rt_recovery_tls = (rec).prev;                       \
            (rec).armed = 0;                                         \
        } else {                                                     \
            ax360rt_recovery_tls = (rec).prev;                       \
            (rec).armed = 0;
#define AX360RT_GUARD_END(rec)                                       \
        }                                                            \
    } while (0)

/* Runtime hooks handed to the dylib (also used by the HLE core for
 * guest thread starts / callbacks). Unknown indirect targets and
 * unresolved externals record a loud-stub crash summary and abort
 * (recovered by the guard above when armed) — never a fake
 * return. Sole exception: APPLEX360_WEAK_STUBS=1 in the environment
 * makes unresolved *externals* log + return 0 (bring-up only,
 * loudly logged at boot; unknown indirect targets still abort). */
void ax360rt_call_indirect(PPCContext *ctx, uint8_t *base,
                           uint32_t target);
void ax360rt_trap(PPCContext *ctx, uint8_t *base, uint32_t pc,
                  uint32_t word);
void ax360rt_external(PPCContext *ctx, uint8_t *base,
                      uint32_t guestAddr);
void ax360rt_diag_dump(const char *why);

/* ---- HLE core interface (ax360rt_hle.c, generated) --------------- */
typedef void (*Ax360HleFn)(PPCContext *ctx, uint8_t *base);
/* Name -> implementation, NULL when unimplemented/unknown. */
Ax360HleFn ax360rt_hle_lookup(const char *name);
size_t ax360rt_hle_registry_count(void);
/* Heap + main-thread stack (r1) + PCR (r13). Variable-import slots
 * are patched separately, one call per variable import, with a
 * zeroed 0x100-byte guest object (same as generated hle.c). */
void ax360rt_hle_init(PPCContext *ctx, uint8_t *base);
void ax360rt_hle_patch_variable_slot(uint8_t *base, uint32_t thunk);

#ifdef __cplusplus
}
#endif
#endif /* AX360RT_H */
