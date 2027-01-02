"""Generic guest runtime (Build A): HLE core drift + imports.bin.

The guest template always links Runtime/ax360rt_hle.c, generated
from the APPLEX360_HLE_CORE_BEGIN/END core in Hle.swift by
tools/sync_guest_runtime.py. These tests pin that the checked-in
copy differs from the source of truth ONLY by the documented
symbol adaptations, that the name->impl registry exactly matches
Hle.implementedNames (no fake implemented claims), and that the
imports.bin writer byte layout matches the spec in guest/README.md
(the runtime parser in ax360rt_runtime.c reads the same layout).
"""
import importlib.util
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HLE_SWIFT = ROOT / "ios/Sources/AppleX360/Hle.swift"
RUNTIME_DIR = ROOT / "guest/Sources/Guest/Runtime"
GUEST_HLE = RUNTIME_DIR / "ax360rt_hle.c"

_spec = importlib.util.spec_from_file_location(
    "sync_guest_runtime", ROOT / "tools/sync_guest_runtime.py")
sync = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync)


class GuestHleDrift(unittest.TestCase):
    def test_checked_in_copy_matches_render(self):
        rendered = sync.render_guest_hle(HLE_SWIFT.read_text())
        assert GUEST_HLE.read_text() == rendered, (
            "guest HLE drifted from Hle.swift core; run "
            "python3 tools/sync_guest_runtime.py")

    def test_only_documented_adaptations(self):
        guest = GUEST_HLE.read_text()
        core = guest.split(sync.GUEST_BEGIN, 1)[1] \
                    .split(sync.GUEST_END, 1)[0]
        # Undo the documented renames: must reproduce the core
        # byte-for-byte, nothing else may differ.
        for old, new in sync.ADAPTATIONS:
            assert not re.search(r"\b" + old + r"\b", core), old
            core = re.sub(r"\b" + new + r"\b", old, core)
        assert core == sync.extract_core(HLE_SWIFT.read_text())
        # Weak GPU hooks keep their names (GuestRaster overrides).
        for hook in ("applex360_gpu_draw", "applex360_gpu_present",
                     "applex360_gpu_resolve", "applex360_shader_loaded"):
            assert hook in guest, hook

    def test_registry_matches_implemented_names(self):
        src = HLE_SWIFT.read_text()
        implemented = set(re.findall(
            r'"([^"]+)"',
            re.search(r"static let implementedNames: Set<String> = "
                      r"\[(.*?)\n    \]", src, re.S).group(1)))
        names = sync.registry_names(sync.extract_core(src))
        assert set(names) == implemented
        assert names == sorted(names)  # binary-search order
        guest = GUEST_HLE.read_text()
        rows = re.findall(r'\{ "(\w+)", hle_impl_(\w+) \}', guest)
        assert [r[0] for r in rows] == names
        assert all(a == b for a, b in rows)


class ImportsBin(unittest.TestCase):
    SAMPLE = [
        {"thunkAddress": 0x82F00004, "ordinal": 9999,
         "isFunction": True, "library": "xboxkrnl.exe", "name": "",
         "valueAddress": 0x82F0000C},
        {"thunkAddress": 0x82002040, "ordinal": 7,
         "isFunction": False, "library": "xboxkrnl.exe",
         "name": "KeDebugMonitorData", "valueAddress": 0},
        {"thunkAddress": 0x82F00000, "ordinal": 16,
         "isFunction": True, "library": "xboxkrnl.exe",
         "name": "ExAllocatePool", "valueAddress": 0x82F00008},
    ]

    def test_exact_layout_and_roundtrip(self):
        data = sync.build_imports_bin(self.SAMPLE)
        magic, version, count, entry_size, str_off, str_size, r1, r2 = \
            struct.unpack_from("<4s7I", data)
        assert (magic, version, count, entry_size) == \
            (b"AXIM", 1, 3, 32)
        assert str_off == 32 + 3 * 32
        assert str_off + str_size == len(data)
        assert (r1, r2) == (0, 0)
        # Entries sorted by thunkAddress regardless of input order.
        thunks = [struct.unpack_from("<I", data, 32 + i * 32)[0]
                  for i in range(count)]
        assert thunks == [0x82002040, 0x82F00000, 0x82F00004]
        parsed = sync.parse_imports_bin(data)
        assert parsed == sorted(self.SAMPLE,
                                key=lambda r: r["thunkAddress"])

    def test_writer_rejects_bad_imports(self):
        dup = [dict(self.SAMPLE[0]), dict(self.SAMPLE[0])]
        with self.assertRaises(ValueError):
            sync.build_imports_bin(dup)
        with self.assertRaises(ValueError):
            sync.build_imports_bin([dict(self.SAMPLE[0],
                                         thunkAddress=0)])
        with self.assertRaises(ValueError):
            sync.build_imports_bin([dict(self.SAMPLE[0], library="")])
        with self.assertRaises(ValueError):
            sync.parse_imports_bin(b"AXIM" + b"\0" * 28)


class RuntimeContract(unittest.TestCase):
    def test_header_pins_contract(self):
        header = (RUNTIME_DIR / "ax360rt.h").read_text()
        for needle in ("0x41583336", "offsetof(PPCContext, lr) == 2560",
                       "offsetof(PPCContext, res_valid) == 2680",
                       "sizeof(PPCContext) == 2688",
                       "ax360rt_boot", "APPLEX360_WEAK_STUBS",
                       "AX360RT_ERR_CRASH = -9",
                       "ax360rt_crash_status", "ax360rt_boot_status",
                       "AX360RT_GUARD_BEGIN",
                       "ax360rt_recovery_tls"):
            assert needle in header, needle
        # Hook order is contractual: call_indirect, trap, external.
        hooks = header.split("AppleX360RuntimeHooks")[0] \
                      .rsplit("typedef struct", 1)[1]
        assert hooks.index("call_indirect") < hooks.index("trap") \
            < hooks.index("external")

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_runtime_c_compiles(self):
        for name in ("ax360rt_runtime.c", "ax360rt_hle.c"):
            proc = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra",
                 "-Werror=implicit-function-declaration",
                 "-fsyntax-only", str(RUNTIME_DIR / name)],
                capture_output=True, text=True)
            assert proc.returncode == 0, (name, proc.stderr[-2000:])

    def test_range_dispatch_fallback_beta99(self):
        # Exact-match miss inside a body range routes to the
        # smallest containing body with x2 = target; unknown /
        # unaligned targets stay loud (no nearest guess).
        runtime = (RUNTIME_DIR / "ax360rt_runtime.c").read_text()
        assert "endGuestAddr" in runtime
        assert "ax360rt_max_body_size" in runtime
        assert "Range dispatch (beta-99)" in runtime
        header = (RUNTIME_DIR / "ax360rt.h").read_text()
        assert "endGuestAddr" in header

    def test_guest_boot_surfaces_recovered_crash(self):
        # Play crash (beta-81): diag must reach the UI status and a
        # Files-visible log, and the CRASH line must not start with
        # STOP (GuestView offers Play again on STOP; a recovered
        # crash poisons the process, relaunch is the only retry).
        boot = (ROOT / "guest/Sources/Guest/GuestBoot.swift") \
            .read_text()
        assert "ax360rt_crash_status" in boot
        assert 'setenv("APPLEX360_CRASH_LOG"' in boot
        assert "applex360-crash.log" in boot
        assert '"CRASH recovered:' in boot
        assert "relaunch app to" in boot
        assert "code == -9" in boot
        assert "ax360rt_boot_status" in boot
        assert "applex360-crash.prev.log" in boot
        project = (ROOT / "guest/project.yml").read_text()
        assert "UIFileSharingEnabled: true" in project
        assert "LSSupportsOpeningDocumentsInPlace: true" in project



class FlatImageBoot(unittest.TestCase):
    """Deadpool beta-80 boot -5 regression.

    basefile.pe is the XEX-loaded flat image. Its .reloc section
    starts inside the 24,477,696-byte image while the declared raw
    size runs past EOF; the guest runtime rejected the whole PE
    (AX360RT_ERR_IMAGE=-5) before dispatching any guest code. The
    loader must copy the present raw prefix and zero-fill the tail.
    """

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_truncated_reloc_section_boots(self):
        image_base = 0x82000000
        entry_rva = 0x1000
        # Flat image: headers + .text at RVA 0x1000, .reloc raw data
        # starts at RVA/file offset 0x2000 but only 0x800 of its
        # declared 0x10000 raw bytes are present before EOF.
        image = bytearray(0x2800)
        image[0:2] = b"MZ"
        struct.pack_into("<I", image, 0x3C, 0x80)
        pe = 0x80
        image[pe:pe + 4] = b"PE\0\0"
        struct.pack_into("<HH", image, pe + 4, 0x01F2, 2)
        struct.pack_into("<H", image, pe + 20, 224)
        opt = pe + 24
        struct.pack_into("<H", image, opt, 0x10B)
        struct.pack_into("<I", image, opt + 16, entry_rva)
        struct.pack_into("<I", image, opt + 28, image_base)
        struct.pack_into("<I", image, opt + 60, 0x1000)
        sections = [
            (b".text", 0x100, 0x1000, 0x100, 0x400),  # raw_ptr stale
            (b".reloc", 0x10000, 0x2000, 0x10000, 0x600),  # raw_ptr stale
        ]
        for i, (name, vsize, va, raw_size, raw_ptr) in enumerate(sections):
            off = opt + 224 + i * 40
            image[off:off + len(name)] = name
            struct.pack_into("<IIII", image, off + 8,
                             vsize, va, raw_size, raw_ptr)
        image[0x2000] = 0xA5       # present .reloc prefix byte
        image[0x27FF] = 0x5A       # last byte before EOF

        guest_code = r"""
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "ax360rt.h"
#include <dlfcn.h>
static void entry(PPCContext *ctx, uint8_t *base, uint32_t target) {
    (void)target;
    ctx->r[3] = (base[0x82002000] == 0xA5
                 && base[0x820027FF] == 0x5A
                 && base[0x82002800] == 0
                 && base[0x8200FFFF] == 0) ? 42 : 7;
}
AppleX360TitleInfo applex360_title_info = {
    AX360RT_TITLE_MAGIC, AX360RT_TITLE_VERSION,
    0x82001000, 0x82000000, 1, 0
};
AppleX360DispatchEntry applex360_dispatch_table[1] = {
    { 0x82001000, 0, 0 }
};
void applex360_set_runtime_hooks(const AppleX360RuntimeHooks *h) {
    (void)h;
}
__attribute__((constructor)) static void patch_dispatch(void) {
    Dl_info info;
    if (dladdr((void *)entry, &info) && info.dli_fbase)
        applex360_dispatch_table[0].textOffset =
            (uint64_t)((uintptr_t)entry
                       - (uintptr_t)info.dli_fbase);
}
"""
        harness = r"""
#include "ax360rt.h"
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    static uint8_t image[65536];
    size_t size;
    int rc;
    if (!f) return 90;
    size = fread(image, 1, sizeof(image), f);
    fclose(f);
    rc = ax360rt_boot(image, size, argv[2], argv[3]);
    printf("BOOT_RC=%d ERROR=%s\n", rc, ax360rt_last_error());
    return rc == 0 ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "basefile.pe").write_bytes(image)
            (td / "imports.bin").write_bytes(
                struct.pack("<4s7I", b"AXIM", 1, 0, 32, 32, 0, 0, 0))
            (td / "guest.c").write_text(guest_code)
            (td / "main.c").write_text(harness)
            dylib = td / "GuestCode.dylib"
            proc = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-shared",
                 "-fPIC", "-I", str(RUNTIME_DIR),
                 str(td / "guest.c"), "-o", str(dylib), "-ldl"],
                capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr[-2000:]
            exe = td / "boot-test"
            proc = subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra",
                 "-I", str(RUNTIME_DIR), str(td / "main.c"),
                 str(RUNTIME_DIR / "ax360rt_runtime.c"),
                 str(RUNTIME_DIR / "ax360rt_hle.c"),
                 "-o", str(exe), "-ldl", "-lpthread", "-lm"],
                capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr[-3000:]
            proc = subprocess.run(
                [str(exe), str(td / "basefile.pe"), str(dylib),
                 str(td / "imports.bin")],
                capture_output=True, text=True, timeout=30)
            assert proc.returncode == 0, proc.stdout + proc.stderr[-3000:]
            assert "BOOT_RC=0" in proc.stdout, proc.stdout
            assert "guest entry returned r3=0x0000002a" \
                in proc.stderr, proc.stderr[-3000:]
            assert "section .reloc raw data truncated" in proc.stderr


def _flat_image():
    """Same flat image as FlatImageBoot: entry 0x82001000, .text
    span 0x100, .reloc raw data truncated by EOF."""
    image = bytearray(0x2800)
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    pe = 0x80
    image[pe:pe + 4] = b"PE\0\0"
    struct.pack_into("<HH", image, pe + 4, 0x01F2, 2)
    struct.pack_into("<H", image, pe + 20, 224)
    opt = pe + 24
    struct.pack_into("<H", image, opt, 0x10B)
    struct.pack_into("<I", image, opt + 16, 0x1000)
    struct.pack_into("<I", image, opt + 28, 0x82000000)
    struct.pack_into("<I", image, opt + 60, 0x1000)
    for i, (name, vsize, va, raw_size, raw_ptr) in enumerate([
            (b".text", 0x100, 0x1000, 0x100, 0x400),  # raw_ptr stale
            (b".reloc", 0x10000, 0x2000, 0x10000, 0x600)]):  # raw_ptr stale
        off = opt + 224 + i * 40
        image[off:off + len(name)] = name
        struct.pack_into("<IIII", image, off + 8,
                         vsize, va, raw_size, raw_ptr)
    return bytes(image)


def _compile_boot(td, guest_code, harness, imports=None):
    """Build fake GuestCode.dylib + host boot harness in td.
    Returns (exe, dylib) paths; basefile.pe/imports.bin written."""
    (td / "basefile.pe").write_bytes(_flat_image())
    (td / "imports.bin").write_bytes(
        sync.build_imports_bin(imports) if imports else
        struct.pack("<4s7I", b"AXIM", 1, 0, 32, 32, 0, 0, 0))
    (td / "guest.c").write_text(guest_code)
    (td / "main.c").write_text(harness)
    dylib = td / "GuestCode.dylib"
    proc = subprocess.run(
        ["cc", "-std=c11", "-Wall", "-Wextra", "-shared", "-fPIC",
         "-I", str(RUNTIME_DIR), str(td / "guest.c"),
         "-o", str(dylib), "-ldl"],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-2000:]
    exe = td / "boot-test"
    proc = subprocess.run(
        ["cc", "-std=c11", "-Wall", "-Wextra",
         "-I", str(RUNTIME_DIR), str(td / "main.c"),
         str(RUNTIME_DIR / "ax360rt_runtime.c"),
         str(RUNTIME_DIR / "ax360rt_hle.c"),
         "-o", str(exe), "-ldl", "-lpthread", "-lm"],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-3000:]
    return exe, dylib


class CrashRecovery(unittest.TestCase):
    """Play crash (beta-81): guest fault / loud stub killed the
    app with stderr-only diag. Boot must recover in-process,
    return AX360RT_ERR_CRASH=-9, expose the exact diag via
    ax360rt_crash_status(), append it to $APPLEX360_CRASH_LOG,
    poison same-process retry, and exit normally (no signal)."""

    GUEST = r"""
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "ax360rt.h"
#include <dlfcn.h>
static AppleX360RuntimeHooks hooks;
static void entry(PPCContext *ctx, uint8_t *base, uint32_t target) {
    const char *mode = getenv("FAKE_CRASH");
    (void)target;
    if (mode && strcmp(mode, "thread") == 0
        && ctx->r[3] == 0xdead) {
        /* Spawned guest thread: crash on the HLE trampoline. */
        volatile uint8_t v = base[0x82020000u];
        ctx->r[3] = v;
    } else if (mode && strcmp(mode, "thread") == 0) {
        uint32_t handle;
        ctx->r[3] = 0x820010f0u;  /* &handle */
        ctx->r[4] = 262144;       /* stack size */
        ctx->r[5] = 0x820010f4u;  /* &thread id */
        ctx->r[6] = 0;            /* startup */
        ctx->r[7] = 0x82001000u;  /* entry */
        ctx->r[8] = 0xdead;       /* context marker */
        ctx->r[9] = 0;            /* flags */
        hooks.external(ctx, base, 0x82f00000u); /* ExCreateThread */
        handle = PPC_LOAD32(base, 0x820010f0u);
        ctx->r[3] = handle;
        ctx->r[4] = 0; ctx->r[5] = 0; ctx->r[6] = 0;
        ctx->r[7] = 0;            /* no timeout */
        hooks.external(ctx, base, 0x82f00004u); /* KeWait... */
        ctx->r[3] = 0x1234;
    } else if (mode && strcmp(mode, "external") == 0)
        hooks.external(ctx, base, 0x82f00008u); /* unlisted */
    else if (mode && strcmp(mode, "brk") == 0)
        #if defined(__x86_64__)
        __asm__ volatile("int3"); /* SIGTRAP in dylib, like BRK */
#else
        __builtin_trap();
#endif
    else if (mode && strcmp(mode, "indirect") == 0)
        hooks.call_indirect(ctx, base, 0x82009999u);
    else {
        /* Uncommitted guest VA past every section: SIGSEGV. */
        volatile uint8_t v = base[0x82020000u];
        ctx->r[3] = v;
    }
}
AppleX360TitleInfo applex360_title_info = {
    AX360RT_TITLE_MAGIC, AX360RT_TITLE_VERSION,
    0x82001000, 0x82000000, 1, 0
};
AppleX360DispatchEntry applex360_dispatch_table[1] = {
    { 0x82001000, 0, 0 }
};
void applex360_set_runtime_hooks(const AppleX360RuntimeHooks *h) {
    hooks = *h;
}
__attribute__((constructor)) static void patch_dispatch(void) {
    Dl_info info;
    if (dladdr((void *)entry, &info) && info.dli_fbase)
        applex360_dispatch_table[0].textOffset =
            (uint64_t)((uintptr_t)entry
                       - (uintptr_t)info.dli_fbase);
}
"""
    HARNESS = r"""
#include "ax360rt.h"
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    static uint8_t image[65536];
    size_t size;
    int rc, rc2;
    const char *crash;
    if (!f) return 90;
    size = fread(image, 1, sizeof(image), f);
    fclose(f);
    rc = ax360rt_boot(image, size, argv[2], argv[3]);
    crash = ax360rt_crash_status();
    printf("BOOT_RC=%d ERROR=%s\nCRASH=%s\n", rc,
           ax360rt_last_error(), crash ? crash : "(null)");
    fflush(stdout);
    /* Poisoned: same-process retry must be refused. */
    rc2 = ax360rt_boot(image, size, argv[2], argv[3]);
    printf("BOOT2_RC=%d\n", rc2);
    return rc == -9 ? 0 : 1;
}
"""
    EXPECT = {
        # PROT_NONE mmap access: SIGSEGV on Linux, SIGBUS on Darwin.
        "segv": ("SIGBUS" if sys.platform == "darwin" else "SIGSEGV",
                 "guestVA=0x82020000",
                 "nearest=sub_82001000+0x0001f000",
                 "lastIndirect=0x82001000"),
        "brk": ("SIGTRAP", "guestCode=sub_82001000",
                "lastIndirect=0x82001000"),
        "external": ("loud HLE stub", "sub_82f00008", "SIGABRT"),
        "indirect": ("loud stub: indirect call to untranslated "
                     "target", "addr=0x82009999", "SIGABRT",
                     "lastIndirect=0x82009999"),
        # Crash on an HLE guest thread: trampoline guard recovers,
        # signals the thread object, main entry returns, boot
        # still reports -9 (never a clean boot after a crash).
        "thread": ("SIGBUS" if sys.platform == "darwin" else "SIGSEGV",
                   "guestVA=0x82020000",
                   "lastIndirect=0x82001000"),
    }
    IMPORTS = [
        {"thunkAddress": 0x82F00000, "ordinal": 13,
         "isFunction": True, "library": "xboxkrnl.exe",
         "name": "ExCreateThread"},
        {"thunkAddress": 0x82F00004, "ordinal": 0,
         "isFunction": True, "library": "xboxkrnl.exe",
         "name": "KeWaitForSingleObject"},
    ]

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_guest_crash_recovers_with_diag(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            exe, dylib = _compile_boot(td, self.GUEST, self.HARNESS,
                                       self.IMPORTS)
            for mode, needles in self.EXPECT.items():
                log = td / f"crash-{mode}.log"
                env = dict(os.environ, FAKE_CRASH=mode,
                           APPLEX360_CRASH_LOG=str(log))
                proc = subprocess.run(
                    [str(exe), str(td / "basefile.pe"), str(dylib),
                     str(td / "imports.bin")],
                    capture_output=True, text=True, timeout=30,
                    env=env)
                # Exits normally: recovered, not killed by signal
                # (returncode would be -11 / -6 otherwise).
                assert proc.returncode == 0, (
                    mode, proc.returncode, proc.stdout,
                    proc.stderr[-3000:])
                assert "BOOT_RC=-9" in proc.stdout, proc.stdout
                assert "BOOT2_RC=-7" in proc.stdout, proc.stdout
                assert "guest crash recovered" in proc.stdout
                if mode == "thread":
                    assert "on a guest thread" in proc.stdout
                assert "relaunch app to retry" in proc.stdout
                assert "playable:false" in proc.stdout
                crash_line = [ln for ln in proc.stdout.splitlines()
                              if ln.startswith("CRASH=")][0]
                assert "(null)" not in crash_line, crash_line
                for needle in needles:
                    assert needle in crash_line, (mode, needle,
                                                  crash_line)
                log_text = log.read_text()
                assert "crash summary:" in log_text, log_text
                for needle in needles:
                    assert needle in log_text, (mode, needle,
                                                log_text)
                assert "indirect-call trace" in log_text


class HangDiagnostics(unittest.TestCase):
    """Beta-88 hang: black screen, hot phone, crash log held only
    the header — boot/HLE diag went to invisible stderr and no
    signal ever fired. Boot must redirect stderr into the log,
    heartbeat with call counts, and dump diag on no-progress
    without killing the guest."""

    GUEST = r"""
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "ax360rt.h"
#include <dlfcn.h>
#include <time.h>
static AppleX360RuntimeHooks hooks;
static void entry(PPCContext *ctx, uint8_t *base, uint32_t target) {
    const char *mode = getenv("FAKE_HANG");
    (void)target;
    if (mode && strcmp(mode, "poll") == 0) {
        int i;
        for (i = 0; i < 200000; i++)
            hooks.external(ctx, base, 0x82f00000u);
        ctx->r[3] = 42;
    } else {
        struct timespec ts = { 3, 0 };
        nanosleep(&ts, NULL); /* spin/block: no progress */
        ctx->r[3] = 42;
    }
}
AppleX360TitleInfo applex360_title_info = {
    AX360RT_TITLE_MAGIC, AX360RT_TITLE_VERSION,
    0x82001000, 0x82000000, 1, 0
};
AppleX360DispatchEntry applex360_dispatch_table[1] = {
    { 0x82001000, 0, 0 }
};
void applex360_set_runtime_hooks(const AppleX360RuntimeHooks *h) {
    hooks = *h;
}
__attribute__((constructor)) static void patch_dispatch(void) {
    Dl_info info;
    if (dladdr((void *)entry, &info) && info.dli_fbase)
        applex360_dispatch_table[0].textOffset =
            (uint64_t)((uintptr_t)entry
                       - (uintptr_t)info.dli_fbase);
}
"""
    HARNESS = r"""
#include "ax360rt.h"
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    static uint8_t image[65536];
    size_t size;
    int rc;
    if (!f) return 90;
    size = fread(image, 1, sizeof(image), f);
    fclose(f);
    rc = ax360rt_boot(image, size, argv[2], argv[3]);
    printf("BOOT_RC=%d STATUS=%s\n", rc,
           ax360rt_boot_status() ? ax360rt_boot_status()
                                 : "(null)");
    return rc == 0 ? 0 : 1;
}
"""
    IMPORTS = [
        {"thunkAddress": 0x82F00000, "ordinal": 0,
         "isFunction": True, "library": "xboxkrnl.exe",
         "name": "NtYieldExecution"},
    ]

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_hang_leaves_heartbeat_and_diag(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            exe, dylib = _compile_boot(td, self.GUEST, self.HARNESS,
                                       self.IMPORTS)
            log = td / "hang.log"
            env = dict(os.environ, FAKE_HANG="spin",
                       APPLEX360_HANG_SECS="1",
                       APPLEX360_CRASH_LOG=str(log))
            proc = subprocess.run(
                [str(exe), str(td / "basefile.pe"), str(dylib),
                 str(td / "imports.bin")],
                capture_output=True, text=True, timeout=30, env=env)
            assert proc.returncode == 0, proc.stdout + proc.stderr
            assert "BOOT_RC=0" in proc.stdout, proc.stdout
            assert "playable:false" in proc.stdout, proc.stdout
            text = log.read_text()
            for needle in ("boot log open", "boot: runtime up",
                           "dispatching entry", "heartbeat",
                           "HANG? no progress", "diag dump: hang",
                           "guest entry returned"):
                assert needle in text, (needle, text[-3000:])
            # Poll loop: first-distinct logged once, log bounded.
            log2 = td / "poll.log"
            env = dict(os.environ, FAKE_HANG="poll",
                       APPLEX360_CRASH_LOG=str(log2))
            proc = subprocess.run(
                [str(exe), str(td / "basefile.pe"), str(dylib),
                 str(td / "imports.bin")],
                capture_output=True, text=True, timeout=30, env=env)
            assert proc.returncode == 0, proc.stdout + proc.stderr
            text2 = log2.read_text()
            assert text2.count("first xboxkrnl.exe:"
                               "NtYieldExecution") == 1, text2
            assert len(text2) < 65536, len(text2)


class HleHangFixes(unittest.TestCase):
    """Beta-88 hot hang suspects fixed in HLE: absolute NT
    timeout overflow spin, ExitThread never signaling the
    joiner, GPU ring losing fence packets behind padding /
    unknown opcodes."""

    GUEST = r"""
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "ax360rt.h"
#include <dlfcn.h>
#include <time.h>
static AppleX360RuntimeHooks hooks;
static uint32_t call_ext(PPCContext *ctx, uint8_t *base,
                         uint32_t thunk, uint32_t a0, uint32_t a1,
                         uint32_t a2, uint32_t a3, uint32_t a4,
                         uint32_t a5) {
    ctx->r[3] = a0; ctx->r[4] = a1; ctx->r[5] = a2;
    ctx->r[6] = a3; ctx->r[7] = a4; ctx->r[8] = a5;
    hooks.external(ctx, base, thunk);
    return (uint32_t)ctx->r[3];
}
static void st32(uint8_t *base, uint32_t a, uint32_t v) {
    base[a] = v >> 24; base[a+1] = v >> 16;
    base[a+2] = v >> 8; base[a+3] = v;
}
static uint32_t ld32(uint8_t *base, uint32_t a) {
    return (base[a] << 24) | (base[a+1] << 16)
         | (base[a+2] << 8) | base[a+3];
}
static void st64(uint8_t *base, uint32_t a, uint64_t v) {
    st32(base, a, (uint32_t)(v >> 32));
    st32(base, a + 4, (uint32_t)v);
}
static void worker(PPCContext *ctx, uint8_t *base, uint32_t t) {
    (void)t;
    call_ext(ctx, base, 0x82f00030u, 7, 0, 0, 0, 0, 0); /* ExitThread */
    ctx->r[3] = 99; /* unreachable if ExitThread exits */
}
static void entry(PPCContext *ctx, uint8_t *base, uint32_t t) {
    int ok = 1;
    struct timespec a, b;
    (void)t;
    uint32_t heap = call_ext(ctx, base, 0x82f00080u, 0x40000,
                             0, 0, 0, 0, 0); /* ExAllocatePool */
    if (!heap) ok = 0;
    /* Absolute NT timeout in the past: immediate TIMEOUT,
     * not an EINVAL spin. */
    call_ext(ctx, base, 0x82f00000u, heap, 0, 0, 1, 0, 0);
    uint32_t ev = ld32(base, heap);
    struct timespec rt;
    clock_gettime(CLOCK_REALTIME, &rt);
    int64_t now_nt = ((int64_t)rt.tv_sec + 11644473600ll)
                     * 10000000ll + rt.tv_nsec / 100;
    st64(base, heap + 0x10u, (uint64_t)(now_nt - 10000000ll));
    clock_gettime(CLOCK_MONOTONIC, &a);
    uint32_t rc = call_ext(ctx, base, 0x82f00010u, ev, 0,
                           heap + 0x10u, 0, 0, 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    if (rc != 0x102u || b.tv_sec - a.tv_sec > 2) ok = 0;
    fprintf(stderr, "[test] abs-past rc=0x%x\n", rc);
    /* Absolute NT timeout 0.2s ahead: waits, then TIMEOUT. */
    st64(base, heap + 0x10u, (uint64_t)(now_nt + 2000000ll));
    clock_gettime(CLOCK_MONOTONIC, &a);
    rc = call_ext(ctx, base, 0x82f00010u, ev, 0, heap + 0x10u,
                  0, 0, 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    double el = (b.tv_sec - a.tv_sec)
              + (b.tv_nsec - a.tv_nsec) / 1e9;
    if (rc != 0x102u || el < 0.05 || el > 2) ok = 0;
    fprintf(stderr, "[test] abs-future rc=0x%x el=%.3f\n", rc, el);
    /* Worker exits via ExitThread: join must wake. */
    uint32_t th = call_ext(ctx, base, 0x82f00020u, 0, 0,
                           0x82002000u, 0, 0, 0);
    rc = call_ext(ctx, base, 0x82f00040u, th, 5000, 0, 0, 0, 0);
    if (!th || rc != 0) ok = 0;
    fprintf(stderr, "[test] join rc=%u\n", rc);
    /* GPU ring: padding + unknown opcode before MEM_WRITE
     * fence — fence must still land. */
    call_ext(ctx, base, 0x82f00070u, 0, 0, 0, 0, 0, 0);
    uint32_t ring = heap + 0x10000u, fence_addr = heap + 0x20000u;
    call_ext(ctx, base, 0x82f00050u, ring, 4, 0, 0, 0, 0);
    st32(base, ring, 0); /* padding */
    st32(base, ring + 4, (3u << 30) | (0x7fu << 8));
    st32(base, ring + 8, 0xdeadbeefu);
    st32(base, ring + 12, (3u << 30) | (1u << 16) | (0x3du << 8));
    st32(base, ring + 16, fence_addr);
    st32(base, ring + 20, 0x12345678u);
    st32(base, 0x7fc80000u + 0x1c5u * 4, 6); /* CP_RB_WPTR */
    call_ext(ctx, base, 0x82f00060u, 0, 0, 0, 0, 0, 0);
    uint32_t fence = ld32(base, fence_addr);
    if (fence != 0x12345678u) ok = 0;
    fprintf(stderr, "[test] fence=0x%08x\n", fence);
    fprintf(stderr, "[test] RESULT=%s\n", ok ? "PASS" : "FAIL");
    ctx->r[3] = ok ? 42 : 13;
}
AppleX360TitleInfo applex360_title_info = {
    AX360RT_TITLE_MAGIC, AX360RT_TITLE_VERSION,
    0x82001000, 0x82000000, 2, 0
};
AppleX360DispatchEntry applex360_dispatch_table[2] = {
    { 0x82001000, 0, 0 }, { 0x82002000, 0, 0 }
};
void applex360_set_runtime_hooks(const AppleX360RuntimeHooks *h) {
    hooks = *h;
}
__attribute__((constructor)) static void patch_dispatch(void) {
    Dl_info info;
    if (dladdr((void *)entry, &info) && info.dli_fbase) {
        uintptr_t fb = (uintptr_t)info.dli_fbase;
        applex360_dispatch_table[0].textOffset =
            (uint64_t)((uintptr_t)entry - fb);
        applex360_dispatch_table[1].textOffset =
            (uint64_t)((uintptr_t)worker - fb);
    }
}
"""
    IMPORTS = [
        {"thunkAddress": 0x82F00000 + i * 0x10, "ordinal": 0,
         "isFunction": True, "library": "xboxkrnl.exe", "name": n}
        for i, n in enumerate([
            "NtCreateEvent", "NtWaitForSingleObjectEx",
            "CreateThread", "ExitThread", "WaitForSingleObject",
            "VdInitializeRingBuffer", "VdBlockUntilGUIIdle",
            "VdInitializeEngines", "ExAllocatePool"])
    ]

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_hle_hang_fixes(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            exe, dylib = _compile_boot(
                td, self.GUEST, HangDiagnostics.HARNESS, self.IMPORTS)
            log = td / "hle.log"
            env = dict(os.environ, APPLEX360_CRASH_LOG=str(log))
            proc = subprocess.run(
                [str(exe), str(td / "basefile.pe"), str(dylib),
                 str(td / "imports.bin")],
                capture_output=True, text=True, timeout=30, env=env)
            assert proc.returncode == 0, proc.stdout + proc.stderr
            text = log.read_text()
            assert "[test] RESULT=PASS" in text, text[-3000:]


class VirtualMemory(unittest.TestCase):
    """Beta-91 SIGBUS at guestVA=0x60002000 (heap arena end +
    0x2000) after NtAllocateVirtualMemory: reserve/commit were
    squeezed into the 512MiB bump heap, alloc_type ignored, and
    hle_alloc headers clobbered the previous block's tail."""

    GUEST = r"""
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "ax360rt.h"
#include <dlfcn.h>
static AppleX360RuntimeHooks hooks;
static uint32_t call_ext(PPCContext *ctx, uint8_t *base,
                         uint32_t thunk, uint32_t a0, uint32_t a1,
                         uint32_t a2, uint32_t a3, uint32_t a4,
                         uint32_t a5) {
    ctx->r[3] = a0; ctx->r[4] = a1; ctx->r[5] = a2;
    ctx->r[6] = a3; ctx->r[7] = a4; ctx->r[8] = a5;
    hooks.external(ctx, base, thunk);
    return (uint32_t)ctx->r[3];
}
static void st32(uint8_t *base, uint32_t a, uint32_t v) {
    base[a] = v >> 24; base[a+1] = v >> 16;
    base[a+2] = v >> 8; base[a+3] = v;
}
static uint32_t ld32(uint8_t *base, uint32_t a) {
    return (base[a] << 24) | (base[a+1] << 16)
         | (base[a+2] << 8) | base[a+3];
}
#define THUNK(i) (0x82f00000u + (i) * 0x10u)
static void entry(PPCContext *ctx, uint8_t *base, uint32_t t) {
    int ok = 1;
    uint32_t rc, addr, size;
    (void)t;
    uint32_t heap = call_ext(ctx, base, THUNK(3), 0x10000,
                             0, 0, 0, 0, 0); /* ExAllocatePool */
    if (!heap) ok = 0;
    /* Heap header must not clobber previous payload tail. */
    uint32_t a = call_ext(ctx, base, THUNK(3), 64, 0, 0, 0, 0, 0);
    st32(base, a + 60, 0xcafebabeu);
    uint32_t b = call_ext(ctx, base, THUNK(3), 64, 0, 0, 0, 0, 0);
    if (!a || !b || ld32(base, a + 60) != 0xcafebabeu) ok = 0;
    /* Free + reuse + free again (magic restored on reuse). */
    call_ext(ctx, base, THUNK(4), a, 0, 0, 0, 0, 0); /* ExFreePool */
    uint32_t c = call_ext(ctx, base, THUNK(3), 32, 0, 0, 0, 0, 0);
    call_ext(ctx, base, THUNK(4), c, 0, 0, 0, 0, 0);
    uint32_t d = call_ext(ctx, base, THUNK(3), 32, 0, 0, 0, 0, 0);
    if (!c || !d) ok = 0;
    /* Reserve 256MiB large pages: costs no heap, lands in the
     * 64KiB window at/above the old arena end. */
    st32(base, heap, 0);
    st32(base, heap + 4, 0x10000000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x2000u | 0x20000000u, 0x04, 0, 0);
    addr = ld32(base, heap);
    size = ld32(base, heap + 4);
    fprintf(stderr, "[test] reserve rc=0x%x addr=0x%08x "
                    "size=0x%x\n", rc, addr, size);
    if (rc != 0 || addr < 0x60000000u || size != 0x10000000u)
        ok = 0;
    /* Commit a subrange, write/read it (the beta-91 fault). */
    st32(base, heap, addr + 0x10000u);
    st32(base, heap + 4, 0x2000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x1000u | 0x20000000u, 0x04, 0, 0);
    if (rc != 0) ok = 0;
    st32(base, addr + 0x12000u, 0xdeadbeefu);
    if (ld32(base, addr + 0x12000u) != 0xdeadbeefu) ok = 0;
    /* Re-commit must not wipe live data. */
    st32(base, heap, addr + 0x10000u);
    st32(base, heap + 4, 0x2000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x1000u | 0x20000000u, 0x04, 0, 0);
    if (rc != 0 || ld32(base, addr + 0x12000u) != 0xdeadbeefu)
        ok = 0;
    /* Release whole reservation, reserve again. */
    st32(base, heap, addr);
    st32(base, heap + 4, 0);
    rc = call_ext(ctx, base, THUNK(1), heap, heap + 4,
                  0x8000u, 0, 0, 0); /* NtFreeVirtualMemory */
    if (rc != 0) ok = 0;
    st32(base, heap, 0);
    st32(base, heap + 4, 0x10000000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x3000u | 0x20000000u, 0x04, 0, 0);
    addr = ld32(base, heap);
    fprintf(stderr, "[test] re-reserve+commit rc=0x%x "
                    "addr=0x%08x\n", rc, addr);
    if (rc != 0 || addr < 0x60000000u) ok = 0;
    st32(base, addr + 0x2000u, 0x12345678u);
    if (ld32(base, addr + 0x2000u) != 0x12345678u) ok = 0;
    /* Plain 4KiB-window allocation. */
    st32(base, heap, 0);
    st32(base, heap + 4, 0x3000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x3000u, 0x04, 0, 0);
    addr = ld32(base, heap);
    fprintf(stderr, "[test] small rc=0x%x addr=0x%08x\n",
            rc, addr);
    if (rc != 0 || !addr || addr >= 0x40000000u) ok = 0;
    st32(base, addr + 0x2000u, 0xabcdef01u);
    if (ld32(base, addr + 0x2000u) != 0xabcdef01u) ok = 0;
    /* Unaligned fixed want: allocation must cover the tail
     * [want, want+size), not just addr+rounded(size). */
    st32(base, heap, 0x20001234u);
    st32(base, heap + 4, 0x1000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x3000u, 0x04, 0, 0);
    addr = ld32(base, heap); size = ld32(base, heap + 4);
    if (rc != 0 || addr != 0x20001000u || size < 0x2000u) ok = 0;
    st32(base, 0x20001234u + 0xFFCu, 0xfeedfaceu);
    if (ld32(base, 0x20001234u + 0xFFCu) != 0xfeedfaceu) ok = 0;
    /* Exact reported address shape: commit at 0x60002000. */
    st32(base, heap, 0x60002000u);
    st32(base, heap + 4, 0x1000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x1000u | 0x20000000u, 0x04, 0, 0);
    if (rc != 0) ok = 0;
    st32(base, 0x60002000u, 0x60002000u);
    if (ld32(base, 0x60002000u) != 0x60002000u) ok = 0;
    /* Beta-97 crash shape: 0x60000000/0x840000 RELEASE then
     * access at +0x672cc. Ownership must stop duplicate
     * reserves and over-wide releases unmapping live pages. */
    {
        uint32_t seg, seg2, info = heap + 0x100;
        /* Drop the 256MiB reservation so the segment lands at
         * the exact crash base 0x60000000. */
        st32(base, heap, 0x60000000u);
        st32(base, heap + 4, 0);
        rc = call_ext(ctx, base, THUNK(1), heap, heap + 4,
                      0x8000u, 0, 0, 0);
        if (rc != 0) ok = 0;
        /* Fresh large segment (first-fit may reuse a hole). */
        st32(base, heap, 0);
        st32(base, heap + 4, 0x840000u);
        rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                      0x3000u | 0x20000000u, 0x04, 0, 0);
        seg = ld32(base, heap);
        if (rc != 0 || !seg) ok = 0;
        st32(base, seg + 0x672ccu, 0x600672ccu);
        /* Duplicate reserve of exact range must conflict and
         * leave the live page alone. */
        st32(base, heap, seg);
        st32(base, heap + 4, 0x840000u);
        rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                      0x3000u | 0x20000000u, 0x04, 0, 0);
        if (rc == 0) ok = 0;
        if (ld32(base, seg + 0x672ccu) != 0x600672ccu) ok = 0;
        /* Adjacent segment, then over-wide release crossing
         * into it must fail and unmap nothing. */
        st32(base, heap, 0);
        st32(base, heap + 4, 0x100000u);
        rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                      0x3000u | 0x20000000u, 0x04, 0, 0);
        seg2 = ld32(base, heap);
        if (rc != 0 || !seg2) ok = 0;
        st32(base, seg2 + 0x1000u, 0xabcdef02u);
        st32(base, heap, seg);
        st32(base, heap + 4, 0x840000u + 0x100000u);
        rc = call_ext(ctx, base, THUNK(1), heap, heap + 4,
                      0x8000u, 0, 0, 0);
        if (rc == 0) ok = 0;
        if (ld32(base, seg + 0x672ccu) != 0x600672ccu) ok = 0;
        if (ld32(base, seg2 + 0x1000u) != 0xabcdef02u) ok = 0;
        /* Query must name the owning region, bounded size. */
        rc = call_ext(ctx, base, THUNK(6), seg + 0x672ccu, info,
                      0, 0, 0, 0); /* NtQueryVirtualMemory */
        if (rc != 0 || ld32(base, info + 4) != seg) ok = 0;
        if (ld32(base, info + 12) > 0x840000u) ok = 0;
        if (ld32(base, info + 16) != 0x1000u) ok = 0;
        /* Free of unallocated range must fail, not unmap. */
        st32(base, heap, 0x78000000u);
        st32(base, heap + 4, 0x100000u);
        rc = call_ext(ctx, base, THUNK(1), heap, heap + 4,
                      0x8000u, 0, 0, 0);
        if (rc == 0) ok = 0;
        /* Exact release succeeds, writes back base/size, and
         * the neighbour stays live. */
        st32(base, heap, seg);
        st32(base, heap + 4, 0x840000u);
        rc = call_ext(ctx, base, THUNK(1), heap, heap + 4,
                      0x8000u, 0, 0, 0);
        if (rc != 0 || ld32(base, heap) != seg
            || ld32(base, heap + 4) != 0x840000u) ok = 0;
        if (ld32(base, seg2 + 0x1000u) != 0xabcdef02u) ok = 0;
        /* MmQueryStatistics: Length in, title virtual out. */
        st32(base, info, 104);
        rc = call_ext(ctx, base, THUNK(5), info, 0, 0, 0, 0, 0);
        if (rc != 0 || ld32(base, info) != 104
            || ld32(base, info + 4) != 0x20000u
            || ld32(base, info + 16) == 0) ok = 0;
    }
    /* Huge size must fail, not wrap. */
    st32(base, heap, 0);
    st32(base, heap + 4, 0xfffff000u);
    rc = call_ext(ctx, base, THUNK(0), heap, heap + 4,
                  0x3000u | 0x20000000u, 0x04, 0, 0);
    if (rc == 0) ok = 0;
    fprintf(stderr, "[test] RESULT=%s\n", ok ? "PASS" : "FAIL");
    ctx->r[3] = ok ? 42 : 13;
}
AppleX360TitleInfo applex360_title_info = {
    AX360RT_TITLE_MAGIC, AX360RT_TITLE_VERSION,
    0x82001000, 0x82000000, 1, 0
};
AppleX360DispatchEntry applex360_dispatch_table[1] = {
    { 0x82001000, 0, 0 }
};
void applex360_set_runtime_hooks(const AppleX360RuntimeHooks *h) {
    hooks = *h;
}
__attribute__((constructor)) static void patch_dispatch(void) {
    Dl_info info;
    if (dladdr((void *)entry, &info) && info.dli_fbase)
        applex360_dispatch_table[0].textOffset =
            (uint64_t)((uintptr_t)entry - (uintptr_t)info.dli_fbase);
}
"""
    IMPORTS = [
        {"thunkAddress": 0x82F00000 + i * 0x10, "ordinal": 0,
         "isFunction": True, "library": "xboxkrnl.exe", "name": n}
        for i, n in enumerate([
            "NtAllocateVirtualMemory", "NtFreeVirtualMemory",
            "NtProtectVirtualMemory", "ExAllocatePool",
            "ExFreePool", "MmQueryStatistics",
            "NtQueryVirtualMemory"])
    ]

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_virtual_memory(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            exe, dylib = _compile_boot(
                td, self.GUEST, HangDiagnostics.HARNESS, self.IMPORTS)
            log = td / "vm.log"
            env = dict(os.environ, APPLEX360_CRASH_LOG=str(log))
            proc = subprocess.run(
                [str(exe), str(td / "basefile.pe"), str(dylib),
                 str(td / "imports.bin")],
                capture_output=True, text=True, timeout=30, env=env)
            assert proc.returncode == 0, proc.stdout + proc.stderr
            text = log.read_text()
            assert "[test] RESULT=PASS" in text, text[-3000:]
            assert "NtAllocateVirtualMemory" in text, text[-3000:]



class PcrThreadBlock(unittest.TestCase):
    """Beta-93 device crash: SIGBUS guestVA=0x14c in
    sub_82d72360. That is inlined GetCurrentThreadId:
    lwz r11,0x100(r13) / lwz r3,0x14C(r11). r13 pointed at a
    zeroed PCR, so current_thread was NULL. Boot must hand the
    guest a real KPCR/KTHREAD/TLS: [r13]=tls, [r13+0x100]=
    kthread, [kthread+0x14C]=tid, [kthread+0x160]=last error,
    and HLE GetCurrentThreadId/SetLastError must agree with the
    fields guest code reads directly."""

    GUEST = r"""
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "ax360rt.h"
#include <dlfcn.h>
static AppleX360RuntimeHooks hooks;
static int fails;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "[test] FAIL %s line %d\n", #cond, __LINE__); \
    fails++; } } while (0)
static void entry(PPCContext *ctx, uint8_t *base, uint32_t target) {
    uint32_t pcr = (uint32_t)ctx->r[13];
    uint32_t kthread, tls;
    (void)target;
    if (ctx->r[4] == 0xBEEF) {
        /* Spawned guest thread: own PCR/KTHREAD/TLS, own tid,
         * stack bounds containing its r1 — not the main block. */
        int tfails = 0;
        uint32_t tkt = pcr ? PPC_LOAD32(base, pcr + 0x100) : 0;
        if (!pcr || pcr == PPC_LOAD32(base, 0x82001080u)) tfails++;
        if (!tkt || tkt == PPC_LOAD32(base, 0x82001084u)) tfails++;
        if (!tkt || PPC_LOAD32(base, tkt + 0x14C) == 1) tfails++;
        if (!pcr || !PPC_LOAD32(base, pcr)) tfails++;
        if (!tkt || PPC_LOAD32(base, tkt + 0x05C)
                        <= (uint32_t)ctx->r[1]) tfails++;
        if (!tkt || PPC_LOAD32(base, tkt + 0x060)
                        >= (uint32_t)ctx->r[1]) tfails++;
        hooks.external(ctx, base, 0x82f00000u);
        if (!tkt || ctx->r[3] != PPC_LOAD32(base, tkt + 0x14C))
            tfails++;
        PPC_STORE32(base, 0x82001088u, (uint32_t)tfails);
        PPC_STORE32(base, 0x8200108Cu, pcr);
        PPC_STORE32(base, 0x82001090u,
                    tkt ? PPC_LOAD32(base, tkt + 0x14C) : 0);
        PPC_STORE32(base, 0x82001094u, tkt);
        ctx->r[3] = tfails ? 7 : 42;
        return;
    }
    CHECK(pcr != 0);
    tls = PPC_LOAD32(base, pcr + 0x000);
    kthread = PPC_LOAD32(base, pcr + 0x100);
    CHECK(tls != 0);
    CHECK(kthread != 0);
    CHECK(PPC_LOAD32(base, tls + 0x10) == 0xFFFFFFFFu);
    CHECK(base[pcr + 0x10C] == 0);              /* current_cpu */
    CHECK(PPC_LOAD32(base, pcr + 0x2A8) == pcr + 0x100);
    /* The exact beta-93 fault shape, now through a real block. */
    CHECK(PPC_LOAD32(base, kthread + 0x14C) == 1);   /* main tid */
    CHECK(PPC_LOAD32(base, kthread + 0x160) == 0);   /* last err */
    CHECK(PPC_LOAD32(base, kthread + 0x05C) > (uint32_t)ctx->r[1]);
    CHECK(PPC_LOAD32(base, kthread + 0x060) < (uint32_t)ctx->r[1]);
    CHECK(PPC_LOAD32(base, kthread + 0x068) == tls);
    /* HLE identity must match the guest-visible fields. */
    hooks.external(ctx, base, 0x82f00000u); /* GetCurrentThreadId */
    CHECK(ctx->r[3] == 1);
    ctx->r[3] = 0x1234;
    hooks.external(ctx, base, 0x82f00010u); /* SetLastError */
    CHECK(PPC_LOAD32(base, kthread + 0x160) == 0x1234);
    hooks.external(ctx, base, 0x82f00020u); /* GetLastError */
    CHECK(ctx->r[3] == 0x1234);
    /* Guest writes the field directly; HLE must see it. */
    PPC_STORE32(base, kthread + 0x160, 0x5678);
    hooks.external(ctx, base, 0x82f00020u);
    CHECK(ctx->r[3] == 0x5678);
    /* Spawn a guest thread; it must get its OWN PCR/KTHREAD. */
    PPC_STORE32(base, 0x82001080u, pcr);
    PPC_STORE32(base, 0x82001084u, kthread);
    PPC_STORE32(base, 0x82001088u, 0xFF);
    ctx->r[3] = 0x820010f0u;  /* &handle */
    ctx->r[4] = 262144;       /* stack size */
    ctx->r[5] = 0x820010f4u;  /* &thread id */
    ctx->r[6] = 0;            /* startup */
    ctx->r[7] = 0x82001000u;  /* entry (this function) */
    ctx->r[8] = 0xBEEF;       /* context marker */
    ctx->r[9] = 0;            /* flags */
    hooks.external(ctx, base, 0x82f00030u); /* ExCreateThread */
    CHECK(ctx->r[3] == 0);
    ctx->r[3] = PPC_LOAD32(base, 0x820010f0u); /* handle */
    ctx->r[4] = 0; ctx->r[5] = 0; ctx->r[6] = 0; ctx->r[7] = 0;
    hooks.external(ctx, base, 0x82f00040u); /* KeWaitForSingleObject */
    CHECK(PPC_LOAD32(base, 0x82001088u) == 0);
    CHECK(PPC_LOAD32(base, 0x8200108Cu) != pcr);
    CHECK(PPC_LOAD32(base, 0x82001090u)
          == PPC_LOAD32(base, 0x820010f4u));
    CHECK(PPC_LOAD32(base, 0x82001090u) != 1);
    CHECK(PPC_LOAD32(base, 0x82001094u) != kthread);
    fprintf(stderr, "[test] RESULT=%s\n", fails ? "FAIL" : "PASS");
    ctx->r[3] = fails ? 7 : 42;
}
AppleX360TitleInfo applex360_title_info = {
    AX360RT_TITLE_MAGIC, AX360RT_TITLE_VERSION,
    0x82001000, 0x82000000, 1, 0
};
AppleX360DispatchEntry applex360_dispatch_table[1] = {
    { 0x82001000, 0, 0 }
};
void applex360_set_runtime_hooks(const AppleX360RuntimeHooks *h) {
    hooks = *h;
}
__attribute__((constructor)) static void patch_dispatch(void) {
    Dl_info info;
    if (dladdr((void *)entry, &info) && info.dli_fbase)
        applex360_dispatch_table[0].textOffset =
            (uint64_t)((uintptr_t)entry
                       - (uintptr_t)info.dli_fbase);
}
"""
    IMPORTS = [
        {"thunkAddress": 0x82F00000, "ordinal": 1040,
         "isFunction": True, "library": "xam.xex",
         "name": "GetCurrentThreadId"},
        {"thunkAddress": 0x82F00010, "ordinal": 0,
         "isFunction": True, "library": "xam.xex",
         "name": "SetLastError"},
        {"thunkAddress": 0x82F00020, "ordinal": 0,
         "isFunction": True, "library": "xam.xex",
         "name": "GetLastError"},
        {"thunkAddress": 0x82F00030, "ordinal": 13,
         "isFunction": True, "library": "xboxkrnl.exe",
         "name": "ExCreateThread"},
        {"thunkAddress": 0x82F00040, "ordinal": 0,
         "isFunction": True, "library": "xboxkrnl.exe",
         "name": "KeWaitForSingleObject"},
    ]

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_pcr_kthread_fields(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            exe, dylib = _compile_boot(
                td, self.GUEST, HangDiagnostics.HARNESS, self.IMPORTS)
            log = td / "pcr.log"
            env = dict(os.environ, APPLEX360_CRASH_LOG=str(log))
            proc = subprocess.run(
                [str(exe), str(td / "basefile.pe"), str(dylib),
                 str(td / "imports.bin")],
                capture_output=True, text=True, timeout=30, env=env)
            assert proc.returncode == 0, proc.stdout + proc.stderr
            text = log.read_text() + proc.stderr
            assert "[test] RESULT=PASS" in text, text[-3000:]
            assert "kthread=0x" in text, text[-3000:]
            assert "guest entry returned r3=0x0000002a" in text

    # Direct unit harness: includes the generated HLE C so the
    # static hle_make_pcr / hle_init_common / gpu_irq can be
    # driven into the two beta-94 edge cases (allocation failure
    # mid-PCR, preset main-thread r1) plus GPU IRQ ownership.
    UNIT = r"""
#if defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "ax360rt_hle.c"
_Thread_local Ax360Recovery *ax360rt_recovery_tls;
static PPCContext irq_ctx;
static int irq_calls;
void ax360rt_call_indirect(PPCContext *ctx, uint8_t *base,
                           uint32_t target) {
    (void)base; (void)target;
    irq_ctx = *ctx;
    irq_calls++;
}
static int fails;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "[test] FAIL %s line %d\n", #cond, __LINE__); \
    fails++; } } while (0)
int main(int argc, char **argv) {
    uint8_t *base = (uint8_t *)mmap(NULL, 0x100000000ull,
        PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return 90;
    if (argc < 2) return 91;
    if (strcmp(argv[1], "alloc-fail") == 0) {
        uint32_t pcr, reuse;
        hle_ensure_heap(base);
        /* Room for the 0x1000 PCR exactly, none for KTHREAD/TLS:
         * the old code returned that PCR with current_thread
         * NULL — the beta-93 fault shape. Must return 0 and
         * free the partial block (reuse succeeds despite the
         * bump pointer being at the heap end). */
        hle_heap_next = HLE_HEAP_SIZE - 0x1020;
        pcr = hle_make_pcr(base, 7, 0x50000000u, 0x100000u, 0);
        CHECK(pcr == 0);
        reuse = hle_alloc(base, 0x1000, 0x54455354u, 16);
        CHECK(reuse != 0);
        /* Bad stack descriptors are refused, not described. */
        CHECK(hle_make_pcr(base, 7, 0, 0x1000, 0) == 0);
        CHECK(hle_make_pcr(base, 7, 0xFFFFF000u, 0x2000, 0) == 0);
    } else if (strcmp(argv[1], "preset-r1") == 0) {
        PPCContext ctx;
        uint32_t pcr, kthread;
        memset(&ctx, 0, sizeof(ctx));
        hle_ensure_heap(base);
        /* Caller preset r1 (inside the committed heap) with a
         * sentinel on its stack: init must keep r1 and the
         * contents, and populate real KTHREAD stack bounds. */
        ctx.r[1] = 0x50000000u;
        PPC_STORE32(base, 0x50000000u, 0xDEADBEEFu);
        hle_init_common(&ctx, base);
        CHECK(ctx.r[1] == 0x50000000u);
        CHECK(PPC_LOAD32(base, 0x50000000u) == 0xDEADBEEFu);
        pcr = (uint32_t)ctx.r[13];
        CHECK(pcr != 0);
        kthread = pcr ? PPC_LOAD32(base, pcr + 0x100) : 0;
        CHECK(kthread != 0);
        CHECK(PPC_LOAD32(base, kthread + 0x14C) == 1);
        CHECK(PPC_LOAD32(base, kthread + 0x05C) == 0x50000070u);
        CHECK(PPC_LOAD32(base, kthread + 0x060) == 0x4FF00070u);
        CHECK(PPC_LOAD32(base, kthread + 0x064) == 0x50000070u - 240);
        CHECK(PPC_LOAD32(base, pcr) != 0); /* tls */
    } else if (strcmp(argv[1], "gpu-irq") == 0) {
        uint32_t pcr, kthread;
        hle_ensure_heap(base);
        gpu.base = base;
        gpu.irq_callback = 0x82001000u;
        gpu.irq_context = 0x1234;
        gpu_irq(0);
        CHECK(irq_calls == 1);
        pcr = (uint32_t)irq_ctx.r[13];
        CHECK(pcr != 0);
        kthread = pcr ? PPC_LOAD32(base, pcr + 0x100) : 0;
        CHECK(kthread != 0);
        CHECK(PPC_LOAD32(base, kthread + 0x14C) == 0xFFFEu);
        CHECK(PPC_LOAD32(base, pcr) != 0); /* tls */
        CHECK(PPC_LOAD32(base, kthread + 0x05C)
              > (uint32_t)irq_ctx.r[1]);
        CHECK(PPC_LOAD32(base, kthread + 0x060)
              < (uint32_t)irq_ctx.r[1]);
        CHECK(irq_ctx.r[3] == 0);      /* source */
        CHECK(irq_ctx.r[4] == 0x1234); /* context */
        /* Persistent ownership: same PCR on the next IRQ. */
        gpu_irq(1);
        CHECK(irq_calls == 2);
        CHECK((uint32_t)irq_ctx.r[13] == pcr);
        CHECK(irq_ctx.r[3] == 1);
    } else return 92;
    fprintf(stderr, "[test] RESULT=%s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
"""

    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_pcr_edge_cases(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "unit.c").write_text(self.UNIT)
            exe = td / "pcr-unit"
            proc = subprocess.run(
                ["cc", "-std=c11", "-I", str(RUNTIME_DIR),
                 str(td / "unit.c"), "-o", str(exe),
                 "-lpthread", "-lm", "-ldl"],
                capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr[-3000:]
            for mode in ("alloc-fail", "preset-r1", "gpu-irq"):
                proc = subprocess.run(
                    [str(exe), mode], capture_output=True,
                    text=True, timeout=30)
                assert proc.returncode == 0, (
                    mode, proc.stdout, proc.stderr[-3000:])
                assert "[test] RESULT=PASS" in proc.stderr, (
                    mode, proc.stderr[-3000:])
            # The alloc-fail path must log loudly, not silently.
            proc = subprocess.run(
                [str(exe), "alloc-fail"], capture_output=True,
                text=True, timeout=30)
            assert "refusing incomplete PCR" in proc.stderr


if __name__ == "__main__":
    unittest.main()
