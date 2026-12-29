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
                       "ax360rt_crash_status",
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
        project = (ROOT / "guest/project.yml").read_text()
        assert "UIFileSharingEnabled: true" in project
        assert "LSSupportsOpeningDocumentsInPlace: true" in project


if __name__ == "__main__":
    unittest.main()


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
            (b".text", 0x100, 0x1000, 0x100, 0x1000),
            (b".reloc", 0x10000, 0x2000, 0x10000, 0x2000),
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
            (b".text", 0x100, 0x1000, 0x100, 0x1000),
            (b".reloc", 0x10000, 0x2000, 0x10000, 0x2000)]):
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
        "segv": ("SIGSEGV", "guestVA=0x82020000",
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
        "thread": ("SIGSEGV", "guestVA=0x82020000",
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
