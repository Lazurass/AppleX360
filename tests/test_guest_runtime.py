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
         "isFunction": True, "library": "xboxkrnl.exe", "name": ""},
        {"thunkAddress": 0x82002040, "ordinal": 7,
         "isFunction": False, "library": "xboxkrnl.exe",
         "name": "KeDebugMonitorData"},
        {"thunkAddress": 0x82F00000, "ordinal": 16,
         "isFunction": True, "library": "xboxkrnl.exe",
         "name": "ExAllocatePool"},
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
                       "ax360rt_boot", "APPLEX360_WEAK_STUBS"):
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
