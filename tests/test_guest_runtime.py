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
