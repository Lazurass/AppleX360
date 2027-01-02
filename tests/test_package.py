"""Guest IPA packaging + compile-export validation (synthetic).

No game code: fake chunks/basefile/app. Verifies the package is
structurally an unsigned IPA, honest manifest, entitlements kept,
signature stripped, partial exports refused loudly.
"""
import json
import os
import plistlib
import tempfile
import unittest
import zipfile

from x360.package import (PackageError, package_ipa, validate_export,
                          verify_ipa)
from x360.pipeline import Pipeline, StageNotBuilt


def make_export(root, chunks=3):
    os.makedirs(root)
    for name in ("lifted.h", "runtime.c", "hle.c", "basefile.pe"):
        with open(os.path.join(root, name), "wb") as f:
            f.write(b"MZ synthetic" if name == "basefile.pe"
                    else f"/* synthetic {name} */\n".encode())
    names = []
    for i in range(chunks):
        name = f"lifted-{i}.c"
        names.append(name)
        with open(os.path.join(root, name), "w") as f:
            f.write("void sub_82000000(void) {}\n")
    manifest = {
        "format": 1, "functions": 42, "unimplemented": 0,
        "weakStubs": False,
        "chunks": [{"file": n, "functions": 500,
                        "bytes": os.path.getsize(os.path.join(root, n))}
                   for n in names],
    }
    with open(os.path.join(root, "compile-manifest.json"), "w") as f:
        json.dump(manifest, f)
    return root


def make_app(root, signed=True):
    app = os.path.join(root, "Guest.app")
    os.makedirs(app)
    info = {"CFBundleExecutable": "Guest",
            "CFBundleIdentifier": "com.lazura.applex360.guest",
            "CFBundleDisplayName": "Guest",
            "CFBundleName": "Guest"}
    with open(os.path.join(app, "Info.plist"), "wb") as f:
        plistlib.dump(info, f)
    exe = os.path.join(app, "Guest")
    with open(exe, "wb") as f:
        f.write(b"\xcf\xfa\xed\xfe synthetic macho")
    os.chmod(exe, 0o755)
    if signed:
        sig = os.path.join(app, "_CodeSignature")
        os.makedirs(sig)
        with open(os.path.join(sig, "CodeResources"), "w") as f:
            f.write("fake")
        with open(os.path.join(app, "embedded.mobileprovision"),
                  "w") as f:
            f.write("fake")
    return app


class PackageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.export = make_export(
            os.path.join(self.tmp.name, "Deadpool-USA-compile-export"))
        self.app = make_app(self.tmp.name)

    def test_validate_export_ok(self):
        facts = validate_export(self.export)
        self.assertEqual(len(facts["chunks"]), 3)
        self.assertEqual(facts["functions"], 42)
        self.assertFalse(facts["weak_stubs"])

    def test_validate_export_missing_chunk_refused(self):
        os.remove(os.path.join(self.export, "lifted-1.c"))
        with self.assertRaises(PackageError):
            validate_export(self.export)

    def test_validate_export_corrupt_chunk_refused(self):
        with open(os.path.join(self.export, "lifted-0.c"), "a") as f:
            f.write("tampered")
        with self.assertRaises(PackageError):
            validate_export(self.export)

    def test_validate_export_extra_chunk_refused(self):
        with open(os.path.join(self.export, "lifted-99.c"), "w") as f:
            f.write("stale")
        with self.assertRaises(PackageError):
            validate_export(self.export)

    def test_validate_export_missing_basefile_refused(self):
        os.remove(os.path.join(self.export, "basefile.pe"))
        with self.assertRaises(PackageError):
            validate_export(self.export)

    def test_package_ipa_structure_and_honesty(self):
        data = os.path.join(self.tmp.name, "gamedata")
        os.makedirs(os.path.join(data, "sub"))
        with open(os.path.join(data, "sub", "level.dat"), "w") as f:
            f.write("synthetic")
        out = os.path.join(self.tmp.name, "Guest-unsigned.ipa")
        result = package_ipa(self.app, out, export_dir=self.export,
                             game_data=data, title="Deadpool",
                             bundle_id="com.lazura.applex360.guest.415608ec",
                             compiled=True)
        self.assertEqual(result["app"], "Guest.app")
        self.assertEqual(result["title"], "Deadpool")
        self.assertIn("_CodeSignature", result["stripped"])
        self.assertEqual(result["game_data_files"], 2)
        facts = verify_ipa(out)
        self.assertFalse(facts["manifest"]["playable"])
        self.assertTrue(facts["manifest"]["compiled_lifted_code"])
        self.assertEqual(
            facts["manifest"]["entitlements_required"],
            ["com.apple.developer.kernel.extended-virtual-addressing",
             "com.apple.developer.kernel.increased-memory-limit"])
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            self.assertIn("Payload/Guest.app/GameData/basefile.pe", names)
            self.assertIn(
                "Payload/Guest.app/GameData/sub/level.dat", names)
            self.assertFalse(any("_CodeSignature" in n for n in names))
            self.assertFalse(any("mobileprovision" in n for n in names))
            ent = plistlib.loads(
                zf.read("Payload/Guest.app/AppleX360.entitlements"))
            self.assertTrue(all(ent.values()))

    def test_package_refuses_overwrite_and_symlink_data(self):
        out = os.path.join(self.tmp.name, "Guest-unsigned.ipa")
        package_ipa(self.app, out, export_dir=self.export)
        with self.assertRaises(PackageError):
            package_ipa(self.app, out, export_dir=self.export)
        data = os.path.join(self.tmp.name, "linkdata")
        os.makedirs(data)
        os.symlink("/etc/passwd", os.path.join(data, "escape"))
        with self.assertRaises(PackageError):
            package_ipa(self.app, out, export_dir=self.export,
                        game_data=data, force=True)

    def test_linked_export_injects_guest_code(self):
        # Beta-100: linked export must package Frameworks/
        # GuestCode.dylib + imports.bin, never silently drop.
        import struct
        header = struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 6)
        with open(os.path.join(self.export, "GuestCode.dylib"),
                  "wb") as f:
            f.write(header + b"\x00" * 64)
        with open(os.path.join(self.export, "imports.bin"), "wb") as f:
            f.write(b"AXIM" + b"\x00" * 28)
        facts = validate_export(self.export)
        self.assertTrue(facts["linked"])
        out = os.path.join(self.tmp.name, "Guest-unsigned.ipa")
        package_ipa(self.app, out, export_dir=self.export)
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            self.assertIn(
                "Payload/Guest.app/Frameworks/GuestCode.dylib", names)
            self.assertIn(
                "Payload/Guest.app/GameData/imports.bin", names)
        self.assertTrue(verify_ipa(out, expect_linked=True)
                        ["manifest"]["linked"])
        # Claimed linked but imports gone: loud, no package.
        os.remove(os.path.join(self.export, "imports.bin"))
        with self.assertRaises(PackageError):
            validate_export(self.export)

    def test_pipeline_compile_package_stages(self):
        work = os.path.join(self.tmp.name, "work")
        os.makedirs(work)
        pipe = Pipeline("dump.iso", None, work)
        with self.assertRaises(StageNotBuilt):
            pipe.stage_compile()
        with self.assertRaises(StageNotBuilt):
            pipe.stage_package()
        # Export present but uncompiled: still loud, exact command.
        import shutil
        shutil.copytree(self.export,
                        os.path.join(work, "Deadpool-USA-compile-export"))
        with self.assertRaises(StageNotBuilt) as ctx:
            pipe.stage_compile()
        self.assertIn("compile_lifted.sh", str(ctx.exception))
        # Objects present: compile stage completes on evidence.
        obj = os.path.join(work, "Deadpool-USA-compile-export", "obj")
        os.makedirs(obj)
        for name in ("lifted-0", "lifted-1", "lifted-2",
                     "runtime", "hle"):
            with open(os.path.join(obj, name + ".o"), "wb") as fh:
                fh.write(b"\xcf\xfa\xed\xfe object")
        pipe.stage_compile()
        # Guest .app present: package stage produces a real IPA.
        import shutil as sh
        sh.copytree(self.app, os.path.join(work, "Guest.app"))
        pipe.stage_package()
        ipa = os.path.join(work, "Guest-unsigned.ipa")
        self.assertTrue(os.path.isfile(ipa))
        self.assertFalse(verify_ipa(ipa)["manifest"]["playable"])


if __name__ == "__main__":
    unittest.main()
