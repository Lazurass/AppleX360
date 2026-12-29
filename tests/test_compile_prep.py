"""Compile-test prep + headless link + template embed tests.

Synthetic export/app only — no game code. Proves the prep gate
catches partial/corrupt copies before a Mac/CI compile burn,
the headless harness actually links and boots a stub runtime,
and the embed script installs/verifies GuestTemplate.app while
refusing game-tainted templates.
"""
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from x360.compile_prep import PrepError, prep  # noqa: E402
from x360.package import PackageError  # noqa: E402


def make_export(base, chunks=3):
    """Tiny synthetic compile-export bundle."""
    export = os.path.join(base, "Synthetic-USA-compile-export")
    os.makedirs(export)
    files = {
        "lifted.h": "#pragma once\ntypedef struct PPCContext "
                    "{ unsigned r[32]; } PPCContext;\n",
        "runtime.c": "#include \"lifted.h\"\n#include <stdint.h>\n"
                     "#include <stddef.h>\n#include <stdio.h>\n"
                     "int applex360_boot(const uint8_t *image, "
                     "size_t n) { (void)image; "
                     "printf(\"synthetic boot %zu\\n\", n); "
                     "return 0; }\n",
        "hle.c": "#include \"lifted.h\"\n#include <stdint.h>\n"
                 "void applex360_hle_init(PPCContext *ctx, "
                 "uint8_t *base) { (void)ctx; (void)base; }\n",
    }
    chunk_entries = []
    for i in range(chunks):
        name = f"lifted-{i}.c"
        files[name] = (f"#include \"lifted.h\"\n"
                       f"int sub_8200000{i}(void) {{ return {i}; }}\n")
    for name, text in files.items():
        with open(os.path.join(export, name), "w") as f:
            f.write(text)
    for i in range(chunks):
        name = f"lifted-{i}.c"
        chunk_entries.append({
            "file": name, "functions": 1,
            "bytes": os.path.getsize(os.path.join(export, name))})
    with open(os.path.join(export, "basefile.pe"), "wb") as f:
        f.write(b"MZ" + b"\0" * 128)
    compile_manifest = {
        "format": 1, "functions": chunks, "instructions": chunks,
        "unimplemented": 0, "entry": "0x82000000",
        "imageBase": "0x82000000", "weakStubs": False,
        "sources": ["lifted.h"]
                   + [f"lifted-{i}.c" for i in range(chunks)]
                   + ["runtime.c", "hle.c"],
        "chunks": chunk_entries,
        "hle": {"functionImports": 1, "implemented": 1,
                "loudStubs": []},
    }
    with open(os.path.join(export, "compile-manifest.json"),
              "w") as f:
        json.dump(compile_manifest, f)
    entries = []
    for name in sorted(os.listdir(export)):
        full = os.path.join(export, name)
        with open(full, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        entries.append({"file": name,
                        "bytes": os.path.getsize(full),
                        "sha256": digest})
    with open(os.path.join(export, "export-manifest.json"),
              "w") as f:
        json.dump({"format": 1, "title": "Synthetic",
                   "region": "USA", "titleID": "00000000",
                   "playable": False, "functions": chunks,
                   "unimplemented": 0, "files": entries}, f)
    return export


def make_app(base, name, bundle_id):
    app = os.path.join(base, name)
    os.makedirs(app)
    exe = name[:-4]
    with open(os.path.join(app, exe), "wb") as f:
        f.write(b"\xcf\xfa\xed\xfe synthetic")
    os.chmod(os.path.join(app, exe), 0o755)
    with open(os.path.join(app, "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleExecutable": exe,
                       "CFBundleIdentifier": bundle_id,
                       "CFBundleName": exe}, f)
    return app


class CompilePrepTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ax360-prep-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.export = make_export(self.tmp)

    def test_prep_ready_with_hashes_and_sample(self):
        report = prep(self.export, sample=2)
        self.assertTrue(report["ready"])
        self.assertIn("not playable", report["verdict"])
        self.assertEqual(report["chunks"]["chunks"], 3)
        self.assertTrue(
            report["export_manifest"]["hashes_verified"])
        self.assertIn("runtime.c", report["sample"]["compiled"])
        self.assertTrue(any("guest-headless" in c
                            for c in report["next_commands"]))

    def test_corrupt_chunk_caught_by_hash(self):
        with open(os.path.join(self.export, "lifted-1.c"),
                  "a") as f:
            f.write("/* tampered same-ish */\n")
        with self.assertRaises(PrepError):
            prep(self.export)

    def test_missing_chunk_caught(self):
        os.remove(os.path.join(self.export, "lifted-2.c"))
        with self.assertRaises((PrepError, PackageError)):
            prep(self.export)

    def test_non_mz_basefile_caught(self):
        # Fix hashes so only the MZ check can fail.
        with open(os.path.join(self.export, "basefile.pe"),
                  "wb") as f:
            f.write(b"ZZ" + b"\0" * 128)
        manifest_path = os.path.join(self.export,
                                     "export-manifest.json")
        with open(manifest_path) as f:
            manifest = json.load(f)
        for entry in manifest["files"]:
            if entry["file"] == "basefile.pe":
                with open(os.path.join(self.export, "basefile.pe"),
                          "rb") as fh:
                    entry["sha256"] = hashlib.sha256(
                        fh.read()).hexdigest()
        with open(manifest_path, "w") as f:
            json.dump(manifest, f)
        with self.assertRaises(PrepError):
            prep(self.export)

    def test_sample_syntax_failure_caught(self):
        # Break a chunk, then refresh hashes/sizes so only the
        # sample compile can fail.
        path = os.path.join(self.export, "lifted-0.c")
        with open(path, "w") as f:
            f.write("this is not C at all ;;;\n")
        for manifest_name in ("compile-manifest.json",
                              "export-manifest.json"):
            mpath = os.path.join(self.export, manifest_name)
            with open(mpath) as f:
                manifest = json.load(f)
            for entry in manifest.get("chunks", []) + \
                    manifest.get("files", []):
                if entry.get("file") == "lifted-0.c":
                    entry["bytes"] = os.path.getsize(path)
                    with open(path, "rb") as fh:
                        entry["sha256"] = hashlib.sha256(
                            fh.read()).hexdigest()
            with open(mpath, "w") as f:
                json.dump(manifest, f)
        with self.assertRaises(PrepError):
            prep(self.export, sample=1)

    @unittest.skipUnless(shutil.which("cc") or shutil.which("clang"),
                         "needs a C compiler")
    def test_headless_link_and_boot(self):
        out = os.path.join(self.export, "guest-headless")
        proc = subprocess.run(
            ["sh", os.path.join(ROOT, "tools", "compile_lifted.sh"),
             "--dir", self.export, "--jobs", "2", "--opt", "0",
             "--link", out],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        boot = subprocess.run(
            [out, os.path.join(self.export, "basefile.pe")],
            capture_output=True, text=True)
        self.assertEqual(boot.returncode, 0,
                         boot.stdout + boot.stderr)
        self.assertIn("synthetic boot", boot.stdout)
        self.assertIn("bring-up only", boot.stderr)
        # Re-link: headless object must not duplicate-symbol.
        proc2 = subprocess.run(
            ["sh", os.path.join(ROOT, "tools", "compile_lifted.sh"),
             "--dir", self.export, "--jobs", "2", "--opt", "0",
             "--link", out],
            capture_output=True, text=True)
        self.assertEqual(proc2.returncode, 0,
                         proc2.stdout + proc2.stderr)


class EmbedTemplateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ax360-embed-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.builder = make_app(self.tmp, "AppleX360.app",
                                "com.lazura.applex360")
        self.guest = make_app(self.tmp, "Guest.app",
                              "com.lazura.applex360.guest")
        self.script = os.path.join(
            ROOT, "tools", "embed_guest_template.sh")

    def run_script(self, *args):
        env = dict(os.environ, GITHUB_SHA="testcommit123")
        return subprocess.run(["sh", self.script, *args],
                              capture_output=True, text=True,
                              env=env)

    def test_embed_verify_and_stamp(self):
        # Signature junk on the source must be stripped, and the
        # source itself left untouched.
        sig = os.path.join(self.guest, "_CodeSignature")
        os.makedirs(sig)
        with open(os.path.join(sig, "CodeResources"), "w") as f:
            f.write("junk")
        proc = self.run_script("--builder-app", self.builder,
                               "--guest-app", self.guest)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        dest = os.path.join(self.builder, "GuestTemplate.app")
        self.assertTrue(os.path.isfile(
            os.path.join(dest, "Info.plist")))
        self.assertFalse(os.path.exists(
            os.path.join(dest, "_CodeSignature")))
        self.assertTrue(os.path.exists(sig))  # source untouched
        with open(os.path.join(dest, "AX360Template.json")) as f:
            stamp = json.load(f)
        self.assertEqual(stamp["format"], 2)
        self.assertEqual(stamp["dispatch_format_version"], 2)
        self.assertEqual(stamp["template_commit"],
                         "testcommit123")
        self.assertEqual(len(stamp["runtime_build_id"]), 64)
        self.assertFalse(stamp["playable"])
        self.assertFalse(stamp["compiled_guest_code"])
        verify = self.run_script("--builder-app", self.builder,
                                 "--verify-only")
        self.assertEqual(verify.returncode, 0,
                         verify.stdout + verify.stderr)
        # Second embed without --force refuses.
        again = self.run_script("--builder-app", self.builder,
                                "--guest-app", self.guest)
        self.assertEqual(again.returncode, 2)

    def test_verify_only_without_template_stops(self):
        proc = self.run_script("--builder-app", self.builder,
                               "--verify-only")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no GuestTemplate.app", proc.stderr)

    def test_stale_stamp_verify_refused(self):
        proc = self.run_script("--builder-app", self.builder,
                               "--guest-app", self.guest)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        stamp_path = os.path.join(
            self.builder, "GuestTemplate.app",
            "AX360Template.json")
        with open(stamp_path) as f:
            stamp = json.load(f)
        stamp["format"] = 1
        with open(stamp_path, "w") as f:
            json.dump(stamp, f)
        verify = self.run_script("--builder-app", self.builder,
                                 "--verify-only")
        self.assertEqual(verify.returncode, 2)
        self.assertIn("stamp", verify.stderr)

    def test_game_tainted_template_refused(self):
        data = os.path.join(self.guest, "GameData")
        os.makedirs(data)
        with open(os.path.join(data, "basefile.pe"), "wb") as f:
            f.write(b"MZ")
        proc = self.run_script("--builder-app", self.builder,
                               "--guest-app", self.guest)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("game code/data", proc.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(self.builder, "GuestTemplate.app")))

    def test_dry_run_writes_nothing(self):
        proc = self.run_script("--builder-app", self.builder,
                               "--guest-app", self.guest,
                               "--dry-run")
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(self.builder, "GuestTemplate.app")))


if __name__ == "__main__":
    unittest.main()
