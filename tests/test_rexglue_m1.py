import hashlib, subprocess, sys, unittest
from pathlib import Path
sys.path.insert(0, "rexglue/tools")
from verify_inputs import verify

ROOT = Path(__file__).resolve().parent.parent

class VerifyInputs(unittest.TestCase):
    def _xex(self, tmp, magic=b"XEX2"):
        p = Path(tmp) / "default.xex"
        p.write_bytes(magic + b"\0" * 100)
        return p, hashlib.sha256(p.read_bytes()).hexdigest()

    def test_ok(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            xex, sha = self._xex(t)
            self.assertEqual(verify(xex, {"xex_sha256": sha, "title_id": "415608EC"}), [])

    def test_hash_mismatch_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            xex, _ = self._xex(t)
            errs = verify(xex, {"xex_sha256": "b" * 64, "title_id": "415608EC"})
            self.assertTrue(any("mismatch" in e for e in errs))

    def test_non_xex_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            xex, sha = self._xex(t, magic=b"MZ\0\0")
            errs = verify(xex, {"xex_sha256": sha, "title_id": "415608EC"})
            self.assertTrue(any("XEX2" in e for e in errs))

class M1Scaffolding(unittest.TestCase):
    def test_codegen_script_syntax_and_loud_stages(self):
        s = ROOT / "tools/rexglue_codegen.sh"
        subprocess.run(["sh", "-n", str(s)], check=True)
        text = s.read_text()
        self.assertIn("playable:false", text)
        self.assertIn('sdk_version = "0.13.1"', text)  # pin guard
        self.assertIn("--branch v0.13.1", text)        # verified tag
        self.assertIn("codegen manifest.toml", text)   # real CLI form
        self.assertIn("rexglue-sdk-0.13.1-mac-arm64.zip", text)  # prebuilt tool
        self.assertNotIn("--preset mac-arm64", text)  # needs Vulkan SDK
        self.assertIn("run_logged", text)              # annotation tails
        self.assertIn("rexgpu-xenos-vulkan", text)     # runtime targets
        self.assertIn("MoltenVK-ios.tar", text)        # verified asset
        # Run #23: tar nests MoltenVK/MoltenVK/static/... — locate via
        # find, never the guessed fixed path that failed.
        self.assertIn("find_moltenvk", text)
        self.assertIn("*/static/MoltenVK.xcframework/ios-arm64/libMoltenVK.a",
                      text)
        self.assertNotIn("moltenvk/static/MoltenVK.xcframework", text)
        self.assertIn("REXGLUE_IOS_MOLTENVK_LIBRARY", text)
        self.assertIn("libiconv.tbd", text)
        self.assertIn("rexglue/guest-app", text)       # own guest CMake
        self.assertIn("rexglue/metal-glue", text)      # own glue
        self.assertNotIn("--manifest", text)           # old guessed CLI gone

    def test_template_is_private_and_game_free(self):
        t = (ROOT / "rexglue/private-ci/template-workflow.yml").read_text()
        self.assertIn("PRIVATE", t)
        self.assertIn("macos-26", t)
        self.assertNotIn("releases", t)  # private artifact, never published


    def test_build_guest_always_regenerates_manifest(self):
        # Run #22: stale committed manifest (hyphenated name) shadowed the
        # generator fix. build-guest must overwrite, never if-missing.
        s = ROOT / "rexglue/private-ci/build-guest.sh"
        subprocess.run(["sh", "-n", str(s)], check=True)
        text = s.read_text()
        self.assertIn("ALWAYS regenerate", text)
        self.assertNotIn("if [ ! -f game/manifest.toml ]", text)
        self.assertIn("auto_manifest.py", text)

    def test_no_generated_code_in_public_tree(self):
        for p in (ROOT / "rexglue").rglob("*"):
            self.assertNotIn(p.suffix, {".xex", ".iso"}, str(p))

if __name__ == "__main__":
    unittest.main()

class TestDriverAndPatches(unittest.TestCase):
    def test_driver_script_pin_and_loud(self):
        s = (ROOT / "tools/build_xenios_driver.sh").read_text()
        self.assertIn("0761cac73829cbb7dc2b85ba4060fe01e6d4bb27", s)
        self.assertIn("librexgpu-xenos-metal.dylib", s)
        self.assertIn("fail ", s)
        self.assertIn("build_xenios_driver.sh",
                      (ROOT / "tools/rexglue_codegen.sh").read_text())
        # Pin is off default-branch history: both scripts must fetch the
        # exact SHA, not clone+checkout (private run #19 failure).
        for name in ("tools/build_xenios_driver.sh",
                     "tools/rexglue_codegen.sh"):
            t = (ROOT / name).read_text()
            self.assertIn("fetch --depth 1 origin", t, name)
            self.assertNotIn("git clone https://github.com/xenios-jp/XeniOS",
                             t, name)
    def test_own_ios_platform_patch(self):
        p = ROOT / "rexglue/patches/0001-ios-platform.patch"
        self.assertTrue(p.exists())
        t = p.read_text()
        self.assertIn("ios-arm64", t)
        self.assertIn("BSD-3", t)
        # Regenerated against real v0.13.1 (run #24: invented context
        # failed git apply). Real context has linux-amd64/arm64 arms.
        self.assertIn('set(REX_PLATFORM "linux-${REX_TARGET_PROCESSOR}")', t)
        self.assertIn("@@ -191,6 +191,9 @@", t)
        self.assertIn("git apply --check verified", t)
        # Run #25: patch itself was fine; script passed "../../$p" from
        # build/toolchain/rexglue-sdk, resolving under build/ (missing
        # file). Patch path must be absolute, check verbose + tail.
        s = (ROOT / "tools/rexglue_codegen.sh").read_text()
        self.assertIn("ROOT_DIR=$(pwd -P)", s)
        self.assertIn('"$ROOT_DIR"/rexglue/patches/*.patch', s)
        self.assertIn('apply --check --verbose "$p"', s)
        self.assertIn('apply --reverse --check "$p"', s)
        self.assertNotIn('apply --check "../../$p"', s)
        self.assertNotIn('apply "../../$p"', s)
    def test_own_ios_moltenvk_static_patch(self):
        # Run #26: configure died at thirdparty/CMakeLists.txt:205
        # find_file(libMoltenVK.dylib REQUIRED) — iOS has only the
        # static libMoltenVK.a. Patch 0002 adds the iOS branch.
        p = ROOT / "rexglue/patches/0002-ios-moltenvk-static.patch"
        self.assertTrue(p.exists())
        t = p.read_text()
        self.assertIn("BSD-3", t)
        self.assertIn("0834472ee354e10b90555019c89a921dc14369f0", t)
        self.assertIn('CMAKE_SYSTEM_NAME STREQUAL "iOS"', t)
        self.assertIn("REXGLUE_IOS_MOLTENVK_LIBRARY", t)
        self.assertIn("add_library(Vulkan::MoltenVK STATIC IMPORTED", t)
        self.assertIn("git apply --check verified", t)
        # Real v0.13.1 context, not invented.
        self.assertIn("_moltenvk_dylib libMoltenVK.dylib", t)
    def test_own_ios_mach_vm_region_patch(self):
        # Run #27: 174/868 memory_posix.cpp — mach/mach_vm.h is
        # macOS-only, mach_vm_region undeclared on iOS (TARGET_OS_MAC
        # is set there too). Patch 0003 adds REX_PLATFORM_IOS and
        # uses vm_region_64; same latent bug in process_resources.
        p = ROOT / "rexglue/patches/0003-ios-mach-vm-region.patch"
        self.assertTrue(p.exists())
        t = p.read_text()
        self.assertIn("BSD-3", t)
        self.assertIn("0834472ee354e10b90555019c89a921dc14369f0", t)
        self.assertIn("REX_PLATFORM_IOS", t)
        self.assertIn("vm_region_64", t)
        self.assertIn("mach/vm_map.h", t)
        self.assertIn("git apply --check verified", t)
        self.assertIn("src/base/memory_posix.cpp", t)
        self.assertIn("src/base/process_resources_posix.cpp", t)
        # Annotation tail must surface FAILED/error lines, not just
        # the last lines (run #27 cause sat far above the tail).
        s = (ROOT / "tools/rexglue_codegen.sh").read_text()
        self.assertIn("FAILED:|error:", s)
        self.assertIn("grep -B2 -A6", s)

class TestXeniosSlang(unittest.TestCase):
    def test_driver_fetches_slang_and_logs(self):
        # Run #28: runtime passed, XeniOS host configure failed, no
        # cause in annotations. XeniOS configure FATALs without
        # slangc (XeniaHelpers.cmake); driver must fetch pinned
        # Slang first and surface CMake errors as annotations.
        s = (ROOT / "tools/build_xenios_driver.sh").read_text()
        self.assertIn("xenia-build.py slang", s)
        self.assertIn(".slang/*/bin/slangc", s)
        self.assertIn("run_logged", s)
        self.assertIn("CMake Error", s)
        # Codegen must not swallow driver ::error:: via $(...).
        c = (ROOT / "tools/rexglue_codegen.sh").read_text()
        self.assertIn("xenios-driver.err", c)
        self.assertNotIn("build_xenios_driver.sh build/toolchain/XeniOS | tail", c)
