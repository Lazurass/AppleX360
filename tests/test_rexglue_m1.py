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
        self.assertNotIn("METAL_DRIVER", text)  # Claude pivot
        self.assertNotIn("metal-glue", text)
        self.assertIn("out/ios-arm64", text)  # REX_OUTPUT_DIR
        self.assertIn("librexgpu-xenos-vulkan.dylib", text)
        self.assertIn("MoltenVK.framework", text)  # GPT P0 embedded framework
        self.assertNotIn('cp "$MOLTENVK_DYNAMIC" "$FW/libMoltenVK.dylib"', text)
        self.assertIn("nm -u", text); self.assertIn("lipo -info", text)
        self.assertIn("otool -L", text)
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
        self.assertIn("add_library(Vulkan::MoltenVK INTERFACE IMPORTED", t)  # no duplicate link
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


class TestVulkanPivot(unittest.TestCase):
    def test_guest_cmake_and_main(self):
        c = (ROOT / "rexglue/guest-app/CMakeLists.txt").read_text()
        for s in ('add_subdirectory("${REXSDK_DIR}" rexglue-sdk)',
                  'include("${GENERATED_DIR}/sources.cmake")',
                  "add_library(gen OBJECT ${GENERATED_SOURCES})",
                  "target_link_libraries(gen PRIVATE rex::sdk)",
                  "rexglue_apply_target_settings(gen)",
                  "rexglue_apply_recomp_settings(gen",
                  "add_executable(Guest MACOSX_BUNDLE",
                  "SDL3::SDL3",
                  "add_dependencies(Guest rexgpu-xenos-vulkan rexapu-sdl3 rexhid-sdl3 rexui-sdl3)",
                  "BUILD_WITH_INSTALL_RPATH ON",
                  'INSTALL_RPATH "@executable_path/Frameworks"'):
            self.assertIn(s, c)
        self.assertNotIn("METAL_DRIVER", c)
        self.assertNotIn("metal-glue", c)
        m = (ROOT / "rexglue/guest-app/main.cpp.in").read_text()
        for s in ("SDL3/SDL_main.h", "rex/app/title_app.h",
                  "@GENERATED_PREFIX@_init.h", "rex::app::TitleApp",
                  "kPPCImageConfig", "REX_TITLE_APP(App)"):
            self.assertIn(s, m)
    def test_patch_0004_loader(self):
        p = ROOT / "rexglue/patches/0004-ios-vulkan-moltenvk-loader.patch"
        t = p.read_text()
        for s in ("BSD-3", "0834472ee354e10b90555019c89a921dc14369f0",
                  "rex/platform/file.h", "REX_PLATFORM_IOS",
                  "GetExecutableFolder()", "Frameworks/MoltenVK.framework/MoltenVK",
                  "git apply --check verified"):
            self.assertIn(s, t)


class TestGptReview(unittest.TestCase):
    def test_entitlements_both(self):
        e=(ROOT/"rexglue/guest-app/Guest.entitlements").read_text()
        self.assertIn("extended-virtual-addressing",e)
        self.assertIn("increased-memory-limit",e)
    def test_input_bridge_and_confidence(self):
        self.assertIn("InputBridge.publishTouch",(ROOT/"guest/Sources/Guest/GuestView.swift").read_text())
        self.assertIn("releaseAll",(ROOT/"guest/Sources/Guest/InputBridge.swift").read_text())
        self.assertIn("confidence",(ROOT/"rexglue/tools/auto_manifest.py").read_text())
        self.assertIn("--iso",(ROOT/"rexglue/tools/verify_inputs.py").read_text())
