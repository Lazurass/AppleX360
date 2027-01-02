import subprocess, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

class MetalGlue(unittest.TestCase):
    def test_own_glue_files_and_abi(self):
        h = (ROOT/"rexglue/metal-glue/include/applex360/metal_bridge.h").read_text()
        for fn in ["ax360_metal_bridge_create","ax360_metal_bridge_present",
                   "ax360_metal_bridge_frames_presented"]:
            self.assertIn(fn, h)
        mm = (ROOT/"rexglue/metal-glue/src/metal_bridge.mm").read_text()
        self.assertIn("CAMetalLayer", mm)
        self.assertIn("original code", mm)
        for bad in ["ibuhs","PortLibrary","SleepingDogs"]:
            self.assertNotIn(bad, mm)  # no copied glue markers

    def test_guest_cmake_loud_inputs(self):
        c = (ROOT/"rexglue/guest-app/CMakeLists.txt").read_text()
        for v in ["GENERATED_DIR","REXGLUE_IOS_BUILD","METAL_DRIVER","MOLTENVK_IOS"]:
            self.assertIn(v, c)
        self.assertIn("FATAL_ERROR", c)
        self.assertIn("Frameworks/librexgpu-xenos-metal.dylib", c)
        self.assertIn("-O1", c)

    def test_codegen_wiring(self):
        s = ROOT/"tools/rexglue_codegen.sh"
        subprocess.run(["sh","-n",str(s)], check=True)
        t = s.read_text()
        self.assertIn("cmake -S rexglue/metal-glue", t)
        self.assertIn("cmake -S rexglue/guest-app", t)
        self.assertIn("playable:false", t)
        self.assertNotIn("glue not yet written", t)
        self.assertNotIn("still to land", t)

if __name__ == "__main__":
    unittest.main()
