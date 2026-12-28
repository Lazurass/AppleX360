import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from x360.fetch import (CONST_SNAPSHOT_DWORDS, UNIFORM_BYTES,
                        FetchUnsupported, pack_uniforms)


def snapshot():
    # Distinct marker per region so offsets are provable.
    consts = ([0xA0000000 + i for i in range(1024)]      # VS ALU
              + [0xB0000000 + i for i in range(1024)]    # PS ALU
              + [0xC0000000 + i for i in range(8)]       # bools
              + [0xD0000000 + i for i in range(32)])     # loops
    fetch = [0xE0000000 + i for i in range(192)]
    return consts, fetch


class PackUniforms(unittest.TestCase):
    def test_size(self):
        consts, fetch = snapshot()
        self.assertEqual(len(consts), CONST_SNAPSHOT_DWORDS)
        self.assertEqual(len(pack_uniforms(consts, fetch, False)),
                         UNIFORM_BYTES)
        self.assertEqual(UNIFORM_BYTES, 5040)

    def test_vertex_stage_gets_vs_window(self):
        consts, fetch = snapshot()
        words = struct.unpack("<1260I",
                              pack_uniforms(consts, fetch, False))
        self.assertEqual(words[0], 0xA0000000)        # c0.x
        self.assertEqual(words[1023], 0xA0000000 + 1023)  # c255.w
        self.assertEqual(words[1024], 0xC0000000)     # bools[0].x
        self.assertEqual(words[1032], 0xD0000000)     # loops[0].x
        self.assertEqual(words[1064], 0xE0000000)     # fetch[0].x
        self.assertEqual(words[1255], 0xE0000000 + 191)

    def test_pixel_stage_gets_ps_window(self):
        consts, fetch = snapshot()
        words = struct.unpack("<1260I",
                              pack_uniforms(consts, fetch, True))
        self.assertEqual(words[0], 0xB0000000)
        self.assertEqual(words[1023], 0xB0000000 + 1023)
        # bool/loop/fetch windows shared with the vertex stage.
        self.assertEqual(words[1024], 0xC0000000)
        self.assertEqual(words[1032], 0xD0000000)
        self.assertEqual(words[1064], 0xE0000000)

    def test_short_snapshot_loud(self):
        consts, fetch = snapshot()
        with self.assertRaises(FetchUnsupported):
            pack_uniforms(consts[:-1], fetch, False)
        with self.assertRaises(FetchUnsupported):
            pack_uniforms(consts, fetch[:-1], True)


if __name__ == "__main__":
    unittest.main()
