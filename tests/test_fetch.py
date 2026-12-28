import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from x360.fetch import (FetchUnsupported, decode_indices,
                        decode_texture_fetch, decode_texture_rgba8,
                        decode_vertex, decode_vertex_fetch,
                        fetch_vertex, parse_draw, parse_set_constant,
                        swap_dword)


def tex_fetch(fmt=6, w=2, h=2, base=0x1000, pitch=0, tiled=0,
              endian=0, dimension=1):
    d0 = 2 | (pitch // 32 << 22) | (tiled << 31)
    d1 = fmt | (endian << 6) | base
    d2 = (w - 1) | ((h - 1) << 13)
    d3 = 0x688 << 1  # swizzle xyzw
    d5 = dimension << 9
    return decode_texture_fetch([d0, d1, d2, d3, 0, d5], slot=3)


class FetchTest(unittest.TestCase):
    def test_endian_modes(self):
        self.assertEqual(swap_dword(0x11223344, 0), 0x11223344)
        self.assertEqual(swap_dword(0x11223344, 1), 0x22114433)
        self.assertEqual(swap_dword(0x11223344, 2), 0x44332211)
        self.assertEqual(swap_dword(0x11223344, 3), 0x33441122)

    def test_vertex_fetch_constant(self):
        f = decode_vertex_fetch(0x10003, (64 << 2) | 2, slot=5)
        self.assertTrue(f.valid)
        self.assertEqual((f.address, f.size_dwords, f.endian),
                         (0x10000, 64, 2))

    def test_texture_fetch_constant(self):
        f = tex_fetch(fmt=18, w=256, h=128, base=0xABCD000,
                      pitch=256, tiled=1, endian=1)
        self.assertTrue(f.valid)
        self.assertEqual((f.format, f.width, f.height, f.pitch_texels),
                         (18, 256, 128, 256))
        self.assertTrue(f.tiled)
        self.assertEqual(f.base_address, 0xABCD000)
        self.assertEqual(f.swizzle, 0x688)

    def test_decode_vertex_formats(self):
        self.assertEqual(
            decode_vertex(struct.pack("<3f", 1, 2, 3), 57),
            (1.0, 2.0, 3.0, 1.0))
        self.assertEqual(decode_vertex(bytes([255, 0, 128, 255]), 6),
                         (1.0, 0.0, 128 / 255, 1.0))
        half = struct.pack("<2e", 0.5, -2.0)
        self.assertEqual(decode_vertex(half, 31), (0.5, -2.0, 0.0, 1.0))
        with self.assertRaises(FetchUnsupported):
            decode_vertex(b"\0\0\0\0", 18)  # DXT1 is not a vertex fmt

    def test_fetch_vertex_stride_endian(self):
        mem = bytearray(0x20000)
        # two float3 verts, stride 4 dwords, endian 8in32 (BE floats)
        for i, xyz in enumerate([(1, 2, 3), (4, 5, 6)]):
            for j, v in enumerate(xyz):
                struct.pack_into(">f", mem, 0x10000 + i * 16 + j * 4, v)
        f = decode_vertex_fetch(0x10003, (64 << 2) | 2)
        self.assertEqual(fetch_vertex(mem, f, 1, 57, 4),
                         (4.0, 5.0, 6.0, 1.0))
        with self.assertRaises(FetchUnsupported):
            fetch_vertex(mem, f, 100, 57, 4)  # past fetch size

    def test_texture_linear_8888(self):
        mem = bytearray(0x2000)
        mem[0x1000:0x1010] = bytes(range(16))
        w, h, rgba = decode_texture_rgba8(mem, tex_fetch())
        self.assertEqual((w, h), (2, 2))
        self.assertEqual(rgba, bytes(range(16)))

    def test_texture_dxt1(self):
        mem = bytearray(0x2000)
        # c0 red 0xF800, c1 blue 0x001F, all indices 0 -> red block
        block = struct.pack("<HHI", 0xF800, 0x001F, 0)
        mem[0x1000:0x1008] = block
        w, h, rgba = decode_texture_rgba8(
            mem, tex_fetch(fmt=18, w=4, h=4))
        self.assertEqual(rgba[:4], bytes([255, 0, 0, 255]))
        self.assertEqual(len(rgba), 4 * 4 * 4)

    def test_texture_tiled_short_loud(self):
        # Tiled untile is built (tests/test_texture_resolve.py);
        # a too-small memory image still fails loudly.
        with self.assertRaises(FetchUnsupported):
            decode_texture_rgba8(bytearray(0x2000),
                                 tex_fetch(w=64, h=64, pitch=64,
                                           tiled=1))

    def test_draw_indexed_and_indices(self):
        payload = [0, 4 | (0 << 6) | (3 << 16), 0x2000,
                   3 | (1 << 30)]  # 3 indices, endian 8in16
        draw = parse_draw(0x22, payload)
        self.assertEqual((draw.prim_name, draw.index_count,
                          draw.index_size, draw.endian),
                         ("triangle_list", 3, 6, 1))
        mem = bytearray(0x3000)
        struct.pack_into(">3H", mem, 0x2000, 7, 8, 9)
        self.assertEqual(decode_indices(mem, draw), (7, 8, 9))

    def test_draw_auto_and_inline(self):
        auto = parse_draw(0x22, [0, 6 | (2 << 6) | (5 << 16)])
        self.assertEqual(decode_indices(b"", auto), (0, 1, 2, 3, 4))
        inline = parse_draw(0x36, [4 | (2 << 6) | (3 << 16),
                                   1 | (2 << 16), 3])
        self.assertEqual(inline.inline_indices, (1, 2, 3))

    def test_set_constant(self):
        base, vals = parse_set_constant([6 | (1 << 16), 11, 22])
        self.assertEqual((base, vals), (0x4806, (11, 22)))
        base, _ = parse_set_constant([4 | (0 << 16), 1])
        self.assertEqual(base, 0x4004)
        with self.assertRaises(FetchUnsupported):
            parse_set_constant([0 | (9 << 16), 1])


if __name__ == "__main__":
    unittest.main()
