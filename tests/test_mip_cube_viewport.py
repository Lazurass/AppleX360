import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from x360 import fetch
from x360.fetch import (FetchUnsupported, TextureUploadCache,
                        decode_texture_cube_rgba8,
                        decode_texture_fetch,
                        decode_texture_level_rgba8,
                        decode_texture_mip_chain, effective_mip_max,
                        packed_mip_level, packed_mip_offset,
                        texture_level_layout, texture_upload_plan)


def make_fetch(fmt=6, w=64, h=64, base=0x10000, pitch=64, tiled=0,
               dimension=1, mip_addr=0x20000, mip_max=0, mip_min=0,
               packed=0, stacked=0):
    d0 = 2 | (pitch // 32 << 22) | (tiled << 31)
    d1 = fmt | (stacked << 10) | base
    d2 = (w - 1) | ((h - 1) << 13)
    d3 = 0x688 << 1
    d4 = (mip_min << 2) | (mip_max << 6)
    d5 = mip_addr | (dimension << 9) | (packed << 11)
    return decode_texture_fetch([d0, d1, d2, d3, d4, d5], slot=0)


class MipLayoutTest(unittest.TestCase):
    def test_level_addresses_and_pitches(self):
        f = make_fetch(mip_max=3)
        self.assertEqual(effective_mip_max(f), 3)
        l1 = texture_level_layout(f, 1)
        # mip row: 32 blocks x 4B = 128 -> 256B linear align,
        # 32 z-rows -> 8192B array stride (4KB aligned)
        self.assertEqual((l1.address, l1.pitch_texels,
                          l1.array_stride, l1.width, l1.height),
                         (0x20000, 64, 8192, 32, 32))
        l2 = texture_level_layout(f, 2)
        self.assertEqual((l2.address, l2.width), (0x20000 + 8192, 16))
        l3 = texture_level_layout(f, 3)
        self.assertEqual((l3.address, l3.width), (0x20000 + 16384, 8))
        with self.assertRaises(FetchUnsupported):
            texture_level_layout(f, 4)

    def test_no_mip_address_base_only(self):
        f = make_fetch(mip_addr=0, mip_max=6)
        self.assertEqual(effective_mip_max(f), 0)
        self.assertEqual(texture_upload_plan(f).mip_levels, 1)

    def test_mip_chain_decode(self):
        mem = bytearray(0x40000)
        f = make_fetch(mip_max=2)
        # level 1 first row at mip addr, pitch 64 texels
        mem[0x20000:0x20004] = bytes([10, 20, 30, 255])
        mem[0x20000 + 64 * 4:0x20000 + 64 * 4 + 4] = \
            bytes([40, 50, 60, 255])
        chain = decode_texture_mip_chain(mem, f)
        self.assertEqual([(w, h) for w, h, _ in chain],
                         [(64, 64), (32, 32), (16, 16)])
        self.assertEqual(tuple(chain[1][2][:4]), (10, 20, 30, 255))
        i = 32 * 4  # (0,1) in 32-wide level
        self.assertEqual(tuple(chain[1][2][i:i + 4]),
                         (40, 50, 60, 255))

    def test_packed_offsets(self):
        f = make_fetch(w=256, h=256, pitch=256, packed=1, mip_max=8)
        self.assertEqual(packed_mip_level(256, 256), 4)
        self.assertIsNone(packed_mip_offset(f, 3))
        self.assertEqual(packed_mip_offset(f, 4), (16, 0))
        self.assertEqual(packed_mip_offset(f, 5), (8, 0))
        self.assertEqual(packed_mip_offset(f, 6), (4, 0))
        self.assertEqual(packed_mip_offset(f, 7), (0, 8))
        self.assertEqual(packed_mip_offset(f, 8), (0, 4))
        # packed levels share the level-4 tail address
        tail = texture_level_layout(f, 4).address
        for level in (5, 6, 7, 8):
            self.assertEqual(
                texture_level_layout(f, level).address, tail)

    def test_packed_level0_separate_tails(self):
        f = make_fetch(w=16, h=16, pitch=32, packed=1, mip_max=4)
        self.assertEqual(packed_mip_level(16, 16), 0)
        l0 = texture_level_layout(f, 0)
        self.assertEqual((l0.address, l0.offset_x_blocks,
                          l0.offset_y_blocks), (0x10000, 16, 0))
        l1 = texture_level_layout(f, 1)
        self.assertEqual((l1.address, l1.offset_x_blocks),
                         (0x20000, 8))
        mem = bytearray(0x40000)
        # level0 pixel (0,0) at block (16,0), pitch 32 texels
        off = 0x10000 + 16 * 4
        mem[off:off + 4] = bytes([1, 2, 3, 255])
        w, h, rgba = decode_texture_level_rgba8(mem, f, 0)
        self.assertEqual(tuple(rgba[:4]), (1, 2, 3, 255))

    def test_loud_layouts(self):
        with self.assertRaises(FetchUnsupported):
            texture_upload_plan(make_fetch(stacked=1))
        with self.assertRaises(FetchUnsupported):
            texture_upload_plan(make_fetch(dimension=2))
        with self.assertRaises(FetchUnsupported):
            texture_upload_plan(make_fetch(mip_min=1, mip_max=3))


class CubeTest(unittest.TestCase):
    def test_face_strides_level_major(self):
        f = make_fetch(dimension=3, mip_max=2)
        # base: row 256B x 64 rows = 16384 stride
        self.assertEqual(texture_level_layout(f, 0, 1).address,
                         0x10000 + 16384)
        self.assertEqual(texture_level_layout(f, 0, 5).address,
                         0x10000 + 5 * 16384)
        # mip level 1: 8192 stride, level-major region
        self.assertEqual(texture_level_layout(f, 1, 5).address,
                         0x20000 + 5 * 8192)
        # level 2 region after 6 faces of level 1
        self.assertEqual(texture_level_layout(f, 2, 0).address,
                         0x20000 + 6 * 8192)
        plan = texture_upload_plan(f)
        self.assertEqual((plan.faces, plan.mip_levels), (6, 3))

    def test_cube_decode_faces(self):
        mem = bytearray(0x80000)
        f = make_fetch(dimension=3, mip_max=1, mip_addr=0x40000)
        for face in range(6):
            addr = texture_level_layout(f, 0, face).address
            mem[addr:addr + 4] = bytes([face, face * 10, 0, 255])
            addr = texture_level_layout(f, 1, face).address
            mem[addr:addr + 4] = bytes([100 + face, 0, 0, 255])
        faces = decode_texture_cube_rgba8(mem, f)
        self.assertEqual(len(faces), 6)
        for face in range(6):
            self.assertEqual(tuple(faces[face][0][2][:4]),
                             (face, face * 10, 0, 255))
            self.assertEqual(tuple(faces[face][1][2][:4]),
                             (100 + face, 0, 0, 255))

    def test_cache_faces_and_mip_invalidate(self):
        mem = bytearray(0x80000)
        f = make_fetch(dimension=3, mip_max=1, mip_addr=0x40000)
        cache = TextureUploadCache()
        seen = []

        def uploader(plan, faces):
            seen.append(faces)
            return object()

        a, hit = cache.get_or_upload(mem, f, uploader)
        self.assertFalse(hit)
        self.assertEqual((len(seen[0]), len(seen[0][0])), (6, 2))
        _, hit = cache.get_or_upload(mem, f, uploader)
        self.assertTrue(hit)
        mem[0x40000] ^= 0xFF  # mip tail write invalidates
        _, hit = cache.get_or_upload(mem, f, uploader)
        self.assertFalse(hit)


def state_regs(**kw):
    regs = [0] * 0x5000
    regs[0x2000] = 1280
    regs[0x2201] = 1 | (1 << 16)  # blend overwrite
    regs[0x2104] = 0xF
    regs[0x2206] = kw.get("vte", 0x3F)
    vals = kw.get("vport", (640.0, 640.0, -360.0, 360.0, 0.5, 0.25))
    for i, v in enumerate(vals):
        regs[0x210F + i] = struct.unpack("<I", struct.pack("<f", v))[0]
    regs[0x2205] = kw.get("su_mode", 0)
    regs[0x2080] = kw.get("win_off", 0)
    regs[0x2081] = kw.get("sc_tl", 0)
    regs[0x2082] = kw.get("sc_br", 1280 | (720 << 16))
    return fetch.state_snapshot_from_regs(regs)


class ViewportScissorTest(unittest.TestCase):
    def test_snapshot_27_and_viewport(self):
        snap = state_regs()
        self.assertEqual(len(snap), 27)
        st = fetch.decode_render_state(snap)
        self.assertEqual(st.viewport_scale, (640.0, -360.0, 0.5))
        self.assertEqual(st.viewport_offset, (640.0, 360.0, 0.25))
        self.assertEqual(st.host_viewport(1280, 720),
                         (0.0, 0.0, 1280.0, 720.0, 0.25, 0.75))

    def test_viewport_window_offset_and_disabled(self):
        # window offset (10, -5) signed 15-bit, vtx enable bit 16
        win = 10 | ((0x7FFB) << 16)
        st = fetch.decode_render_state(
            state_regs(win_off=win, su_mode=1 << 16))
        self.assertEqual(st.window_offset, (10, -5))
        self.assertEqual(st.viewport_offset[:2], (650.0, 355.0))
        self.assertEqual(st.host_viewport(1280, 720)[:2], (10.0, -5.0))
        # VTE XY disabled -> not expressible, None (counted shell)
        st = fetch.decode_render_state(state_regs(vte=0))
        self.assertIsNone(st.host_viewport(1280, 720))
        # flipped X -> None
        st = fetch.decode_render_state(state_regs(
            vport=(-640.0, 640.0, -360.0, 360.0, 1.0, 0.0)))
        self.assertIsNone(st.host_viewport(1280, 720))

    def test_scissor_offset_disable_clamp(self):
        win = 10 | (20 << 16)
        st = fetch.decode_render_state(state_regs(
            win_off=win, sc_tl=5 | (5 << 16),
            sc_br=2000 | (100 << 16)))
        self.assertEqual(st.scissor_tl, (15, 25))
        self.assertEqual(st.scissor_rect(1280, 720),
                         (15, 25, 1265, 95))
        # window_offset_disable bit 31
        st = fetch.decode_render_state(state_regs(
            win_off=win, sc_tl=(1 << 31) | 5 | (5 << 16),
            sc_br=100 | (100 << 16)))
        self.assertEqual(st.scissor_tl, (5, 5))
        self.assertEqual(st.scissor_rect(1280, 720), (5, 5, 95, 95))
        # empty scissor
        st = fetch.decode_render_state(state_regs(
            sc_tl=100 | (100 << 16), sc_br=50 | (50 << 16)))
        self.assertEqual(st.scissor_rect(1280, 720)[2:], (0, 0))


if __name__ == "__main__":
    unittest.main()
