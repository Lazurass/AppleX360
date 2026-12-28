import struct
import unittest

from x360 import fetch


def snapshot(**kw):
    regs = [0] * 0x5000
    regs[0x2000] = kw.get("surface", 1280 | (2 << 16))  # pitch, 4x
    regs[0x2001] = kw.get("color0", (0 << 16) | 0)      # base0 fmt0
    regs[0x2003] = kw.get("color1", (2 << 16) | 720)    # fmt2
    regs[0x2004] = kw.get("color2", (12 << 16) | 1440)  # fmt12 view
    regs[0x2005] = kw.get("color3", (14 << 16) | 2160)
    regs[0x2002] = kw.get("depth", (1 << 16) | 720)     # D24FS8
    regs[0x2200] = kw.get("depthctl", 0)
    regs[0x2201] = kw.get("blendctl", 1 | (0 << 5) | (0 << 8)
                          | (1 << 16) | (0 << 21) | (0 << 24))
    regs[0x2104] = kw.get("mask", 0xF)
    for i, v in enumerate(kw.get("factor", (0.25, 0.5, 0.75, 1.0))):
        regs[0x2105 + i] = struct.unpack("<I", struct.pack("<f", v))[0]
    regs[0x210D] = kw.get("stencilref", 0x3C | (0xF0 << 8) | (0x0F << 16))
    regs[0x2208] = kw.get("mode", 4)
    regs[0x2202] = kw.get("colorctl", 0)
    return fetch.state_snapshot_from_regs(regs)


class EdramStateTests(unittest.TestCase):
    def test_decode_surface_and_targets(self):
        st = fetch.decode_render_state(snapshot())
        self.assertEqual(st.surface_pitch, 1280)
        self.assertEqual(st.samples, 4)
        self.assertEqual(st.color_bases, (0, 720, 1440, 2160))
        self.assertEqual(st.color_formats, (0, 2, 12, 14))
        self.assertEqual(st.depth_base, 720)
        self.assertEqual(st.depth_format, 1)
        # view format 12 keys as base format 3
        self.assertEqual(st.color_key(2), (1440, 3, 1280, 2))
        self.assertEqual(st.depth_key(), (720, 1280, 2))
        self.assertFalse(st.blend_enable)
        self.assertEqual(st.blend_factor, (0.25, 0.5, 0.75, 1.0))

    def test_resolve_color_info_noncontiguous(self):
        regs = [0] * 0x5000
        regs[0x2208] = 6
        regs[0x2318] = 1  # copy src = RT1
        regs[0x231A] = 64 | (64 << 16)
        regs[0x2001] = 0xAAAA
        regs[0x2002] = 0xBBBB  # depth, must not be picked as RT1
        regs[0x2003] = 0xCCCC
        self.assertEqual(fetch.decode_resolve(regs).color_info, 0xCCCC)

    def test_blend_alpha_over_and_mask(self):
        # src=SRC_ALPHA(6) op=ADD dst=ONE_MINUS_SRC_ALPHA(7),
        # alpha: src=ONE dst=ONE_MINUS_SRC_ALPHA; mask R|G|A.
        ctl = 6 | (0 << 5) | (7 << 8) | (1 << 16) | (0 << 21) | (7 << 24)
        st = fetch.decode_render_state(snapshot(blendctl=ctl, mask=0b1011))
        self.assertTrue(st.blend_enable)
        out = fetch.blend_pixel(st, (1.0, 0.0, 1.0, 0.5),
                                (0.0, 1.0, 0.0, 1.0))
        self.assertEqual(out, (0.5, 0.5, 0.0, 1.0))  # B masked

    def test_blend_ops_and_unknown_loud(self):
        # subtract: src ONE, dst ONE
        ctl = 1 | (1 << 5) | (1 << 8) | (1 << 16) | (1 << 21) | (1 << 24)
        st = fetch.decode_render_state(snapshot(blendctl=ctl))
        out = fetch.blend_pixel(st, (0.75,) * 4, (0.25,) * 4)
        self.assertEqual(out, (0.5,) * 4)
        with self.assertRaises(fetch.FetchUnsupported):
            fetch.decode_render_state(snapshot(blendctl=2))  # factor 2
        with self.assertRaises(fetch.FetchUnsupported):
            fetch.decode_render_state(snapshot(blendctl=1 | (6 << 5)))

    def test_depth_only_no_color_write(self):
        st = fetch.decode_render_state(snapshot(mode=5))
        self.assertTrue(st.depth_only)
        self.assertEqual(fetch.blend_pixel(st, (1, 1, 1, 1),
                                           (0.2, 0.3, 0.4, 0.5)),
                         (0.2, 0.3, 0.4, 0.5))

    def test_depth_stencil_decode(self):
        # stencil on, z test+write, zfunc less(1), separate back,
        # front: func equal(2) fail keep(0) pass replace(2)
        # depthFail incrClamp(3); back: always(7)/zero(1)/keep/invert(5)
        front = 2 | (0 << 3) | (2 << 6) | (3 << 9)
        back = 7 | (1 << 3) | (0 << 6) | (5 << 9)
        ctl = 1 | 2 | 4 | (1 << 4) | 0x80 | (front << 8) | (back << 20)
        st = fetch.decode_render_state(snapshot(depthctl=ctl))
        self.assertTrue(st.depth_enable)
        self.assertTrue(st.depth_write)
        self.assertEqual(st.depth_func, "less")
        self.assertEqual(st.stencil_front.func, "equal")
        self.assertEqual(st.stencil_front.depth_pass, "replace")
        self.assertEqual(st.stencil_front.depth_fail, "incrementClamp")
        self.assertEqual(st.stencil_back.func, "always")
        self.assertEqual(st.stencil_back.stencil_fail, "zero")
        self.assertEqual((st.stencil_ref, st.stencil_read_mask,
                          st.stencil_write_mask), (0x3C, 0xF0, 0x0F))
        # z write bit without z enable: no write
        st2 = fetch.decode_render_state(snapshot(depthctl=4))
        self.assertFalse(st2.depth_write)

    def test_compare_and_depth_clear(self):
        self.assertTrue(fetch.compare_pass("less", 0.25, 0.5))
        self.assertFalse(fetch.compare_pass("greater", 0.25, 0.5))
        self.assertTrue(fetch.compare_pass("always", 9, 0))
        # D24S8 unorm max + stencil
        self.assertEqual(fetch.depth_clear_value(0xFFFFFF5A, 0),
                         (1.0, 0x5A))
        # D24FS8 20e4: exp 15, mant 0 -> 1.0; exp 14 -> 0.5
        self.assertEqual(fetch.depth_clear_value((15 << 28) | 0x11, 1),
                         (1.0, 0x11))
        self.assertEqual(fetch.depth_clear_value(14 << 28, 1)[0], 0.5)
        self.assertEqual(fetch.depth_clear_value(0, 1)[0], 0.0)

    def test_short_snapshot_loud(self):
        with self.assertRaises(fetch.FetchUnsupported):
            fetch.decode_render_state([0] * 26)


if __name__ == "__main__":
    unittest.main()
