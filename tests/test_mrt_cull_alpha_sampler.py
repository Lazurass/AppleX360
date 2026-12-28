import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from x360 import fetch
from x360.shader import translate
from tests.test_edram_state import snapshot
from tests.test_shader import alu, program

OVERWRITE = 1 | (1 << 16)
SRC_ALPHA_OVER = 6 | (7 << 8) | (1 << 16) | (7 << 24)


def regs_snapshot(**kw):
    regs = [0] * 0x5000
    regs[0x2000] = 1280
    regs[0x2201] = kw.get("blend0", OVERWRITE)
    regs[0x2203] = kw.get("blend1", OVERWRITE)
    regs[0x2204] = kw.get("blend2", OVERWRITE)
    regs[0x2207] = kw.get("blend3", OVERWRITE)
    regs[0x2104] = kw.get("mask", 0xF)
    regs[0x2202] = kw.get("colorctl", 0)
    regs[0x210E] = struct.unpack(
        "<I", struct.pack("<f", kw.get("alpha_ref", 0.5)))[0]
    regs[0x2205] = kw.get("su_mode", 0)
    regs[0x2208] = kw.get("mode", 4)
    return fetch.state_snapshot_from_regs(regs)


class MrtTest(unittest.TestCase):
    def test_snapshot_31_layout(self):
        snap = regs_snapshot(blend1=SRC_ALPHA_OVER, alpha_ref=0.25)
        self.assertEqual(len(snap), fetch.STATE_SNAPSHOT_DWORDS)
        self.assertEqual(len(snap), 31)
        self.assertEqual(snap[27], struct.unpack(
            "<I", struct.pack("<f", 0.25))[0])
        self.assertEqual(snap[28], SRC_ALPHA_OVER)

    def test_mask_nibbles_active_targets(self):
        st = fetch.decode_render_state(
            regs_snapshot(mask=0xF | (0x3 << 4) | (0x8 << 12)))
        self.assertEqual(st.write_masks, (0xF, 0x3, 0, 0x8))
        self.assertEqual(st.active_color_targets, (0, 1, 3))
        st = fetch.decode_render_state(regs_snapshot(mask=0xF0))
        self.assertEqual(st.active_color_targets, (1,))
        st = fetch.decode_render_state(
            regs_snapshot(mask=0xFFFF, mode=5))
        self.assertEqual(st.active_color_targets, ())

    def test_per_rt_blend_and_mask(self):
        st = fetch.decode_render_state(regs_snapshot(
            mask=0xF | (0b1011 << 4), blend1=SRC_ALPHA_OVER))
        self.assertFalse(st.blend_controls[0].enable)
        self.assertTrue(st.blend_controls[1].enable)
        self.assertEqual(st.blend_controls[1].src, "srcAlpha")
        out = fetch.blend_pixel(st, (1.0, 0.0, 1.0, 0.5),
                                (0.0, 1.0, 0.0, 1.0), rt=1)
        self.assertEqual(out, (0.5, 0.5, 0.0, 1.0))  # B masked
        out0 = fetch.blend_pixel(st, (1.0, 0.0, 1.0, 0.5),
                                 (0.0, 1.0, 0.0, 1.0), rt=0)
        self.assertEqual(out0, (1.0, 0.0, 1.0, 0.5))

    def test_unknown_blend_rt_loud(self):
        with self.assertRaises(fetch.FetchUnsupported):
            fetch.decode_render_state(regs_snapshot(blend2=2))


class CullAlphaTest(unittest.TestCase):
    def test_cull_decode(self):
        st = fetch.decode_render_state(regs_snapshot(su_mode=0))
        self.assertEqual(st.host_cull_mode, "none")
        self.assertFalse(st.front_face_cw)
        st = fetch.decode_render_state(regs_snapshot(su_mode=1))
        self.assertEqual(st.host_cull_mode, "front")
        st = fetch.decode_render_state(regs_snapshot(su_mode=2 | 4))
        self.assertEqual(st.host_cull_mode, "back")
        self.assertTrue(st.front_face_cw)
        st = fetch.decode_render_state(regs_snapshot(su_mode=3))
        self.assertEqual(st.host_cull_mode, "both")

    def test_alpha_test(self):
        # func greater (4) + enable bit 3, ref 0.5
        st = fetch.decode_render_state(
            regs_snapshot(colorctl=8 | 4, alpha_ref=0.5))
        self.assertTrue(st.alpha_test_enable)
        self.assertEqual(st.alpha_func, "greater")
        self.assertEqual(st.alpha_ref, 0.5)
        self.assertTrue(st.alpha_pass(0.75))
        self.assertFalse(st.alpha_pass(0.5))
        self.assertFalse(st.alpha_pass(0.25))
        st = fetch.decode_render_state(regs_snapshot(colorctl=4))
        self.assertTrue(st.alpha_pass(0.0))  # disabled passes

    def test_alpha_uniform_tail(self):
        consts = [0] * 2088
        fetch_regs = [0] * 192
        packed = fetch.pack_uniforms(consts, fetch_regs, True,
                                     alpha_ref=0.25, alpha_func=4,
                                     alpha_enable=True)
        self.assertEqual(len(packed), 5040)
        ref, func, enable, pad = struct.unpack("<fIII",
                                               packed[-16:])
        self.assertEqual((ref, func, enable, pad), (0.25, 4, 1, 0))


class SamplerTest(unittest.TestCase):
    def fetch_const(self, clamp=(0, 2, 6), mag=1, minf=0, mip=1,
                    aniso=4, mip_min=1, mip_max=5, lod_bias=0,
                    border=1):
        d0 = 2 | sum(c << (10 + 3 * i) for i, c in enumerate(clamp))
        d1 = 6 | 0x1000
        d2 = 63 | (63 << 13)
        d3 = (0x688 << 1) | (mag << 19) | (minf << 21) \
            | (mip << 23) | (aniso << 25)
        d4 = (mip_min << 2) | (mip_max << 6) \
            | ((lod_bias & 0x3FF) << 12)
        d5 = (1 << 9) | border
        return fetch.decode_texture_fetch(
            [d0, d1, d2, d3, d4, d5], slot=0)

    def test_sampler_state(self):
        st = fetch.sampler_state(self.fetch_const())
        self.assertEqual(st.clamp, ("repeat", "clampToEdge",
                                    "clampToBorder"))
        self.assertEqual((st.mag_filter, st.min_filter,
                          st.mip_filter),
                         ("linear", "point", "linear"))
        self.assertEqual(st.aniso_max, 8)
        self.assertEqual((st.mip_min, st.mip_max), (1, 5))
        self.assertEqual(st.border_color, "abgrWhite")
        self.assertEqual(st.unsupported, ())

    def test_sampler_unsupported_counted(self):
        st = fetch.sampler_state(self.fetch_const(
            clamp=(4, 5, 7), mag=3, mip=2, aniso=7,
            lod_bias=-16, border=2))
        self.assertEqual(st.mip_filter, "baseMap")
        self.assertEqual(st.mip_max, st.mip_min)
        self.assertEqual(st.lod_bias, -0.5)
        for tag in ("clamp-x-clampToHalfway",
                    "clamp-y-mirrorClampToHalfway",
                    "clamp-z-mirrorClampToBorder",
                    "mag-filter-useFetchConst", "aniso-7",
                    "lod-bias"):
            self.assertIn(tag, st.unsupported)


class ShaderMrtAlphaTest(unittest.TestCase):
    def ps_writing(self, dests):
        instrs = [alu(vdest=d, export=True) for d in dests]
        return program(instrs, 0)

    def test_mrt_variant_struct(self):
        msl, stats = translate(self.ps_writing([0, 2]), pixel=True,
                               color_targets=0b0101)
        self.assertIn("struct XenosFragmentOut", msl)
        self.assertIn("float4 color0 [[color(0)]];", msl)
        self.assertIn("float4 color2 [[color(2)]];", msl)
        self.assertNotIn("[[color(1)]]", msl)
        self.assertIn("outv.color2 = out_color[2];", msl)
        self.assertEqual(stats.writes_color_targets, 0b0101)

    def test_rt0_default_and_alpha_discard(self):
        msl, _ = translate(self.ps_writing([0]), pixel=True)
        self.assertIn("fragment float4 xenos_ps(", msl)
        self.assertIn("xenos_alpha_pass(out_color[0].a, u)", msl)
        self.assertIn("array<sampler, 32> samp [[sampler(0)]]", msl)

    def test_bad_mask_loud(self):
        with self.assertRaises(ValueError):
            translate(self.ps_writing([0]), pixel=True,
                      color_targets=0)


if __name__ == "__main__":
    unittest.main()
