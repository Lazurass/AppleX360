import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from x360.shader import decode_alu, decode_fetch, translate, unpack_cf

IDENT = 0  # component-relative: field = (target - comp) & 3


def cf_pair(a, b):
    """Pack two (w0, w1_16) CF halves into 3 dwords."""
    (a0, a1), (b0, b1) = a, b
    return [a0, (a1 & 0xFFFF) | ((b0 & 0xFFFF) << 16),
            (b0 >> 16) | ((b1 & 0xFFFF) << 16)]


def exec_cf(op, address, count, sequence, bool_addr=0, cond=1):
    w0 = address | ((count - 1) << 12) | (sequence << 16)
    w1 = (op << 12) | (1 << 11) | (cond << 10) | (bool_addr << 2)
    return (w0, w1)


def alu(vector_op=0, scalar_op=50, vdest=0, sdest=0, vmask=0xF,
        smask=0, export=False, srcs=((True, 0), (False, 1), (True, 0)),
        swizzles=(IDENT, IDENT, IDENT)):
    w0 = (vdest | (sdest << 8) | (export << 15) | (vmask << 16)
          | (smask << 20) | (scalar_op << 26))
    w1 = swizzles[2] | (swizzles[1] << 8) | (swizzles[0] << 16)
    w2 = (srcs[2][1] | (srcs[1][1] << 8) | (srcs[0][1] << 16)
          | (vector_op << 24)
          | (srcs[0][0] << 31) | (srcs[1][0] << 30) | (srcs[2][0] << 29))
    return [w0, w1, w2]


def program(instrs, sequence):
    """alloc + exec_end over instrs at address 1 (CF pair = instr 0)."""
    head = cf_pair((2, (12 << 12) | (2 << 9)),
                   exec_cf(2, 1, len(instrs), sequence))
    out = list(head)
    for ins in instrs:
        out.extend(ins)
    return out


class ShaderTest(unittest.TestCase):
    def test_cf_unpack(self):
        dwords = program([alu()], 0)
        cfs = unpack_cf(dwords)
        self.assertEqual(cfs[0].name, "alloc")
        self.assertEqual(cfs[1].name, "exec_end")
        self.assertEqual((cfs[1].address, cfs[1].count), (1, 1))

    def test_alu_decode_fields(self):
        a = decode_alu(*alu(vector_op=11, scalar_op=19, vdest=62,
                            export=True, vmask=0x7, smask=0x8))
        self.assertEqual((a.vector_opcode, a.scalar_opcode), (11, 19))
        self.assertEqual((a.vector_dest, a.vector_mask, a.scalar_mask),
                         (62, 0x7, 0x8))
        self.assertTrue(a.export)
        self.assertEqual(a.src_is_temp, [True, False, True])

    def test_pixel_add_export_msl(self):
        # add oC0, r0, c1 + retain_prev
        msl, stats = translate(program(
            [alu(vector_op=0, export=True, vdest=0)], 0), pixel=True)
        self.assertTrue(stats.ok, stats.unsupported)
        self.assertIn("out_color[0].xyzw = vt.xyzw", msl)
        self.assertIn("r[0]", msl)
        self.assertIn("c[1]", msl)
        self.assertIn("fragment float4 xenos_ps", msl)

    def test_export_const1_mask(self):
        # max oPos.xyz1 style: both masks on w -> literal 1
        msl, stats = translate(program(
            [alu(vector_op=2, export=True, vdest=62, vmask=0xF,
                 smask=0x8, srcs=((True, 1), (True, 1), (True, 1)))], 0),
            pixel=False)
        self.assertIn("out_position.xyz = vt.xyz", msl)
        self.assertIn("out_position.w = one4.w", msl)

    def test_scalar_rcp_and_predicate(self):
        msl, _ = translate(program(
            [alu(vector_op=0, scalar_op=19, vmask=0, smask=0x8,
                 sdest=2)], 0), pixel=True)
        self.assertIn("1.0 /", msl)
        self.assertIn("r[2].w = st4.w", msl)

    def test_vfetch_float_format_supported(self):
        # vfetch r1, r0.x, vf0: opcode0 src0 dest1 must_be_one const0
        w0 = (0 | (0 << 5) | (1 << 12) | (1 << 19))
        w1 = 0 | (1 << 3) | (2 << 6) | (3 << 9) | (36 << 16)
        w2 = 4  # stride 4
        f = decode_fetch(w0, w1, w2)
        self.assertEqual((f.name, f.dest, f.format, f.stride),
                         ("vfetch", 1, 36, 4))
        msl, stats = translate(program([[w0, w1, w2]], 1), pixel=False)
        self.assertTrue(stats.ok, stats.unsupported)
        self.assertIn("xenos_vfetch(guest_mem, u, vfetch_addr, 0", msl)
        self.assertIn("static float4 xenos_vfetch", msl)
        self.assertIn("uint4 fetch[48]", msl)

    def test_vfetch_packed_approx_counted(self):
        w0 = (0 | (0 << 5) | (1 << 12) | (1 << 19))
        w1 = 0 | (1 << 3) | (2 << 6) | (3 << 9) | (6 << 16)  # 8_8_8_8
        msl, stats = translate(program([[w0, w1, 4]], 1), pixel=False)
        self.assertIn("vfetch-packed-approx6", stats.unsupported)
        self.assertIn("case 6:", msl)  # helper still decodes it

    def test_tfetch_2d_cube_1d_supported_3d_counted(self):
        w0 = 1 | (0 << 5) | (2 << 12) | (3 << 20)
        w1 = 0 | (1 << 3) | (2 << 6) | (3 << 9)
        msl, stats = translate(program([[w0, w1, 1 << 16]], 1),
                               pixel=True)  # dimension 1 = 2D
        self.assertTrue(stats.ok, stats.unsupported)
        self.assertIn("tex[3].sample(samp[3], r[0].xy)", msl)
        self.assertIn("xenos_tex_result", msl)
        msl, stats = translate(program([[w0, w1, 3 << 16]], 1),
                               pixel=True)  # cube
        self.assertTrue(stats.ok, stats.unsupported)
        self.assertIn("tex_cube[3].sample(samp[3], r[0].xyz)", msl)
        self.assertIn("array<texturecube<float>, 32> tex_cube "
                      "[[texture(32)]]", msl)
        msl, stats = translate(program([[w0, w1, 0]], 1),
                               pixel=True)  # 1D as 2D height 1
        self.assertTrue(stats.ok, stats.unsupported)
        self.assertIn("float2(r[0].x, 0.5)", msl)
        msl, stats = translate(program([[w0, w1, 2 << 16]], 1),
                               pixel=True)  # 3D: not built
        self.assertIn("tfetch-dim2", stats.unsupported)

    def test_swizzle_relative(self):
        # .wzyx fields: 3,1,3,1 -> 0x77
        msl, _ = translate(program(
            [alu(export=True, swizzles=(0x77, IDENT, IDENT))], 0),
            pixel=True)
        self.assertIn("r[0].w, r[0].z, r[0].y, r[0].x", msl)

    def test_cond_exec_bool(self):
        head = cf_pair(exec_cf(3, 1, 1, 0, bool_addr=130, cond=1),
                       exec_cf(2, 2, 1, 0))
        dwords = head + alu() + alu()
        msl, stats = translate(dwords, pixel=True)
        self.assertIn("bool_const(130)", msl)
        self.assertEqual(stats.exec_blocks, 2)


if __name__ == "__main__":
    unittest.main()
