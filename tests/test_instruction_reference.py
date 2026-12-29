"""Instruction semantics vs PPC reference values (not just decode).

Each case lifts a tiny guest function with x360/lift.py, compiles the
emitted C with cc -Wall -Wextra, runs it, and checks registers/CR/XER
against values computed here from the PPC architecture definition
(rotate/mask, carry, signed vs unsigned compare, VMX lane order...).
This is the "translated != translated correctly" guard: coverage can
be 100% while semantics are wrong. Swift Translator.swift mirrors
lift.py; when these catch a bug, fix both.
"""
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import unittest

from x360.lift import decode, lift_module

PC = 0x82001000
BLR = 0x4E800020


def d(op, rt=0, ra=0, imm=0):
    return (op << 26) | (rt << 21) | (ra << 16) | (imm & 0xFFFF)


def x31(rt=0, ra=0, rb=0, xo=0, rc=0):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


def rot(op, rs, ra, sh, mb, me, rc=0):
    return ((op << 26) | (rs << 21) | (ra << 16) | (sh << 11)
            | (mb << 6) | (me << 1) | rc)


def rol32(v, sh):
    return ((v << sh) | (v >> (32 - sh))) & 0xFFFFFFFF if sh else v


def rlw_mask(mb, me):
    # PPC mask bits are numbered from the MSB; mb > me wraps.
    if mb <= me:
        return (0xFFFFFFFF >> mb) & (0xFFFFFFFF << (31 - me)) & 0xFFFFFFFF
    return ((0xFFFFFFFF >> mb) | (0xFFFFFFFF << (31 - me))) & 0xFFFFFFFF


@unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
class ReferenceTests(unittest.TestCase):
    def run_guest(self, words, setup="", check="", extra=None):
        funcs = {PC: words}
        if extra:
            funcs.update(extra)
        harness = r"""
#include <string.h>
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t);
int main(void) {
    static uint8_t mem[8192];
    PPCContext ctx; memset(&ctx, 0, sizeof ctx);
    SETUP
    sub_82001000(&ctx, mem);
    int ok = (CHECK);
    printf(ok ? "OK\n" : "FAIL r3=%llx r4=%llx r5=%llx cr=%x xer=%x ctr=%llx\n",
           (unsigned long long)ctx.r[3], (unsigned long long)ctx.r[4],
           (unsigned long long)ctx.r[5], ctx.cr, ctx.xer,
           (unsigned long long)ctx.ctr);
    return ok ? 0 : 1;
}
""".replace("SETUP", setup).replace("CHECK", check)
        # Default indirect dispatch: only jump-table case overrides by
        # defining its own via extra harness marker.
        if "ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t) {" \
                not in harness:
            harness = harness.replace(
                "void ppc_call_indirect(PPCContext *ctx, uint8_t *base,"
                " uint32_t t);",
                "void ppc_call_indirect(PPCContext *ctx, uint8_t *base,"
                " uint32_t t) { (void)ctx; (void)base; (void)t; abort(); }")
        src = lift_module(funcs) + "\n" + harness
        with tempfile.TemporaryDirectory() as td:
            c = os.path.join(td, "t.c")
            exe = os.path.join(td, "t")
            pathlib.Path(c).write_text(src)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra",
                            "-Wno-unused-parameter", c, "-o", exe],
                           check=True, capture_output=True, text=True)
            out = subprocess.run([exe], capture_output=True, text=True)
            self.assertEqual(out.stdout.strip(), "OK",
                             out.stdout + out.stderr)

    def test_rlwinm_wrap_mask(self):
        # rlwinm r3, r4, 8, 28, 3  (mb > me: mask wraps the ends)
        w = rot(21, 4, 3, 8, 28, 3)
        self.assertEqual(decode(w, PC).mnemonic, "rlwinm")
        val = 0xDEADBEEF
        want = rol32(val, 8) & rlw_mask(28, 3)
        self.run_guest([w, BLR], f"ctx.r[4] = 0x{val:08x}u;",
                       f"ctx.r[3] == 0x{want:08x}u")

    def test_rlwimi_insert_keeps_other_bits(self):
        # rlwimi r3, r4, 8, 8, 15: insert rotated byte, keep rest of r3
        w = rot(20, 4, 3, 8, 8, 15)
        self.assertEqual(decode(w, PC).mnemonic, "rlwimi")
        mask = rlw_mask(8, 15)
        want = (0xAABBCCDD & ~mask) | (rol32(0x11223344, 8) & mask)
        self.run_guest([w, BLR],
                       "ctx.r[3] = 0xAABBCCDDu; ctx.r[4] = 0x11223344u;",
                       f"(uint32_t)ctx.r[3] == 0x{want & 0xFFFFFFFF:08x}u")

    def test_addic_dot_carry_and_cr0(self):
        # addic. r3, r4, 1 with r4 = -1 (64-bit): wraps to 0, CA=1, CR0 EQ
        w = d(13, rt=3, ra=4, imm=1)
        self.assertEqual(decode(w, PC).mnemonic, "addic.")
        self.run_guest([w, BLR], "ctx.r[4] = ~0ull;",
                       "ctx.r[3] == 0 && (ctx.xer >> 29 & 1u) && "
                       "(ctx.cr >> 29 & 1u)")
        # No wrap: CA cleared, CR0 GT for positive result
        self.run_guest([w, BLR], "ctx.r[4] = 41; ctx.xer = 1u << 29;",
                       "ctx.r[3] == 42 && !(ctx.xer >> 29 & 1u) && "
                       "(ctx.cr >> 30 & 1u)")

    def test_subfic_carry_is_not_borrow(self):
        # subfic r3, r4, 10: CA=1 iff 10 >= r4 unsigned (no borrow)
        w = d(8, rt=3, ra=4, imm=10)
        self.run_guest([w, BLR], "ctx.r[4] = 3;",
                       "ctx.r[3] == 7 && (ctx.xer >> 29 & 1u)")
        self.run_guest([w, BLR], "ctx.r[4] = 30;",
                       "(int64_t)ctx.r[3] == -20 && !(ctx.xer >> 29 & 1u)")

    def test_cmpi_signed_vs_cmpli_unsigned(self):
        # r4 = 0xFFFFFFFF (-1 signed, huge unsigned), compare with 1
        cmpi = (11 << 26) | (4 << 16) | 1     # cmpi cr0, r4, 1 -> LT
        cmpli = (10 << 26) | (1 << 23) | (4 << 16) | 1  # cmpli cr1 -> GT
        self.run_guest([cmpi, cmpli, BLR], "ctx.r[4] = 0xFFFFFFFFu;",
                       "(ctx.cr >> 31 & 1u) && (ctx.cr >> 26 & 1u)")

    def test_srawi_extsb_mulhw(self):
        srawi = x31(4, 3, 4, 824)   # srawi r3, r4, 4 (sh in rb field)
        extsb = x31(4, 5, 0, 954)   # extsb r5, r4
        mulhw = x31(6, 4, 7, 75)    # mulhw r6, r4, r7 (dest in rt field)
        self.assertEqual([decode(w, PC).mnemonic
                          for w in (srawi, extsb, mulhw)],
                         ["srawi", "extsb", "mulhw"])
        # r4=-256: >>4 arithmetic = -16; extsb of 0x..00 = 0; use r4 low
        # byte 0x80 via separate value in r7 path instead: mulhw check
        # (-1 * 2) high word = -1.
        self.run_guest([srawi, mulhw, BLR],
                       "ctx.r[4] = (uint64_t)-256; ctx.r[7] = 2;",
                       "ctx.r[3] == 0xFFFFFFF0u && "  # 32-bit op zero-extends
                       "ctx.r[6] == 0xFFFFFFFFu")  # mulhw(-256,2) high
        self.run_guest([extsb, BLR], "ctx.r[4] = 0x12345680u;",
                       "(int64_t)ctx.r[5] == -128")

    def test_sradi_sh_at_least_32_xo827(self):
        # XS-form: xo=(word>>1)&0x3FF is 826 (sh<32) or 827
        # (sh>=32, sh bit5 in bit1). Both are real sradi; the
        # xo827 form was misclassified as data (Deadpool: 4).
        sradi37 = x31(4, 3, 5, 827)  # sradi r3, r4, 37
        self.assertEqual(decode(sradi37, PC).mnemonic, "sradi")
        self.run_guest([sradi37, BLR],
                       "ctx.r[4] = (uint64_t)-1LL << 40;",
                       "(int64_t)ctx.r[3] == -8")

    def test_bdnz_loop_and_bctr_jump_table(self):
        # Sum 5+4+3+2+1 via mtctr/bdnz, then jump-table via bctr:
        # harness dispatch adds 1000 for target A, 2000 for target B.
        # mtspr ctr, r5: spr 9 halves swapped -> ra field = 9&31, rb=9>>5
        mtctr = (31 << 26) | (5 << 21) | (9 << 16) | (0 << 11) | (467 << 1)
        self.assertEqual(decode(mtctr, PC).mnemonic, "mtctr")
        add = x31(3, 3, 4, 266)          # add r3, r3, r4
        addi4 = d(14, rt=4, ra=4, imm=-1)
        bdnz = (16 << 26) | (16 << 21) | ((-8) & 0xFFFC)  # back 2 insns
        li6 = d(14, rt=6, imm=0x40)      # table index target low bits
        # bctr encoding: op19, BO=20, xo=528
        bctr = (19 << 26) | (20 << 21) | (528 << 1)
        self.assertEqual(decode(bctr, PC).mnemonic, "bctr")
        words = [d(14, rt=3, imm=0), d(14, rt=4, imm=5), d(14, rt=5, imm=5),
                 mtctr, add, addi4, bdnz, li6,
                 (31 << 26) | (6 << 21) | (9 << 16) | (467 << 1),  # mtctr r6
                 bctr, BLR]
        src = lift_module({PC: words}) + r"""
#include <string.h>
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t) {
    (void)base;
    if (t == 0x40) ctx->r[3] += 1000; else ctx->r[3] += 2000;
}
int main(void) {
    static uint8_t mem[8192];
    PPCContext ctx; memset(&ctx, 0, sizeof ctx);
    sub_82001000(&ctx, mem);
    int ok = ctx.r[3] == 1015;
    printf(ok ? "OK\n" : "FAIL r3=%llu\n", (unsigned long long)ctx.r[3]);
    return ok ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory() as td:
            c, exe = os.path.join(td, "t.c"), os.path.join(td, "t")
            pathlib.Path(c).write_text(src)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra",
                            "-Wno-unused-parameter", c, "-o", exe],
                           check=True, capture_output=True, text=True)
            out = subprocess.run([exe], capture_output=True, text=True)
            self.assertEqual(out.stdout.strip(), "OK", out.stdout)

    def test_fadds_rounding_and_denormal_input(self):
        # lfs f1 = 1.0, lfs f2 = 2^-25 (below half-ulp of 1.0f):
        # fadds f3 = 1.0 exactly (round-to-nearest-even, no sticky up).
        lfs1 = d(48, rt=1, ra=4, imm=0)
        lfs2 = d(48, rt=2, ra=4, imm=4)
        fadds = (59 << 26) | (3 << 21) | (1 << 16) | (2 << 11) | (21 << 1)
        tiny = struct.unpack(">I", struct.pack(">f", 2.0 ** -25))[0]
        setup = (f"ctx.r[4] = 0x100;"
                 f"mem[0x100]=0x3f; mem[0x101]=0x80;"
                 f"mem[0x104]=0x{tiny >> 24:02x}; mem[0x105]=0x{tiny >> 16 & 255:02x};"
                 f"mem[0x106]=0x{tiny >> 8 & 255:02x}; mem[0x107]=0x{tiny & 255:02x};")
        self.run_guest([lfs1, lfs2, fadds, BLR], setup, "ctx.f[3] == 1.0")

    def test_vmx_lane_order_be(self):
        # stvx vr3 to mem: lane0 must land at lowest address (BE guest).
        # vspltisw vr3, 7 then stvx vr3, r0, r4; check first word BE 7.
        vsplt = (4 << 26) | (3 << 21) | (7 << 16) | 908
        # encoding verified via decode below; fall back assertion tells us
        stvx = x31(3, 0, 4, 231)
        self.assertEqual(decode(vsplt, PC).mnemonic, "vspltisw")
        self.run_guest([vsplt, stvx, BLR], "ctx.r[4] = 0x200;",
                       "mem[0x200]==0 && mem[0x203]==7 && mem[0x207]==7 && "
                       "mem[0x20f]==7")


if __name__ == "__main__":
    unittest.main()
