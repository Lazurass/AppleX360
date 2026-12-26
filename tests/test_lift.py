import os
import shutil
import subprocess
import tempfile
import unittest

from x360.lift import coverage, decode, lift_module

PC = 0x82001000


def enc(op, rt=0, ra=0, rb=0, imm=0):
    return (op << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (imm & 0xFFFF)


class DecodeTests(unittest.TestCase):
    def test_addi(self):
        d = decode(0x38640005, PC)  # addi r3, r4, 5
        self.assertEqual(d.mnemonic, "addi")
        self.assertEqual(d.fields, {"rt": 3, "ra": 4, "si": 5})
        self.assertIn("ctx->r[3] = (uint64_t)(ctx->r[4] + (5));", d.c)

    def test_li_lis(self):
        self.assertEqual(decode(enc(14, rt=3, imm=40), PC).mnemonic, "li")
        d = decode(0x3C608200, PC)  # lis r3, 0x8200
        self.assertEqual(d.mnemonic, "lis")
        self.assertIn("<< 16", d.c)

    def test_lwz_stw(self):
        d = decode(0x80610010, PC)  # lwz r3, 16(r1)
        self.assertEqual((d.mnemonic, d.fields["disp"]), ("lwz", 16))
        self.assertIn("PPC_LOAD32(base, (uint32_t)(ctx->r[1] + (16)))", d.c)
        d = decode(0x90610010, PC)  # stw r3, 16(r1)
        self.assertEqual(d.mnemonic, "stw")
        self.assertIn("PPC_STORE32", d.c)

    def test_stwu_negative_disp(self):
        d = decode(0x9421FFE0, PC)  # stwu r1, -32(r1)
        self.assertEqual(d.mnemonic, "stwu")
        self.assertEqual(d.fields["disp"], -32)
        self.assertIn("ctx->r[1] = ea;", d.c)

    def test_bl_target(self):
        d = decode(0x48000101, PC)  # bl +0x100
        self.assertEqual(d.mnemonic, "bl")
        self.assertEqual(d.fields["target"], PC + 0x100)
        self.assertTrue(d.fields["lk"])

    def test_b_backwards(self):
        d = decode(0x4BFFFFFC, PC)  # b -4
        self.assertEqual(d.fields["target"], PC - 4)

    def test_bc_beq(self):
        # bc 12, 2, +8  (beq)
        word = (16 << 26) | (12 << 21) | (2 << 16) | 8
        d = decode(word, PC)
        self.assertEqual(d.mnemonic, "bc")
        self.assertEqual((d.fields["bo"], d.fields["bi"]), (12, 2))
        self.assertEqual(d.fields["target"], PC + 8)

    def test_blr_bctr(self):
        self.assertEqual(decode(0x4E800020, PC).mnemonic, "blr")
        self.assertEqual(decode(0x4E800020, PC).c, "return;")
        self.assertEqual(decode(0x4E800421, PC).mnemonic, "bctrl")

    def test_mflr_mtlr(self):
        self.assertEqual(decode(0x7C0802A6, PC).mnemonic, "mflr")
        self.assertEqual(decode(0x7C0803A6, PC).mnemonic, "mtlr")
        self.assertEqual(decode(0x7C0802A6, PC).fields["spr"], 8)

    def test_mr_and_cmp(self):
        # or r3, r4, r4  == mr r3, r4
        word = (31 << 26) | (4 << 21) | (3 << 16) | (4 << 11) | (444 << 1)
        self.assertEqual(decode(word, PC).mnemonic, "mr")
        d = decode(0x2C030005, PC)  # cmpi cr0, r3, 5
        self.assertEqual(d.mnemonic, "cmpi")
        self.assertIn("PPC_CMP_S(ctx, 0, (int32_t)ctx->r[3], 5);", d.c)

    def test_nop(self):
        self.assertEqual(decode(0x60000000, PC).mnemonic, "nop")

    def test_unimplemented_is_loud(self):
        d = decode(0x00000000, PC)
        self.assertFalse(d.implemented)
        self.assertIn("PPC_UNIMPLEMENTED", d.c)
        # Unknown VMX op4 extended opcode: must not silently decode.
        self.assertFalse(decode((4 << 26) | 2, PC).implemented)  # vmaxub
        self.assertFalse(decode(17 << 26, PC).implemented)  # sc

    def test_coverage(self):
        words = [0x38640005, 0x4E800020, 0x00000000]
        stats = coverage(words, PC)
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["implemented"], 2)
        self.assertEqual(stats["unimplemented"], 1)


class EmitTests(unittest.TestCase):
    def test_module_shape(self):
        src = lift_module({PC: [enc(14, rt=3, imm=1), 0x4E800020]})
        self.assertIn("typedef struct PPCContext", src)
        self.assertIn(f"void sub_{PC:08x}(PPCContext *ctx, uint8_t *base)",
                      src)
        self.assertIn("PPC_LOAD32", src)  # preamble helpers present


def enc31(rt=0, ra=0, rb=0, xo=0, rc=0):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


def enc_a(op, frt, fra, frb, frc, xo):
    return ((op << 26) | (frt << 21) | (fra << 16) | (frb << 11)
            | (frc << 6) | (xo << 1))


def enc_ds(op, rt, ra, disp, xo):
    return (op << 26) | (rt << 21) | (ra << 16) | (disp & 0xFFFC) | xo


class FpuDecodeTests(unittest.TestCase):
    def test_fp_load_store(self):
        self.assertEqual(decode(enc(48, rt=1, ra=4, imm=0), PC).mnemonic,
                         "lfs")
        self.assertEqual(decode(enc(54, rt=1, ra=4, imm=8), PC).mnemonic,
                         "stfd")
        d = decode(enc(51, rt=1, ra=4, imm=-16), PC)
        self.assertEqual(d.mnemonic, "lfdu")
        self.assertIn("ctx->r[4] = ea;", d.c)

    def test_fp_arith(self):
        self.assertEqual(decode(enc_a(63, 3, 1, 2, 0, 21), PC).mnemonic,
                         "fadd")
        self.assertEqual(decode(enc_a(59, 3, 1, 2, 0, 21), PC).mnemonic,
                         "fadds")
        self.assertEqual(decode(enc_a(63, 3, 1, 2, 4, 29), PC).mnemonic,
                         "fmadd")
        d = decode(enc_a(59, 3, 1, 0, 2, 25), PC)  # fmuls f3,f1,f2
        self.assertEqual(d.mnemonic, "fmuls")
        self.assertIn("(float)(ctx->f[1] * ctx->f[2])", d.c)

    def test_fp_cmp_convert(self):
        d = decode(enc31(rt=0, ra=1, rb=2, xo=0) | (63 << 26) ^ (31 << 26),
                   PC)
        self.assertEqual(d.mnemonic, "fcmpu")
        self.assertIn("PPC_FCMP(ctx, 0", d.c)
        frsp = (63 << 26) | (3 << 21) | (1 << 11) | (12 << 1)
        self.assertEqual(decode(frsp, PC).mnemonic, "frsp")
        fctiwz = (63 << 26) | (3 << 21) | (1 << 11) | (15 << 1)
        self.assertEqual(decode(fctiwz, PC).mnemonic, "fctiwz")
        fcfid = (63 << 26) | (3 << 21) | (1 << 11) | (846 << 1)
        self.assertEqual(decode(fcfid, PC).mnemonic, "fcfid")


class Int64DecodeTests(unittest.TestCase):
    def test_ld_std_ldu(self):
        self.assertEqual(decode(enc_ds(58, 3, 4, 16, 0), PC).mnemonic, "ld")
        self.assertEqual(decode(enc_ds(58, 3, 4, 16, 1), PC).mnemonic, "ldu")
        self.assertEqual(decode(enc_ds(58, 3, 4, 16, 2), PC).mnemonic, "lwa")
        d = decode(enc_ds(62, 3, 4, -32, 1), PC)
        self.assertEqual((d.mnemonic, d.fields["disp"]), ("stdu", -32))
        self.assertIn("PPC_STORE64", d.c)

    def test_mul_div_carry(self):
        for xo, name in [(235, "mullw"), (75, "mulhw"), (11, "mulhwu"),
                         (491, "divw"), (459, "divwu"), (233, "mulld"),
                         (489, "divd"), (10, "addc"), (138, "adde"),
                         (8, "subfc"), (136, "subfe")]:
            self.assertEqual(decode(enc31(3, 4, 5, xo), PC).mnemonic, name,
                             name)

    def test_rotates(self):
        rlwimi = (20 << 26) | (4 << 21) | (3 << 16) | (8 << 11) \
            | (0 << 6) | (15 << 1)
        d = decode(rlwimi, PC)
        self.assertEqual(d.mnemonic, "rlwimi")
        rlwnm = (23 << 26) | (4 << 21) | (3 << 16) | (5 << 11) \
            | (0 << 6) | (31 << 1)
        self.assertEqual(decode(rlwnm, PC).mnemonic, "rlwnm")
        # rldicl r3, r4, 8, 32
        rldicl = ((30 << 26) | (4 << 21) | (3 << 16) | (8 << 11)
                  | (0 << 6) | (0 << 3) | (1 << 2))
        d = decode(rldicl, PC)
        self.assertEqual(d.mnemonic, "rldicl")

    def test_reservation(self):
        self.assertEqual(decode(enc31(3, 0, 4, 20), PC).mnemonic, "lwarx")
        d = decode(enc31(3, 0, 4, 150), PC)
        self.assertEqual(d.mnemonic, "stwcx.")
        self.assertIn("res_valid", d.c)
        self.assertEqual(decode(enc31(3, 0, 4, 84), PC).mnemonic, "ldarx")
        self.assertEqual(decode(enc31(3, 0, 4, 182), PC).mnemonic, "stdcx.")


class VmxDecodeTests(unittest.TestCase):
    def test_standard_vmx(self):
        vaddfp = (4 << 26) | (3 << 21) | (1 << 16) | (2 << 11) | 10
        d = decode(vaddfp, PC)
        self.assertEqual(d.mnemonic, "vaddfp")
        self.assertIn("vr[3].f[i]", d.c)
        lvx = enc31(3, 0, 4, 103)
        self.assertEqual(decode(lvx, PC).mnemonic, "lvx")
        self.assertEqual(decode(enc31(3, 0, 4, 231), PC).mnemonic, "stvx")

    def test_vmx128_load_store_regs(self):
        # lvx128 vr100, r0, r4
        lvx128 = ((4 << 26) | (4 << 21) | (4 << 11) | (0x0C << 4)
                  | (3 << 2) | 3)
        d = decode(lvx128, PC)
        self.assertEqual(d.mnemonic, "lvx128")
        self.assertEqual(d.fields["vd"], 100)
        stvx128 = ((4 << 26) | (5 << 21) | (5 << 11) | (0x18 << 4)
                   | (3 << 2) | 3)
        d = decode(stvx128, PC)
        self.assertEqual((d.mnemonic, d.fields["vs"]), ("stvx128", 101))

    def test_vmx128_arith_regs(self):
        # vaddfp128 vr101, vr100, vr100
        w = ((5 << 26) | (5 << 21) | (4 << 16) | (4 << 11) | (1 << 10)
             | (1 << 5) | (1 << 4) | (3 << 2) | 3)
        d = decode(w, PC)
        self.assertEqual(d.mnemonic, "vaddfp128")
        self.assertEqual((d.fields["vd"], d.fields["va"], d.fields["vb"]),
                         (101, 100, 100))
        # vspltisw128 vr3, -1
        w = (6 << 26) | (3 << 21) | (31 << 16) | (0x77 << 4)
        d = decode(w, PC)
        self.assertEqual((d.mnemonic, d.fields["simm"]),
                         ("vspltisw128", -1))

    def test_vmx128_unimplemented_loud(self):
        # vupkd3d128: known mnemonic, not implemented
        w = (6 << 26) | (3 << 21) | (1 << 16) | (2 << 11) | (0x7F << 4)
        d = decode(w, PC)
        self.assertEqual(d.mnemonic, "vupkd3d128")
        self.assertFalse(d.implemented)
        self.assertIn("PPC_UNIMPLEMENTED", d.c)

@unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
class CompileRunTests(unittest.TestCase):
    """Lift small guest functions, compile the C, run it, check results.
    This is the real proof the emitted code means what PPC means."""

    def build_and_run(self, functions, harness):
        src = lift_module(functions) + "\n" + harness
        with tempfile.TemporaryDirectory() as td:
            c_path = os.path.join(td, "lifted.c")
            exe = os.path.join(td, "lifted")
            with open(c_path, "w") as f:
                f.write(src)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra",
                            "-Wno-unused-parameter", c_path, "-o", exe],
                           check=True, capture_output=True, text=True)
            out = subprocess.run([exe], check=True, capture_output=True,
                                 text=True)
            return out.stdout.strip()

    def test_arith_and_memory_endian(self):
        # li r3,40 ; addi r3,r3,2 ; stw r3,0(r4) ; lwz r5,0(r4) ;
        # addi r3,r5,1 ; blr
        words = [
            enc(14, rt=3, imm=40),
            enc(14, rt=3, ra=3, imm=2),
            enc(36, rt=3, ra=4, imm=0),
            enc(32, rt=5, ra=4, imm=0),
            enc(14, rt=3, ra=5, imm=1),
            0x4E800020,
        ]
        harness = r"""
#include <string.h>
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t) {
    (void)ctx; (void)base; (void)t; abort();
}
int main(void) {
    static uint8_t mem[4096];
    PPCContext ctx; memset(&ctx, 0, sizeof ctx);
    ctx.r[4] = 0x100;
    sub_82001000(&ctx, mem);
    /* r3 == 43, and the stored word is big-endian 42 */
    int ok = ctx.r[3] == 43 && mem[0x100] == 0 && mem[0x101] == 0 &&
             mem[0x102] == 0 && mem[0x103] == 42;
    printf(ok ? "OK\n" : "FAIL r3=%llu\n", (unsigned long long)ctx.r[3]);
    return ok ? 0 : 1;
}
"""
        self.assertEqual(self.build_and_run({PC: words}, harness), "OK")

    def test_loop_cmp_branch_and_call(self):
        # caller: li r3,0 ; li r4,1
        # loop:   add r3,r3,r4 ; addi r4,r4,1 ; cmpi cr0,r4,11 ;
        #         blt loop ; bl callee ; blr
        # callee: addi r3,r3,1000 ; blr        (sum 1..10 + 1000 = 1055)
        callee = PC + 0x40
        loop = PC + 8
        add = (31 << 26) | (3 << 21) | (3 << 16) | (4 << 11) | (266 << 1)
        cmpi = (11 << 26) | (4 << 16) | 11
        blt = (16 << 26) | (12 << 21) | (0 << 16) | ((loop - (PC + 20)) & 0xFFFC)
        bl = (18 << 26) | (((callee - (PC + 24)) & 0x03FFFFFC)) | 1
        words = [
            enc(14, rt=3, imm=0),
            enc(14, rt=4, imm=1),
            add,
            enc(14, rt=4, ra=4, imm=1),
            cmpi,
            blt,
            bl,
            0x4E800020,
        ]
        harness = r"""
#include <string.h>
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t) {
    (void)ctx; (void)base; (void)t; abort();
}
int main(void) {
    static uint8_t mem[4096];
    PPCContext ctx; memset(&ctx, 0, sizeof ctx);
    sub_82001000(&ctx, mem);
    int ok = ctx.r[3] == 1055;
    printf(ok ? "OK\n" : "FAIL r3=%llu\n", (unsigned long long)ctx.r[3]);
    return ok ? 0 : 1;
}
"""
        funcs = {PC: words, callee: [enc(14, rt=3, ra=3, imm=1000),
                                     0x4E800020]}
        self.assertEqual(self.build_and_run(funcs, harness), "OK")

    def test_fpu_compile_run(self):
        words = [
            enc(48, rt=1, ra=4, imm=0),          # lfs f1, 0(r4)   = 2.5
            enc_a(59, 2, 1, 1, 0, 21),           # fadds f2,f1,f1  = 5
            enc_a(59, 3, 2, 0, 2, 25),           # fmuls f3,f2,f2  = 25
            enc_a(59, 4, 3, 2, 0, 18),           # fdivs f4,f3,f2  = 5
            (63 << 26) | (5 << 21) | (3 << 11) | (15 << 1),  # fctiwz f5,f3
            enc31(rt=5, ra=5, rb=0, xo=983),     # stfiwx f5, r5, r0
            enc(50, rt=6, ra=4, imm=8),          # lfd f6, 8(r4)   = 1.5
            enc_a(63, 7, 6, 6, 0, 21),           # fadd f7,f6,f6   = 3
            (63 << 26) | (1 << 16) | (6 << 11),  # fcmpu cr0, f7? fra=1..
            0x4E800020,
        ]
        # fix fcmpu: fra=7, frb=6
        words[8] = (63 << 26) | (7 << 16) | (6 << 11)
        harness = r"""
#include <string.h>
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t) {
    (void)ctx; (void)base; (void)t; abort();
}
int main(void) {
    static uint8_t mem[4096];
    PPCContext ctx; memset(&ctx, 0, sizeof ctx);
    float fv = 2.5f; double dv = 1.5;
    uint32_t fb; uint64_t db;
    memcpy(&fb, &fv, 4); memcpy(&db, &dv, 8);
    fb = __builtin_bswap32(fb); db = __builtin_bswap64(db);
    memcpy(mem + 0x100, &fb, 4); memcpy(mem + 0x108, &db, 8);
    ctx.r[4] = 0x100; ctx.r[5] = 0x200;
    sub_82001000(&ctx, mem);
    int ok = ctx.f[2] == 5.0 && ctx.f[3] == 25.0 && ctx.f[4] == 5.0 &&
             ctx.f[7] == 3.0 && mem[0x203] == 25 &&
             ((ctx.cr >> 30) & 1u);  /* CR0 GT: 3.0 > 1.5 */
    printf(ok ? "OK\n" : "FAIL f2=%f f3=%f f4=%f f7=%f mem=%d cr=%x\n",
           ctx.f[2], ctx.f[3], ctx.f[4], ctx.f[7], mem[0x203], ctx.cr);
    return ok ? 0 : 1;
}
"""
        self.assertEqual(self.build_and_run({PC: words}, harness), "OK")

    def test_int64_reservation_carry_rotate(self):
        words = [
            enc_ds(58, 3, 4, 0, 0),              # ld r3, 0(r4)
            enc_ds(62, 3, 4, 8, 0),              # std r3, 8(r4)
            enc(14, rt=5, imm=-1),               # li r5, -1
            enc(14, rt=6, imm=1),                # li r6, 1
            enc31(7, 5, 6, 10),                  # addc r7,r5,r6 = 0, CA=1
            enc31(8, 0, 0, 138),                 # adde r8,r0,r0 = 1
            enc31(9, 3, 6, 491),                 # divw r9,r3,r6
            enc31(10, 0, 4, 20),                 # lwarx r10, r0, r4
            enc31(8, 0, 4, 150),                 # stwcx. r8, r0, r4 (ok)
            enc31(8, 0, 4, 150),                 # stwcx. again (fails)
            0x4E800020,
        ]
        harness = r"""
#include <string.h>
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t) {
    (void)ctx; (void)base; (void)t; abort();
}
int main(void) {
    static uint8_t mem[4096];
    PPCContext ctx; memset(&ctx, 0, sizeof ctx);
    uint64_t v = __builtin_bswap64(0x1122334455667788ull);
    memcpy(mem + 0x100, &v, 8);
    ctx.r[4] = 0x100;
    sub_82001000(&ctx, mem);
    uint64_t stored; memcpy(&stored, mem + 0x108, 8);
    stored = __builtin_bswap64(stored);
    /* r7=0 (carry out), r8=1, stored copy intact, second stwcx. failed
       so CR0 EQ clear, and mem word at 0x100 got r8=1 stored by first */
    int ok = ctx.r[3] == 0x1122334455667788ull && stored == ctx.r[3] &&
             ctx.r[7] == 0 && ctx.r[8] == 1 && mem[0x103] == 1 &&
             !((ctx.cr >> 29) & 1u);
    printf(ok ? "OK\n" : "FAIL r3=%llx r7=%llu r8=%llu cr=%x\n",
           (unsigned long long)ctx.r[3], (unsigned long long)ctx.r[7],
           (unsigned long long)ctx.r[8], ctx.cr);
    return ok ? 0 : 1;
}
"""
        self.assertEqual(self.build_and_run({PC: words}, harness), "OK")

    def test_vmx128_compile_run(self):
        lvx128 = ((4 << 26) | (4 << 21) | (4 << 11) | (0x0C << 4)
                  | (3 << 2) | 3)                       # lvx128 vr100,r0,r4
        vadd = ((5 << 26) | (5 << 21) | (4 << 16) | (4 << 11) | (1 << 10)
                | (1 << 5) | (1 << 4) | (3 << 2) | 3)  # vaddfp128 vr101,vr100,vr100
        vmadd = ((5 << 26) | (5 << 21) | (5 << 16) | (4 << 11) | (1 << 10)
                 | (3 << 6) | (1 << 5) | (1 << 4) | (3 << 2) | 3)
        # vmaddfp128 vr101, vr101, vr100, vr101 -> 2x*x + 2x for x=1..4
        stvx128 = ((4 << 26) | (5 << 21) | (5 << 11) | (0x18 << 4)
                   | (3 << 2) | 3)                     # stvx128 vr101,r0,r5
        words = [lvx128, vadd, vmadd, stvx128, 0x4E800020]
        harness = r"""
#include <string.h>
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t t) {
    (void)ctx; (void)base; (void)t; abort();
}
int main(void) {
    static uint8_t mem[4096];
    PPCContext ctx; memset(&ctx, 0, sizeof ctx);
    float in[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    int i;
    for (i = 0; i < 4; i++) {
        uint32_t b; memcpy(&b, &in[i], 4); b = __builtin_bswap32(b);
        memcpy(mem + 0x100 + 4 * i, &b, 4);
    }
    ctx.r[4] = 0x100; ctx.r[5] = 0x200;
    sub_82001000(&ctx, mem);
    /* lane x: (2x)*(x) + 2x = 2x^2+2x -> 4, 12, 24, 40 */
    float want[4] = {4.0f, 12.0f, 24.0f, 40.0f};
    int ok = 1;
    for (i = 0; i < 4; i++) {
        uint32_t b; float got;
        memcpy(&b, mem + 0x200 + 4 * i, 4); b = __builtin_bswap32(b);
        memcpy(&got, &b, 4);
        if (got != want[i]) ok = 0;
    }
    printf(ok ? "OK\n" : "FAIL vr101=%f %f %f %f\n", ctx.vr[101].f[0],
           ctx.vr[101].f[1], ctx.vr[101].f[2], ctx.vr[101].f[3]);
    return ok ? 0 : 1;
}
"""
        self.assertEqual(self.build_and_run({PC: words}, harness), "OK")


if __name__ == "__main__":
    unittest.main()
