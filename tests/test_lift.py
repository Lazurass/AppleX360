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
        # VMX128 (op 4) not in this slice: must not silently decode.
        self.assertFalse(decode(4 << 26, PC).implemented)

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


if __name__ == "__main__":
    unittest.main()
