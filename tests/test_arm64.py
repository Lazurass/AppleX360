"""Tests for the direct PPC -> AArch64 backend (x360/arm64.py).

Encoding vectors were taken from ``clang -target arm64-apple-ios17.0``
output.  The Mach-O tests parse the object back; when clang + lld are
available they also link the object with a stub runtime for
arm64-apple-ios17.0 as a link proof (the guest code itself only runs
on Apple silicon, so there is no execution test here).
"""

import math
import random
import shutil
import struct
from decimal import Decimal, localcontext
import subprocess
import tempfile
import unittest
from pathlib import Path

from x360 import arm64
from x360.arm64 import compile_function, write_macho_object

BLR = 0x4E800020


def d_form(op, rt, ra, si):
    return op << 26 | rt << 21 | ra << 16 | (si & 0xFFFF)


def x_form(op, rt, ra, rb, xo, rc=0):
    return op << 26 | rt << 21 | ra << 16 | rb << 11 | xo << 1 | rc


def b_form(target_delta, lk=0, aa=0):
    return 18 << 26 | (target_delta & 0x03FFFFFC) | aa << 1 | lk


def bc_form(bo, bi, delta, lk=0, aa=0):
    return 16 << 26 | bo << 21 | bi << 16 | (delta & 0xFFFC) | aa << 1 | lk


def words_of(code):
    return list(struct.unpack("<%dI" % (len(code) // 4), code))


class TestEncodings(unittest.TestCase):
    """Vectors verified against clang -target arm64-apple-ios17.0."""

    def test_context_offsets(self):
        self.assertEqual(arm64.CTX_R + 31 * 8, 248)
        self.assertEqual(arm64.CTX_F, 256)
        self.assertEqual(arm64.CTX_VR, 512)
        self.assertEqual(arm64.CTX_LR, 2560)
        self.assertEqual(arm64.CTX_CTR, 2568)
        self.assertEqual(arm64.CTX_CR, 2576)
        self.assertEqual(arm64.CTX_XER, 2580)
        self.assertEqual(arm64.CTX_FPSCR, 2584)
        self.assertEqual(arm64.CTX_VSCR, 2588)
        self.assertEqual(arm64.CTX_SR, 2592)
        self.assertEqual(arm64.CTX_MSR, 2656)
        self.assertEqual(arm64.CTX_RES_ADDR, 2664)
        self.assertEqual(arm64.CTX_RES_VAL, 2672)
        self.assertEqual(arm64.CTX_RES_VALID, 2680)

    def test_prologue_epilogue(self):
        self.assertEqual(arm64.PROLOGUE[:3],
                         (0xA9BE7BFD, 0x910003FD, 0xA90153F3))
        self.assertEqual(arm64.PROLOGUE[3], 0xAA0003F3)   # mov x19, x0
        self.assertEqual(arm64.PROLOGUE[4], 0xAA0103F4)   # mov x20, x1
        self.assertEqual(arm64.EPILOGUE, (0xA94153F3, 0xA8C27BFD))
        self.assertEqual(arm64.A64_RET, 0xD65F03C0)

    def test_alu_encodings(self):
        a = arm64
        self.assertEqual(a.a64_add_imm(8, 9, 5), 0x91001528)
        self.assertEqual(a.a64_add_imm(8, 9, 5, sub=True), 0xD1001528)
        self.assertEqual(a.a64_add_imm(8, 9, 5, setflags=True), 0xB1001528)
        self.assertEqual(a.a64_add_imm(8, 9, 5, sub=True, setflags=True),
                         0xF1001528)
        self.assertEqual(a.a64_reg(0x8B000000, 10, 9, 8), 0x8B0A0128)
        self.assertEqual(a.a64_reg(0xCB000000, 10, 9, 8), 0xCB0A0128)
        self.assertEqual(a.a64_reg(0xAB000000, 10, 9, 8), 0xAB0A0128)
        self.assertEqual(a.a64_reg(0xEB000000, 10, 9, 8), 0xEB0A0128)
        self.assertEqual(a.a64_reg(0x8A000000, 10, 9, 8), 0x8A0A0128)
        self.assertEqual(a.a64_reg(0xAA000000, 10, 9, 8), 0xAA0A0128)
        self.assertEqual(a.a64_reg(0xCA000000, 10, 9, 8), 0xCA0A0128)
        self.assertEqual(a.a64_reg(0x8A200000, 10, 9, 8), 0x8A2A0128)
        self.assertEqual(a.a64_reg(0xAA200000, 10, 9, 8), 0xAA2A0128)
        self.assertEqual(a.a64_reg(0xCA200000, 10, 9, 8), 0xCA2A0128)
        # 32-bit forms clear bit 31.
        self.assertEqual(a.a64_reg(0x8A000000, 10, 9, 8, sf=0), 0x0A0A0128)
        self.assertEqual(a.a64_reg(0x9B007C00, 10, 9, 8), 0x9B0A7D28)
        self.assertEqual(a.a64_reg(0x9B407C00, 10, 9, 8), 0x9B4A7D28)
        self.assertEqual(a.a64_reg(0x9BC07C00, 10, 9, 8), 0x9BCA7D28)
        self.assertEqual(a.a64_reg(0x9AC00C00, 10, 9, 8), 0x9ACA0D28)
        self.assertEqual(a.a64_reg(0x9AC00800, 10, 9, 8), 0x9ACA0928)
        self.assertEqual(a.a64_reg(0x9AC02000, 10, 9, 8), 0x9ACA2128)
        self.assertEqual(a.a64_reg(0x9AC02400, 10, 9, 8), 0x9ACA2528)
        self.assertEqual(a.a64_reg(0x9AC02800, 10, 9, 8), 0x9ACA2928)
        self.assertEqual(a.a64_reg(0x9AC02C00, 10, 9, 8), 0x9ACA2D28)

    def test_load_store_encodings(self):
        a = arm64
        self.assertEqual(a.a64_ldr_imm(8, 19, 24), 0xF9400E68)
        self.assertEqual(a.a64_str_imm(8, 19, 24), 0xF9000E68)
        self.assertEqual(a.a64_ldr_imm(8, 19, 2576, size=4), 0xB94A1268)
        self.assertEqual(a.a64_str_imm(8, 19, 2576, size=4), 0xB90A1268)
        # Register-offset forms, [x20, x9].
        self.assertEqual(a.a64_ldr_reg(8, 20, 9, 8), 0xF8696A88)
        self.assertEqual(a.a64_str_reg(8, 20, 9, 8), 0xF8296A88)
        self.assertEqual(a.a64_ldr_reg(8, 20, 9, 4), 0xB8696A88)
        self.assertEqual(a.a64_str_reg(8, 20, 9, 4), 0xB8296A88)
        self.assertEqual(a.a64_ldr_reg(8, 20, 9, 1), 0x38696A88)
        self.assertEqual(a.a64_str_reg(8, 20, 9, 1), 0x38296A88)
        self.assertEqual(a.a64_ldr_reg(8, 20, 9, 2), 0x78696A88)
        self.assertEqual(a.a64_str_reg(8, 20, 9, 2), 0x78296A88)

    def test_misc_encodings(self):
        a = arm64
        self.assertEqual(a.a64_mov_reg(8, 9), 0xAA0903E8)
        self.assertEqual(a.a64_movz(8, 0x1234), 0xD2824688)
        self.assertEqual(a.a64_movk(8, 0x5678, hw=1), 0xF2AACF08)
        self.assertEqual(a.a64_movn(8, 0), 0x92800008)
        self.assertEqual(0xDAC00C00 | 9 << 5 | 8, 0xDAC00D28)   # rev x8, x9
        self.assertEqual(0x5AC00800 | 9 << 5 | 8, 0x5AC00928)   # rev w8, w9
        self.assertEqual(0x5AC00400 | 9 << 5 | 8, 0x5AC00528)   # rev16 w8, w9
        self.assertEqual(0x93401C00 | 9 << 5 | 8, 0x93401D28)   # sxtb x8, w9
        self.assertEqual(0x93403C00 | 9 << 5 | 8, 0x93403D28)   # sxth x8, w9
        self.assertEqual(0x93407C00 | 9 << 5 | 8, 0x93407D28)   # sxtw x8, w9
        self.assertEqual(0x5AC01000 | 9 << 5 | 8, 0x5AC01128)   # clz w8, w9
        self.assertEqual(a.a64_ubfx(8, 9, 29, 1), 0xD35D7528)
        self.assertEqual(a.a64_ubfx(8, 9, 0, 32), 0xD3407D28)
        self.assertEqual(a.a64_cmp_reg(8, 9), 0xEB09011F)
        self.assertEqual(a.a64_cmp_reg(8, 9, sf=0), 0x6B09011F)
        self.assertEqual(a.a64_cmp_imm(8, 0), 0xF100011F)
        self.assertEqual(a.a64_cmp_imm(8, 0, sf=0), 0x7100011F)
        self.assertEqual(a.a64_cset(8, a.COND_LT), 0x9A9FA7E8)
        self.assertEqual(a.a64_cset(8, a.COND_GT), 0x9A9FD7E8)
        self.assertEqual(a.a64_cset(8, a.COND_EQ), 0x9A9F17E8)
        self.assertEqual(a.a64_cset(8, a.COND_CS), 0x9A9F37E8)
        self.assertEqual(a.a64_cset(8, a.COND_CC), 0x9A9F27E8)
        self.assertEqual(a.a64_lsl_imm(8, 9, 3), 0xD37DF128)
        self.assertEqual(a.a64_lsr_imm(8, 9, 3), 0xD343FD28)
        self.assertEqual(a.a64_asr_imm(8, 9, 3), 0x9343FD28)
        self.assertEqual(a.a64_asr_imm(8, 9, 31, sf=0), 0x131F7D28)
        self.assertEqual(a.a64_ror_imm(8, 9, 5), 0x93C91528)
        self.assertEqual(a.a64_ror_imm(8, 9, 5, sf=0), 0x13891528)
        self.assertEqual(a.a64_b_cond(a.COND_NE, 4), 0x54000021)
        self.assertEqual(a.a64_b(0), 0x14000000)
        self.assertEqual(a.a64_b(0, link=True), 0x94000000)
        self.assertEqual(a.a64_brk(), 0xD4206C00)
        self.assertEqual(a.A64_NOP, 0xD503201F)


class TestCompileFunction(unittest.TestCase):
    def test_li_addi_blr(self):
        words = [d_form(14, 3, 0, 42), d_form(14, 4, 3, 1), BLR]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.instructions, 3)
        self.assertEqual(result.supported, 3)
        self.assertEqual(result.unsupported, [])
        self.assertTrue(result.complete)
        code = words_of(result.code)
        self.assertEqual(code[:5], list(arm64.PROLOGUE))
        self.assertIn(arm64.a64_movz(8, 42), code)               # li r3, 42
        self.assertIn(arm64.a64_str_imm(8, 19, 3 * 8), code)     # -> ctx r3
        self.assertIn(arm64.a64_ldr_imm(9, 19, 3 * 8), code)     # addi src
        self.assertEqual(code[-7:-4], list(arm64.EPILOGUE) + [arm64.A64_RET])
        # Jump table: 3 guest words + end entry, s32 offsets.
        self.assertEqual(len(code[-4:]), 4)

    def test_lwz_stw_big_endian(self):
        words = [d_form(32, 3, 4, 0),      # lwz r3, 0(r4)
                 d_form(36, 3, 4, 4),      # stw r3, 4(r4)
                 BLR]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.supported, 3)
        code = words_of(result.code)
        self.assertIn(0x5AC00908, code)    # rev w8, w8 (BE swap)
        self.assertIn(arm64.a64_ldr_reg(8, 14, 31, 4), code)
        self.assertIn(arm64.a64_str_reg(8, 14, 31, 4), code)
        # EA truncated to 32 bits and added to base x20.
        self.assertIn(arm64.a64_ubfx(14, 14, 0, 32), code)
        self.assertIn(arm64.a64_reg(0x8B000000, 14, 20, 14), code)

    def test_cmpi_bc_intra(self):
        pc = 0x2000
        words = [d_form(11, 0, 3, 10),          # cmpi cr0, r3, 10
                 bc_form(12, 2, 8),             # beq +8 (skip li)
                 d_form(14, 3, 0, 1),           # li r3, 1
                 BLR]
        result = compile_function(words, pc)
        self.assertEqual(result.supported, 4)
        code = words_of(result.code)
        # The intra branch is a patched b.ne over the eval result.
        branches = [(i, w) for i, w in enumerate(code)
                    if w >> 24 == 0x54 and (w & 0xF) == 1]
        # Interior-dispatch b.ne (unaligned x2) + the intra b.ne.
        self.assertEqual(len(branches), 2)
        idx, word = branches[1]
        imm19 = struct.unpack("<i", struct.pack(
            "<I", ((word >> 5) & 0x7FFFF) << 13))[0] >> 13
        target_off = 4 * idx + 4 * imm19
        # Target must land on the blr sequence (eval + skip + epilogue),
        # i.e. after the li r3, 1 store.
        li_store = code.index(arm64.a64_str_imm(8, 19, 3 * 8),
                              code.index(arm64.a64_movz(8, 1)))
        self.assertGreater(target_off, 4 * li_store)
        self.assertEqual(code[target_off // 4], arm64.a64_movz(8, 1))

    def test_bl_external_reloc(self):
        pc = 0x1000
        words = [b_form(0x100, lk=1), BLR]       # bl 0x1100
        result = compile_function(words, pc)
        self.assertEqual(result.supported, 2)
        self.assertEqual(len(result.relocations), 1)
        offset, symbol = result.relocations[0]
        self.assertEqual(symbol, "_sub_00001100")
        code = words_of(result.code)
        self.assertEqual(code[offset // 4], 0x94000000)   # bl placeholder
        # Guest LR set to pc + 4 before the call, args in x0/x1.
        self.assertIn(arm64.a64_movz(8, pc + 4), code)
        self.assertIn(arm64.a64_str_imm(8, 19, arm64.CTX_LR), code)
        self.assertIn(arm64.a64_mov_reg(0, 19), code)
        self.assertIn(arm64.a64_mov_reg(1, 20), code)

    def test_tail_branch_external_reloc(self):
        words = [b_form(0x200)]                  # b 0x1200 (tail)
        result = compile_function(words, 0x1000)
        self.assertEqual(result.relocations[0][1], "_sub_00001200")
        code = words_of(result.code)
        offset = result.relocations[0][0]
        self.assertEqual(code[offset // 4], 0x14000000)
        # Epilogue, then x2 = target, then the tail branch (no ret).
        self.assertEqual(code[offset // 4 - 3:offset // 4 - 1],
                         list(arm64.EPILOGUE))
        self.assertEqual(code[offset // 4 - 1],
                         arm64.a64_movz(2, 0x1200))

    def test_unsupported_vmx_fpu_counted_and_brk(self):
        # lvx + fadd + mtfsf + vexptefp are supported now; lswx
        # stays loud.
        lvx = x_form(31, 3, 4, 5, 103)           # lvx (VMX load)
        fadd = 63 << 26 | 1 << 21 | 2 << 16 | 3 << 11 | 21 << 1
        mtfsf = 63 << 26 | 0xFF << 16 | 3 << 11 | 711 << 1
        ok = compile_function([lvx, fadd, mtfsf, BLR], 0x1000)
        self.assertEqual(ok.unsupported, [])
        vexptefp = 4 << 26 | 1 << 21 | 0 << 16 | 2 << 11 | 394
        lswx = x_form(31, 3, 4, 5, 533)
        words = [d_form(14, 3, 0, 1), vexptefp, lswx, BLR]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.supported, 3)
        self.assertEqual(len(result.unsupported), 1)
        self.assertFalse(result.complete)
        self.assertEqual([u[0] for u in result.unsupported],
                         [0x1008])
        self.assertIn("lswx", result.unsupported[0][2])
        code = words_of(result.code)
        self.assertEqual(code.count(arm64.a64_brk()), 1)

    def test_bc_ctr_decrement(self):
        # bdnz back to self: BO=16 (ignore CR, decrement, branch if != 0)
        words = [d_form(14, 3, 3, -1), bc_form(16, 0, -4), BLR]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.supported, 3)
        code = words_of(result.code)
        self.assertIn(arm64.a64_ldr_imm(9, 19, arm64.CTX_CTR), code)
        self.assertIn(arm64.a64_add_imm(9, 9, 1, sub=True), code)
        self.assertIn(arm64.a64_str_imm(9, 19, arm64.CTX_CTR), code)
        self.assertIn(arm64.a64_cset(10, arm64.COND_NE), code)

    def test_addic_ca_and_record(self):
        words = [d_form(13, 3, 4, -1), BLR]      # addic. r3, r4, -1
        result = compile_function(words, 0x1000)
        self.assertEqual(result.supported, 2)
        code = words_of(result.code)
        self.assertIn(arm64.a64_reg(0xAB000000, 10, 9, 8), code)  # adds
        self.assertIn(arm64.a64_cset(11, arm64.COND_CS), code)    # CA
        self.assertIn(arm64.a64_str_imm(12, 19, arm64.CTX_XER, size=4), code)
        self.assertIn(arm64.a64_cset(11, arm64.COND_LT), code)    # CR0 LT

    def test_bctrl_indirect_reloc(self):
        bctrl = 19 << 26 | 20 << 21 | 528 << 1 | 1
        result = compile_function([bctrl, BLR], 0x1000)
        self.assertEqual(result.supported, 2)
        self.assertEqual([s for _o, s in result.relocations],
                         ["_ppc_call_indirect"])
        code = words_of(result.code)
        self.assertIn(arm64.a64_ldr_imm(2, 19, arm64.CTX_CTR), code)

    def test_padding_zero_word(self):
        result = compile_function([0, d_form(14, 3, 0, 1), 0, BLR], 0x1000)
        self.assertEqual(result.instructions, 4)
        self.assertEqual(result.padding, 2)
        self.assertEqual(result.supported, 2)
        self.assertEqual(result.unsupported, [])

    def test_intra_bl_entry_wrapper(self):
        words = [b_form(8, lk=1), BLR, BLR]      # bl into own body
        result = compile_function(words, 0x1000)
        self.assertEqual(result.unsupported, [])
        self.assertEqual(result.relocations[0][1], "_sub_00001008")
        # Body-range symbol + one wrapper symbol, defined after
        # the body epilogue+ret+jump table: movz x2, #0x1008;
        # b _sub_00001000 (reloc).
        self.assertEqual(len(result.extra_symbols), 2)
        self.assertEqual(result.extra_symbols[0][0],
                         "_subend_00001000_0000100c")
        name, off = result.extra_symbols[1]
        self.assertEqual(name, "_sub_00001008")
        code = words_of(result.code)
        self.assertEqual(code[off // 4], arm64.a64_movz(2, 0x1008))
        self.assertEqual(code[off // 4 + 1], 0x14000000)   # b placeholder
        self.assertEqual(result.relocations[-1],
                         (off + 4, "_sub_00001000"))
        # Jump-table dispatch right after the prologue covers
        # every aligned pc, not just registered interior targets:
        # sub x8, x2, pc; cmp x8, size; b.hi/b.ne start; adr/ldr/br.
        self.assertEqual(code[5], arm64.a64_movz(8, 0x1000))
        self.assertEqual(code[6], 0xCB080048)   # sub x8, x2, x8
        self.assertIn(0xB868692A, code)         # ldr w10, [x9, x8]
        self.assertIn(0xD61F0140, code)         # br x10
        # Known entry: no wrapper, plain BL reloc to the known symbol.
        known = compile_function(words, 0x1000, known_entries={0x1008})
        self.assertEqual(known.unsupported, [])
        self.assertEqual([n for n, _o in known.extra_symbols],
                         ["_subend_00001000_0000100c"])
        self.assertEqual(known.relocations[0][1], "_sub_00001008")

    def test_oe_form_unsupported(self):
        add_o = x_form(31, 3, 4, 5, 266 + 512)   # addo r3, r4, r5
        result = compile_function([add_o, BLR], 0x1000)
        self.assertEqual(len(result.unsupported), 1)
        self.assertIn("OE", result.unsupported[0][2])

    def test_wide_coverage_sample(self):
        """A spread of the supported integer core translates cleanly."""
        words = [
            d_form(15, 3, 0, 0x1234),            # lis r3, 0x1234
            d_form(24, 3, 3, 0x5678),            # ori r3, r3, 0x5678
            d_form(28, 4, 3, 0x00FF),            # andi. r4, r3, 0xff
            x_form(31, 5, 3, 4, 266, rc=1),      # add. r5, r3, r4
            x_form(31, 6, 5, 4, 40),             # subf r6, r5, r4
            x_form(31, 7, 3, 4, 235),            # mullw r7, r3, r4
            x_form(31, 8, 3, 4, 491),            # divw r8, r3, r4
            x_form(31, 3, 9, 4, 24),             # slw r9, r3, r4
            x_form(31, 3, 9, 5, 824),            # srawi r9, r3, 5
            x_form(31, 3, 9, 0, 954),            # extsb r9, r3
            x_form(31, 3, 9, 0, 26),             # cntlzw r9, r3
            21 << 26 | 3 << 21 | 9 << 16 | 4 << 11 | 0 << 6 | 31 << 1,
            # rlwinm r9, r3, 4, 0, 31
            d_form(33, 3, 4, 16),                # lwzu r3, 16(r4)
            d_form(37, 3, 4, 16),                # stwu r3, 16(r4)
            58 << 26 | 3 << 21 | 4 << 16 | 8,    # ld r3, 8(r4)
            62 << 26 | 3 << 21 | 4 << 16 | 8,    # std r3, 8(r4)
            x_form(31, 3, 4, 5, 534),            # lwbrx r3, r4, r5
            x_form(31, 3, 4, 5, 662),            # stwbrx r3, r4, r5
            x_form(31, 3, 0, 0, 19),             # mfcr r3
            x_form(31, 3, 8, 0, 339),            # mflr r3 (spr 8 swapped)
            x_form(31, 3, 8, 0, 467),            # mtlr r3
            BLR,
        ]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.unsupported, [])
        self.assertEqual(result.supported, len(words))


def a_form(op, frt, fra, frb, frc, xo_a, rc=0):
    return (op << 26 | frt << 21 | fra << 16 | frb << 11
            | frc << 6 | xo_a << 1 | rc)


def vmx_form(vd, va, vb, xo):
    return 4 << 26 | vd << 21 | va << 16 | vb << 11 | xo


def vmx_va_form(vd, va, vb, vc, form):
    return 4 << 26 | vd << 21 | va << 16 | vb << 11 | vc << 6 | form


def vmx128_form(op, vd, va, vb, low):
    """op5/op6 with split 7-bit register fields; low = bits 0-10."""
    return (op << 26 | (vd & 31) << 21 | (va & 31) << 16
            | (vb & 31) << 11 | ((va >> 6) & 1) << 10
            | ((va >> 5) & 1) << 5 | ((vd >> 5) & 3) << 2
            | (vb >> 5) & 3 | low)


def ldst128_form(vd, ra, rb, xo):
    return (4 << 26 | (vd & 31) << 21 | ra << 16 | rb << 11
            | xo << 4 | ((vd >> 5) & 3) << 2 | 3)


class TestFpVmxEncodings(unittest.TestCase):
    """Vectors verified against clang -target arm64-apple-ios17.0."""

    def test_fp_ldst_and_scalar(self):
        a = arm64
        self.assertEqual(a.a64_ldr_fp_imm(0, 19, 256, "d"), 0xFD408260)
        self.assertEqual(a.a64_str_fp_imm(0, 19, 264, "d"), 0xFD008660)
        self.assertEqual(a.a64_ldr_fp_imm(0, 19, 256, "s"), 0xBD410260)
        self.assertEqual(a.a64_ldr_fp_imm(0, 19, 512, "q"), 0x3DC08260)
        self.assertEqual(a.a64_str_fp_imm(0, 19, 528, "q"), 0x3D808660)
        # fadd/fsub/fmul/fdiv d0, d1, d2 and single forms
        self.assertEqual(a.a64_fp3(0x1E602800, 2, 1, 0), 0x1E622820)
        self.assertEqual(a.a64_fp3(0x1E603800, 2, 1, 0), 0x1E623820)
        self.assertEqual(a.a64_fp3(0x1E600800, 2, 1, 0), 0x1E620820)
        self.assertEqual(a.a64_fp3(0x1E601800, 2, 1, 0), 0x1E621820)
        self.assertEqual(a.a64_fp3(0x1E202800, 2, 1, 0), 0x1E222820)
        # fmadd/fmsub/fnmadd/fnmsub d0, d1, d2, d3 (+ single fmadd)
        self.assertEqual(a.a64_fmadd(0x1F400000, 2, 1, 3, 0), 0x1F420C20)
        self.assertEqual(a.a64_fmadd(0x1F408000, 2, 1, 3, 0), 0x1F428C20)
        self.assertEqual(a.a64_fmadd(0x1F600000, 2, 1, 3, 0), 0x1F620C20)
        self.assertEqual(a.a64_fmadd(0x1F608000, 2, 1, 3, 0), 0x1F628C20)
        self.assertEqual(a.a64_fmadd(0x1F000000, 2, 1, 3, 0), 0x1F020C20)
        # fcmp / fcsel / converts / moves
        self.assertEqual(a.a64_fp3(0x1E602000, 1, 0, 0), 0x1E612000)
        self.assertEqual(0x1E602008 | 1 << 5, 0x1E602028)   # fcmp d1, #0
        self.assertEqual(a.a64_fp3(0x1E600C00 | 10 << 12, 2, 1, 0),
                         0x1E62AC20)                        # fcsel ge
        self.assertEqual(a.a64_fp2(0x1E780000, 1, 8), 0x1E780028)
        self.assertEqual(a.a64_fp2(0x9E780000, 1, 8), 0x9E780028)
        self.assertEqual(a.a64_fp2(0x1E644000, 1, 0), 0x1E644020)
        self.assertEqual(a.a64_fp2(0x9E620000, 8, 0), 0x9E620100)
        self.assertEqual(a.a64_fp2(0x9E660000, 1, 8), 0x9E660028)
        self.assertEqual(a.a64_fp2(0x1E604000, 2, 0), 0x1E604040)
        self.assertEqual(a.a64_cset(11, a.COND_MI), 0x9A9F57EB)
        self.assertEqual(a.a64_cset(11, a.COND_VS), 0x9A9F77EB)

    def test_neon_encodings(self):
        a = arm64
        self.assertEqual(a.a64_fp2(0x6E200800, 1, 0), 0x6E200820)  # rev32
        self.assertEqual(a.a64_fp3(0x4E20D400, 2, 1, 0), 0x4E22D420)
        self.assertEqual(a.a64_fp3(0x4EA0D400, 2, 1, 0), 0x4EA2D420)
        self.assertEqual(a.a64_fp3(0x6E20DC00, 2, 1, 0), 0x6E22DC20)
        self.assertEqual(a.a64_fp3(0x4E20CC00, 2, 1, 0), 0x4E22CC20)
        self.assertEqual(a.a64_fp3(0x4EA0CC00, 2, 1, 0), 0x4EA2CC20)
        self.assertEqual(a.a64_fp3(0x6EA01C00, 2, 1, 0), 0x6EA21C20)  # bit
        self.assertEqual(a.a64_neon3(0x4E208400, "b", 2, 1, 0), 0x4E228420)
        self.assertEqual(a.a64_neon3(0x4E208400, "h", 2, 1, 0), 0x4E628420)
        self.assertEqual(a.a64_neon3(0x6E208400, "w", 2, 1, 0), 0x6EA28420)
        self.assertEqual(a.a64_neon3(0x4E003800, "b", 2, 1, 0), 0x4E023820)
        self.assertEqual(a.a64_neon3(0x4E007800, "h", 2, 1, 0), 0x4E427820)
        self.assertEqual(a.a64_neon3(0x4E003800, "w", 2, 1, 0), 0x4E823820)
        self.assertEqual(a.a64_dup_elem(0, 1, "s", 2), 0x4E140420)
        self.assertEqual(a.a64_dup_elem(0, 1, "h", 3), 0x4E0E0420)
        self.assertEqual(a.a64_dup_elem(0, 1, "b", 15), 0x4E1F0420)
        self.assertEqual(a.a64_dup_gpr(0, 8, "s"), 0x4E040D00)
        self.assertEqual(a.a64_dup_gpr(0, 8, "h"), 0x4E020D00)
        self.assertEqual(a.a64_dup_gpr(0, 8, "b"), 0x4E010D00)
        self.assertEqual(a.a64_ins_gpr(0, 1, 8, "s"), 0x4E0C1D00)
        self.assertEqual(a.a64_ins_gpr(0, 1, 8, "d"), 0x4E181D00)
        self.assertEqual(a.a64_ins_elem(1, 0, 2, 3, "s"), 0x6E046441)
        self.assertEqual(a.a64_ins_elem(1, 2, 2, 1, "s"), 0x6E142441)
        self.assertEqual(a.a64_umov(8, 0, "s", 2), 0x0E143C08)
        self.assertEqual(a.a64_umov(8, 0, "d", 1), 0x4E183C08)
        self.assertEqual(a.a64_umov(8, 0, "b", 3), 0x0E073C08)
        self.assertEqual(a.a64_tbl(0, 1, 3, True), 0x4E032020)
        self.assertEqual(a.a64_tbl(0, 1, 3, False), 0x4E030020)
        self.assertEqual(a.a64_ext(0, 1, 2, 5), 0x6E022820)
        self.assertEqual(a.a64_ext(0, 1, 2, 0), 0x6E020020)
        self.assertEqual(a.a64_movi_zero(3), 0x4F00E403)
        self.assertEqual(a.a64_fcvt_fixed(0x4F00E400, 5, 1, 0), 0x4F3BE420)
        self.assertEqual(a.a64_fcvt_fixed(0x6F00E400, 5, 1, 0), 0x6F3BE420)
        self.assertEqual(a.a64_fcvt_fixed(0x4F00FC00, 5, 1, 0), 0x4F3BFC20)
        self.assertEqual(a.a64_fcvt_fixed(0x6F00FC00, 31, 1, 0), 0x6F21FC20)
        self.assertEqual(a.a64_fp2(0x4E21D800, 1, 0), 0x4E21D820)  # scvtf
        self.assertEqual(a.a64_fp2(0x4EA1B800, 1, 0), 0x4EA1B820)  # fcvtzs
        self.assertEqual(a.a64_fp2(0x4E218800, 1, 0), 0x4E218820)  # frintn
        self.assertEqual(a.a64_neon3(0x6E200C00, "b", 2, 1, 0), 0x6E220C20)
        self.assertEqual(a.a64_neon3(0x4E202C00, "h", 2, 1, 0), 0x4E622C20)
        self.assertEqual(a.a64_neon3(0x6E206400, "w", 2, 1, 0), 0x6EA26420)
        self.assertEqual(a.a64_neon3(0x4E201400, "w", 2, 1, 0), 0x4EA21420)
        self.assertEqual(a.a64_neon3(0x6E204400, "w", 2, 1, 0), 0x6EA24420)
        self.assertEqual(a.a64_neon3(0x4E204400, "h", 2, 1, 0), 0x4E624420)
        self.assertEqual(a.a64_fp2(0x0E214800, 1, 0), 0x0E214820)  # sqxtn
        self.assertEqual(a.a64_fp2(0x6E212800, 1, 0), 0x6E212820)  # sqxtun2
        self.assertEqual(a.a64_fp2(0x4E612800, 1, 0), 0x4E612820)  # xtn2 .8h
        self.assertEqual(a.a64_fp2(0x0F08A400, 1, 0), 0x0F08A420)  # sxtl
        self.assertEqual(a.a64_fp2(0x4F10A400, 1, 0), 0x4F10A420)  # sxtl2
        self.assertEqual(a.a64_mrs_fpcr(16), 0xD53B4410)
        self.assertEqual(a.a64_msr_fpcr(16), 0xD51B4410)
        self.assertEqual(a.a64_mrs_fpsr(16), 0xD53B4430)
        self.assertEqual(a.a64_orr_fz(17, 16), 0xB2680211)
        self.assertEqual(a.a64_tst_qc(16), 0xF265021F)
        self.assertEqual(a.a64_ldrb_imm(8, 14, 5), 0x394015C8)
        self.assertEqual(a.a64_strb_imm(8, 19, 2559), 0x3927FE68)
        self.assertEqual(a.a64_reg(0xBA000000, 10, 9, 8), 0xBA0A0128)
        self.assertEqual(a.a64_reg(0xFA000000, 10, 9, 8), 0xFA0A0128)
        self.assertEqual(a.a64_reg(0x9B407C00, 10, 9, 8), 0x9B4A7D28)
        self.assertEqual(a.a64_reg(0x9BC07C00, 10, 9, 8), 0x9BCA7D28)


class TestFpVmxCoverage(unittest.TestCase):
    def assert_supported(self, words):
        result = compile_function(words + [BLR], 0x1000)
        self.assertEqual(result.unsupported, [],
                         [u[2] for u in result.unsupported])
        self.assertEqual(result.supported, len(words) + 1)
        return result

    def test_fpu_coverage(self):
        words = [d_form(op, 1, 4, 8) for op in range(48, 56)]
        words += [x_form(31, 1, 4, 5, xo) for xo in
                  (535, 567, 599, 631, 663, 695, 727, 759, 983)]
        for op in (59, 63):
            for xo_a in (18, 20, 21, 22, 23, 24, 25, 26, 28, 29, 30, 31):
                words.append(a_form(op, 1, 2, 3, 4, xo_a, rc=xo_a & 1))
        for xo_x in (0, 32, 12, 14, 15, 40, 72, 136, 264, 814, 815,
                     846, 583, 38, 70, 134, 711, 64):
            words.append(63 << 26 | 1 << 21 | 2 << 16 | 3 << 11
                         | xo_x << 1 | 1)
        self.assert_supported(words)

    def test_fcmp_uses_mi_and_fmsub_swap(self):
        fcmpu = 63 << 26 | 2 << 16 | 3 << 11
        code = words_of(compile_function([fcmpu, BLR], 0x1000).code)
        self.assertIn(arm64.a64_cset(11, arm64.COND_MI), code)
        self.assertIn(arm64.a64_cset(14, arm64.COND_VS), code)
        # PPC fmsub a*c-b -> ARM fnmsub; PPC fnmsub b-a*c -> ARM fmsub.
        fmsub = a_form(63, 1, 2, 3, 4, 28)
        code = words_of(compile_function([fmsub, BLR], 0x1000).code)
        self.assertIn(arm64.a64_fmadd(0x1F608000, 3, 1, 2, 0), code)
        fnmsub = a_form(63, 1, 2, 3, 4, 30)
        code = words_of(compile_function([fnmsub, BLR], 0x1000).code)
        self.assertIn(arm64.a64_fmadd(0x1F408000, 3, 1, 2, 0), code)

    def test_vmx_ldst_coverage(self):
        words = [ldst128_form(127, 4, 5, xo) for xo in
                 (0x00, 0x04, 0x08, 0x0C, 0x2C, 0x40, 0x44, 0x60, 0x64,
                  0x1C, 0x3C, 0x18, 0x50, 0x54, 0x70, 0x74)]
        # vsldoi128 vd=100 va=70 vb=33 shb=5
        words.append(vmx128_form(4, 100, 70, 33, 5 << 6 | 1 << 4))
        words += [x_form(31, 1, 4, 5, xo) for xo in
                  (103, 231, 359, 487, 7, 39, 71, 135, 167, 199, 6, 38,
                   519, 551, 647, 679, 775, 807, 903, 935)]
        self.assert_supported(words)

    def test_altivec_coverage(self):
        xos = [10, 74, 1034, 1098, 1028, 1156, 1220, 1092, 1284,
               0, 64, 128, 1024, 1088, 1152,
               12, 76, 268, 332, 140, 396,
               652, 780, 844, 908, 524, 588,
               778, 842, 906, 970, 522, 586, 650, 714, 266, 330, 394, 458,
               512, 576, 640, 768, 832, 896, 1536, 1600, 1664,
               1792, 1856, 1920, 2, 66, 130, 514, 578, 642,
               258, 322, 386, 770, 834, 898,
               1026, 1090, 1154, 1282, 1346, 1410,
               14, 78, 142, 206, 270, 334, 398, 462,
               1540, 1604, 4, 68, 132,
               260, 324, 388, 516, 580, 644, 772, 836, 900,
               452, 708, 1036, 1100, 526, 590, 654, 718]
        words = [vmx_form(1, 2, 3, xo) for xo in xos]
        for vc_xo in (198, 454, 710, 134, 646, 902, 966,
                      6, 70, 518, 582, 774, 838):
            words.append(vmx_form(1, 2, 3, vc_xo))
            words.append(vmx_form(1, 2, 3, vc_xo | 0x400))   # dotted
        words += [vmx_va_form(1, 2, 3, 5, form)
                  for form in (42, 43, 44, 46, 47)]
        self.assert_supported(words)

    def test_vmx128_coverage(self):
        words = [vmx128_form(5, 100, 70, 33, code << 6 | 1 << 4)
                 for code in range(15)]                       # op5 marker1
        words.append(vmx128_form(5, 1, 2, 3, 3 << 6))         # vperm128
        words += [vmx128_form(5, 1, 2, 3, code << 6)
                  for code in range(8, 16)]                   # packs128
        words += [vmx128_form(6, 1, 0, 3, code7 << 4)
                  for code7 in (0x63, 0x67, 0x33, 0x37, 0x3B, 0x3F,
                                0x38, 0x3C, 0x6B, 0x6F)]      # unary128
        words += [vmx128_form(6, 1, 5, 3, code7 << 4)
                  for code7 in (0x23, 0x27, 0x2B, 0x2F)]      # conv128
        words.append(vmx128_form(6, 1, 31, 3, 0x77 << 4))     # vspltisw128
        words.append(vmx128_form(6, 1, 2, 3, 0x73 << 4))      # vspltw128
        for cmp_code in (0, 1, 2, 3, 4):
            words.append(vmx128_form(6, 1, 2, 3, cmp_code << 7))
            words.append(vmx128_form(6, 1, 2, 3,
                                     cmp_code << 7 | 1 << 6))  # dotted
        # vrlimi128 all code7 variants; vupkd3d128 types 0-6;
        # vpkd3d128 type/mask/shift combos; vsro128.
        words += [vmx128_form(6, 1, 13, 3, code7 << 4)
                  for code7 in (114, 122, 118, 126)]
        words += [vmx128_form(6, 1, type_, 3, 0x7F << 4)
                  for type_ in range(7)]
        for type_ in range(8):
            for mask in range(4):
                for shift in range(2):
                    words.append(vmx128_form(
                        6, 1, type_ << 2 | mask, 3,
                        1 << 10 | (12 + shift) << 6 | 1 << 4))
        words.append(vmx128_form(6, 1, 1, 3, 15 << 6 | 1 << 5 | 1 << 4))
        words += [vmx128_form(6, 1, 2, 3, code << 6)
                  for code in (10, 11, 12, 13)]               # max/min/mrg
        words.append(vmx128_form(6, 1, 21, 3,
                                 1 << 9 | 2 << 6 | 1 << 4))   # vpermwi128
        words += [vmx128_form(6, 1, 2, 3, code << 6 | 1 << 4)
                  for code in (3, 5, 7)]                      # shifts128
        # vrlw128: bit5 set + ra!=0 so it is not vpermwi/vrfip128.
        words.append(vmx128_form(6, 1, 1, 3, 14 << 6 | 1 << 5 | 1 << 4))
        self.assert_supported(words)

    def test_extras_coverage(self):
        words = []
        for xo in (10, 138, 8, 136, 202, 200, 234, 232):
            words.append(x_form(31, 3, 4, 5, xo))
            words.append(x_form(31, 3, 4, 5, xo, rc=1))
        words += [x_form(31, 0, 4, 5, xo) for xo in
                  (598, 854, 86, 54, 278, 246, 982, 470, 1014)]
        words += [x_form(31, 3, 4, 5, xo) for xo in
                  (55, 119, 183, 247, 311, 439, 375,
                   21, 53, 149, 181, 341, 532, 660)]
        words.append(31 << 26 | 3 << 21 | 0xA5 << 12 | 144 << 1)  # mtcrf
        words += [x_form(31, 3, 4, 5, xo, rc=1)
                  for xo in (73, 9, 27, 539, 794, 58)]
        words.append(x_form(31, 3, 4, 5, 826, rc=1) | 2)      # sradi sh=37
        words += [x_form(31, 3, 1, 0, 339), x_form(31, 3, 1, 0, 467),
                  x_form(31, 3, 0, 8, 339), x_form(31, 3, 0, 8, 467)]
        # rld MD forms (rldicl/rldicr/rldic/rldimi) + MDS (rldcl/rldcr)
        for xo_md in range(4):
            words.append(30 << 26 | 3 << 21 | 4 << 16 | 5 << 11
                         | 10 << 6 | xo_md << 3 | 1)
        for xo_mds in (8, 9):
            words.append(30 << 26 | 3 << 21 | 4 << 16 | 5 << 11
                         | 10 << 6 | xo_mds << 2 | 1)
        # v3: reservations (store-cond with the "." bit set),
        # segment/MSR, tw/mftb, lswi/stswi (incl. count 0 = 32).
        words += [x_form(31, 3, 4, 5, xo) for xo in (20, 84, 52, 116)]
        words += [x_form(31, 3, 4, 5, xo, rc=1)
                  for xo in (150, 214, 228, 364)]
        words += [x_form(31, 3, 6, 5, xo)
                  for xo in (83, 146, 114, 178, 242, 210)]
        words += [x_form(31, 31, 3, 4, 4),        # tw 31, r3, r4
                  x_form(31, 3, 0, 0, 371),       # mftb r3
                  x_form(31, 3, 4, 0, 597),       # lswi r3, r4, 32
                  x_form(31, 30, 0, 5, 597),      # lswi wrap, ra=0
                  x_form(31, 3, 4, 7, 725)]       # stswi r3, r4, 7
        # CR logical ops, mcrf, isync.
        words += [19 << 26 | 5 << 21 | 6 << 16 | 7 << 11 | xo << 1
                  for xo in (257, 129, 289, 225, 33, 449, 417, 193)]
        words.append(19 << 26 | 2 << 23 | 5 << 18)          # mcrf cr2, cr5
        words.append(19 << 26 | 150 << 1)                   # isync
        # mtfsf (FM variants, incl. 0 and Rc) + mcrfs.
        words += [63 << 26 | fm << 16 | 3 << 11 | 711 << 1 | (fm & 1)
                  for fm in (0, 0xFF, 0xA5)]
        words.append(63 << 26 | 2 << 23 | 5 << 18 | 64 << 1 | 1)
        # lmw/stmw (incl. rt=31 single, ra=0 literal) + traps.
        words += [d_form(46, 28, 4, 16), d_form(47, 31, 0, -4),
                  d_form(46, 0, 0, 0)]
        words += [3 << 26 | to << 21 | 3 << 16 | (-5 & 0xFFFF)
                  for to in (0, 16, 8, 4, 2, 1, 31)]       # twi
        words += [2 << 26 | to << 21 | 3 << 16 | 7
                  for to in (0, 31)]                        # tdi
        words.append(17 << 26)                              # sc
        self.assert_supported(words)

    def test_cr6_fz_qc_presence(self):
        dotted = vmx_form(1, 2, 3, 198 | 0x400)               # vcmpeqfp.
        code = words_of(compile_function([dotted, BLR], 0x1000).code)
        self.assertIn(arm64.a64_umov(8, 0, "d", 0), code)
        self.assertIn(arm64.a64_add_imm(31, 8, 1, setflags=True), code)
        # FZ wrap around VMX FP arithmetic, in order.
        vaddfp = vmx_form(1, 2, 3, 10)
        code = words_of(compile_function([vaddfp, BLR], 0x1000).code)
        seq = [arm64.a64_mrs_fpcr(16), arm64.a64_orr_fz(17, 16),
               arm64.a64_msr_fpcr(17), arm64.a64_msr_fpcr(16)]
        idx = [code.index(w) for w in seq]
        self.assertEqual(idx, sorted(idx))
        # Compares and scalar FPU are not flushed.
        for word in (vmx_form(1, 2, 3, 198), a_form(63, 1, 2, 3, 4, 21)):
            code = words_of(compile_function([word, BLR], 0x1000).code)
            self.assertNotIn(arm64.a64_msr_fpcr(17), code)
        # QC check only for saturating add/sub, not max/min/avg.
        vaddubs = vmx_form(1, 2, 3, 512)
        code = words_of(compile_function([vaddubs, BLR], 0x1000).code)
        self.assertIn(arm64.a64_mrs_fpsr(16), code)
        self.assertIn(arm64.a64_tst_qc(16), code)
        self.assertIn(arm64.a64_str_imm(8, 19, arm64.CTX_VSCR, size=4),
                      code)
        vmaxub = vmx_form(1, 2, 3, 2)
        code = words_of(compile_function([vmaxub, BLR], 0x1000).code)
        self.assertNotIn(arm64.a64_mrs_fpsr(16), code)

    def test_named_unsupported_remaining(self):
        cases = {
            "vupkd3d128-type7": vmx128_form(6, 1, 7, 3, 0x7F << 4),
            "vupkd3d128-type31": vmx128_form(6, 1, 31, 3, 0x7F << 4),
            "add with OE": x_form(31, 3, 4, 5, 266 + 512),
            "addc with OE": x_form(31, 3, 4, 5, 10 + 512),
            "lswx": x_form(31, 3, 4, 5, 533),
            "stswx": x_form(31, 3, 4, 5, 661),
            "rfi": x_form(31, 0, 0, 0, 50),
            "tlbie": x_form(31, 0, 0, 5, 306),
            "eciwx": x_form(31, 3, 4, 5, 310),
        }
        for name, word in cases.items():
            with self.subTest(name=name):
                result = compile_function([word, BLR], 0x1000)
                self.assertEqual(len(result.unsupported), 1)
                self.assertIn(name, result.unsupported[0][2])
                # data trap: brk #0x361 + guest pc + guest word
                code = words_of(result.code)
                self.assertEqual(code.count(arm64.a64_brk()), 1)


class TestV3(unittest.TestCase):
    """beta-77 top-unsupported categories + broad Translator parity."""

    def test_v3_encodings(self):
        # Vectors verified against clang -target arm64-apple-ios17.0.
        a = arm64
        self.assertEqual(a.a64_fp3(0x6EA0E400, 2, 1, 4), 0x6EA2E424)
        self.assertEqual(a.a64_fp3(0x6EA0E400, 1, 3, 5), 0x6EA1E465)
        self.assertEqual(a.a64_fp2(0x6EA0F800, 2, 3), 0x6EA0F843)
        self.assertEqual(a.a64_fp3(0x4E601C00, 4, 7, 7), 0x4E641CE7)
        self.assertEqual(a.a64_shl_imm_s(0, 2, 13), 0x4F2D5440)
        self.assertEqual(a.a64_shl_imm_s(0, 2, 0), 0x4F205440)
        self.assertEqual(a.a64_ushr_imm_s(3, 2, 19), 0x6F2D0443)
        self.assertEqual(a.a64_ushr_imm_s(0, 2, 31), 0x6F210440)
        self.assertEqual(a.a64_csel(11, 12, 11, a.COND_LE), 0x9A8BD18B)
        self.assertEqual(a.a64_csel(11, 10, 11, a.COND_GE), 0x9A8BA14B)
        self.assertEqual(a.a64_csel(8, 9, 8, a.COND_GT), 0x9A88C128)
        self.assertEqual(a.a64_csel(8, 10, 8, a.COND_LT), 0x9A88B148)
        self.assertEqual(a.a64_mrs_cntvct(8), 0xD53BE048)
        self.assertEqual(a.a64_cmp_reg(2, 8), 0xEB08005F)
        self.assertEqual(a.a64_movz(2, 0x1008), 0xD2820102)
        self.assertEqual(a.a64_movk(2, 0x1234, hw=1), 0xF2A24682)
        self.assertEqual(a.a64_umov(8, 2, "h", 3), 0x0E0E3C48)
        self.assertEqual(a.a64_umov(8, 2, "b", 5), 0x0E0B3C48)
        self.assertEqual(a.a64_ins_gpr(0, 3, 8, "h"), 0x4E0E1D00)
        self.assertEqual(a.a64_ins_gpr(0, 5, 8, "b"), 0x4E0B1D00)
        self.assertEqual(a.a64_dup_gpr(4, 8, "h"), 0x4E020D04)
        # Scalar FP lane helpers (fmul/fadd/fdiv/fcvtzs/scvtf/fmov).
        self.assertEqual(a.a64_fp3(0x1E200800, 5, 4, 4), 0x1E250884)
        self.assertEqual(a.a64_fp3(0x1E202800, 6, 4, 4), 0x1E262884)
        self.assertEqual(a.a64_fp3(0x1E201800, 5, 4, 4), 0x1E251884)
        self.assertEqual(a.a64_fp2(0x1E380000, 4, 8), 0x1E380088)
        self.assertEqual(a.a64_fp2(0x1E220000, 8, 4), 0x1E220104)
        self.assertEqual(a.a64_fp2(0x1E270000, 9, 5), 0x1E270125)
        self.assertEqual(a.a64_fp2(0x1E260000, 4, 8), 0x1E260088)

    def assert_x2_before_reloc(self, result, symbol, target):
        """movz x2, #target immediately precedes the BL/B placeholder."""
        code = words_of(result.code)
        off = next(o for o, s in result.relocations if s == symbol)
        self.assertIn(code[off // 4], (0x94000000, 0x14000000))
        self.assertEqual(code[off // 4 - 1],
                         arm64.a64_movz(2, target & 0xFFFF))

    def test_x2_target_at_call_and_tail_sites(self):
        # bl external, b tail, bcl external, bc tail: x2 = target.
        cases = [
            ([b_form(0x100, lk=1), BLR], "_sub_00001100", 0x1100),
            ([b_form(0x200)], "_sub_00001200", 0x1200),
            ([bc_form(12, 2, 0x100, lk=1), BLR], "_sub_00001100", 0x1100),
            ([bc_form(12, 2, 0x200), BLR], "_sub_00001200", 0x1200),
        ]
        for words, symbol, target in cases:
            with self.subTest(symbol=symbol, words=words):
                result = compile_function(words, 0x1000)
                self.assertEqual(result.unsupported, [])
                self.assert_x2_before_reloc(result, symbol, target)
        # Indirect keeps target in x2 from CTR (no overwrite), trap
        # sets x2 = pc, wrapper B keeps x2 = interior target.
        bctrl = 19 << 26 | 20 << 21 | 528 << 1 | 1
        result = compile_function([bctrl, BLR], 0x1000)
        code = words_of(result.code)
        off = result.relocations[0][0]
        self.assertEqual(code[off // 4 - 1], arm64.a64_mov_reg(1, 20))
        self.assertIn(arm64.a64_ldr_imm(2, 19, arm64.CTX_CTR), code)

    def test_wrapper_variants(self):
        # Conditional intra call, end-of-function target, two targets
        # (sorted, one wrapper each), self-call needs no wrapper.
        words = [bc_form(12, 2, 8, lk=1), BLR, BLR]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.unsupported, [])
        self.assertEqual([n for n, _o in result.extra_symbols],
                         ["_subend_00001000_0000100c", "_sub_00001008"])
        words = [b_form(8, lk=1), BLR]          # bl to pc+4*len (end)
        result = compile_function(words, 0x1000)
        self.assertEqual(result.unsupported, [])
        self.assertEqual([n for n, _o in result.extra_symbols],
                         ["_subend_00001000_00001008", "_sub_00001008"])
        words = [b_form(12, lk=1), b_form(12, lk=1), BLR, BLR, BLR]
        result = compile_function(words, 0x1000)
        self.assertEqual([n for n, _o in result.extra_symbols],
                         ["_subend_00001000_00001014",
                          "_sub_0000100c", "_sub_00001010"])
        code = words_of(result.code)
        # One jump-table dispatch, not per-target compares.
        self.assertEqual(code[5], arm64.a64_movz(8, 0x1000))
        self.assertIn(0xB868692A, code)
        result = compile_function([b_form(0, lk=1), BLR], 0x1000)
        self.assertEqual(result.unsupported, [])
        self.assertEqual([n for n, _o in result.extra_symbols],
                         ["_subend_00001000_00001008"])
        self.assert_x2_before_reloc(result, "_sub_00001000", 0x1000)

    def test_traps(self):
        twi = 3 << 26 | 31 << 21 | 3 << 16 | 5
        result = compile_function([twi, BLR], 0x1000)
        self.assertEqual(result.unsupported, [])
        self.assertEqual([s for _o, s in result.relocations],
                         ["_ppc_trap"])
        code = words_of(result.code)
        # x2 = pc, x3 = word materialized before the BL.
        self.assertIn(arm64.a64_movz(2, 0x1000), code)
        self.assertIn(arm64.a64_movz(3, twi & 0xFFFF), code)
        self.assertIn(arm64.a64_movk(3, twi >> 16, hw=1), code)
        # TO=0 never traps: no reloc.  sc/tw always trap.
        for word in (3 << 26 | 3 << 16 | 5, 2 << 26 | 3 << 16 | 5):
            result = compile_function([word, BLR], 0x1000)
            self.assertEqual(result.relocations, [])
        for word in (17 << 26, x_form(31, 31, 3, 4, 4)):
            result = compile_function([word, BLR], 0x1000)
            self.assertEqual([s for _o, s in result.relocations],
                             ["_ppc_trap"])

    def test_reservations_and_msr_structure(self):
        words = [x_form(31, 3, 4, 5, 20),               # lwarx
                 x_form(31, 3, 4, 5, 150, rc=1),        # stwcx.
                 x_form(31, 3, 0, 0, 83),               # mfmsr
                 x_form(31, 3, 30, 0, 114),             # mfsr r3, 15
                 x_form(31, 3, 0, 5, 242),              # mfsrin
                 BLR]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.unsupported, [])
        code = words_of(result.code)
        a = arm64
        self.assertIn(a.a64_str_imm(15, 19, a.CTX_RES_ADDR, size=4), code)
        self.assertIn(a.a64_str_imm(8, 19, a.CTX_RES_VAL), code)
        self.assertIn(a.a64_str_imm(9, 19, a.CTX_RES_VALID, size=4), code)
        self.assertIn(a.a64_ldr_imm(9, 19, a.CTX_RES_VALID, size=4), code)
        self.assertIn(a.a64_ldr_imm(8, 19, a.CTX_MSR), code)
        self.assertIn(a.a64_ldr_imm(8, 19, a.CTX_SR + 15 * 4, size=4),
                      code)
        # mfsrin dynamic: idx byte offset + CTX_SR, reg-offset load.
        self.assertIn(a.a64_add_imm(9, 9, a.CTX_SR), code)
        self.assertIn(a.a64_ldr_reg(8, 19, 9, 4), code)
        # Rc/reserved bit set on mfmsr / lwarx stays unsupported.
        for word in (x_form(31, 3, 0, 0, 83, rc=1),
                     x_form(31, 3, 4, 5, 20, rc=1),
                     x_form(31, 3, 4, 5, 178, rc=1)):
            result = compile_function([word, BLR], 0x1000)
            self.assertEqual(len(result.unsupported), 1)
            self.assertEqual(words_of(result.code).count(a.a64_brk()), 1)

    def test_d3d_and_bounds_structure(self):
        a = arm64
        # vcmpbfp: fneg + two fcmgt + splat constants; dotted -> CR6.
        word = vmx_form(1, 2, 3, 966 | 0x400)
        result = compile_function([word, BLR], 0x1000)
        self.assertEqual(result.unsupported, [])
        code = words_of(result.code)
        self.assertIn(a.a64_fp2(0x6EA0F800, 2, 3), code)     # fneg
        self.assertIn(a.a64_fp3(0x6EA0E400, 2, 1, 4), code)  # a > b
        self.assertIn(a.a64_fp3(0x6EA0E400, 1, 3, 5), code)  # -b > a
        self.assertIn(a.a64_str_imm(16, 19, a.CTX_CR, size=4), code)
        # vrlimi128 mask_bit=0 captures vd_old (load vr1) and merges;
        # mask_bit=1 does not load vd.
        merge = vmx128_form(6, 1, 5, 3, 114 << 4)
        code = words_of(compile_function([merge, BLR], 0x1000).code)
        self.assertIn(a.a64_shl_imm_s(0, 2, 5), code)
        self.assertIn(a.a64_ushr_imm_s(3, 2, 27), code)
        self.assertIn(a.a64_ldr_fp_imm(1, 19, a.CTX_VR + 16, "q"), code)
        plain = vmx128_form(6, 1, 5, 3, 122 << 4)
        code = words_of(compile_function([plain, BLR], 0x1000).code)
        self.assertNotIn(a.a64_ldr_fp_imm(1, 19, a.CTX_VR + 16, "q"),
                         code)
        # vupkd3d128 type 3 reads h[6]/h[7]; vd == vb still loads
        # source first (vr2 load precedes vr0 store to same reg).
        word = vmx128_form(6, 3, 3, 3, 0x7F << 4)
        result = compile_function([word, BLR], 0x1000)
        self.assertEqual(result.unsupported, [])
        code = words_of(result.code)
        self.assertIn(a.a64_umov(8, 2, "h", 6), code)
        self.assertIn(a.a64_umov(8, 2, "h", 7), code)
        # vpkd3d128 type 5 mask 0 zeroes output first; mask != 0
        # captures vd_old.  Half sign comes from float bit 31.
        word = vmx128_form(6, 1, 5 << 2, 3, 1 << 10 | 12 << 6 | 1 << 4)
        code = words_of(compile_function([word, BLR], 0x1000).code)
        self.assertIn(a.a64_movi_zero(1), code)
        self.assertIn(a.a64_ubfx(12, 8, 31, 1), code)
        word = vmx128_form(6, 1, 5 << 2 | 1, 3,
                           1 << 10 | 12 << 6 | 1 << 4)
        code = words_of(compile_function([word, BLR], 0x1000).code)
        self.assertIn(a.a64_ldr_fp_imm(1, 19, a.CTX_VR + 16, "q"), code)

    def test_beta77_top_categories_supported(self):
        """One word per beta-77 top unsupported category: all native."""
        words = [
            b_form(8, lk=1),                              # bl-intra
            x_form(31, 3, 4, 5, 178),                     # mtsr xo178
            3 << 26 | 31 << 21 | 3 << 16 | 5,             # twi
            x_form(31, 3, 4, 5, 150, rc=1),               # stwcx.
            x_form(31, 3, 0, 0, 83),                      # mfmsr
            x_form(31, 3, 4, 5, 20),                      # lwarx
            vmx128_form(6, 1, 2, 3, 3 << 7),              # vcmpbfp128
            vmx128_form(6, 1, 5 << 2, 3,
                        1 << 10 | 12 << 6 | 1 << 4),      # vpkd3d128
            vmx128_form(6, 1, 5, 3, 114 << 4),            # vrlimi128
            vmx128_form(6, 1, 5, 3, 0x7F << 4),           # vupkd3d128
            2 << 26 | 31 << 21 | 3 << 16 | 5,             # tdi
            x_form(31, 3, 4, 5, 214, rc=1),               # stdcx. xo214
            BLR, BLR,
        ]
        result = compile_function(words, 0x1000)
        self.assertEqual(result.unsupported, [],
                         [u[2] for u in result.unsupported])
        self.assertTrue(result.complete)


def _f32_from_bits(bits):
    return struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]


def _f32_bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def _round_f32(value):
    try:
        return _f32_from_bits(_f32_bits(value))
    except OverflowError:
        return math.inf if value > 0 else -math.inf


def _flush_f32_bits(bits):
    """PPC_FLUSHF on a bit pattern: exponent 0 -> sign only."""
    return bits & 0x80000000 if bits & 0x7F800000 == 0 else bits


def _horner_model(coeff_bits, x):
    """Emitted FMLA Horner in float64 (Decimal = exact product,
    rounded once per step like FMLA)."""
    coeffs = [struct.unpack("<d", struct.pack("<Q", b))[0]
              for b in coeff_bits]
    with localcontext() as ctx:
        ctx.prec = 60
        p = coeffs[-1]
        for coeff in reversed(coeffs[:-1]):
            p = float(Decimal(coeff) + Decimal(x) * Decimal(p))
    return p


def _exp2_model_bits(bits):
    """Semantic model of _vec_exp_log(is_exp=True), lane-wise."""
    x = _f32_from_bits(bits)
    if math.isnan(x):
        return bits | 0x00400000                # quiet NaN
    clamped = min(max(x, -150.0), 128.0)
    k = round(clamped)                          # frintn, ties even
    p = _horner_model(arm64._EXP2_COEFFS, clamped - k)
    result = _round_f32(math.ldexp(p, k))
    return _flush_f32_bits(_f32_bits(result))


def _log2_model_bits(bits):
    """Semantic model of _vec_exp_log(is_exp=False), lane-wise."""
    x = _f32_from_bits(bits)
    if math.isnan(x):
        return bits | 0x00400000                # quiet NaN
    if x == 0:
        return 0xFF800000                       # log2(+-0) = -inf
    if x < 0:
        return 0x7FC00000                       # canonical qNaN
    if math.isinf(x):
        return 0x7F800000                       # log2(+inf) = +inf
    mantissa, exponent = math.frexp(x)          # x = m * 2^e
    mantissa *= 2.0                             # m in [1, 2)
    exponent -= 1
    if mantissa > math.sqrt(2.0):
        mantissa /= 2.0
        exponent += 1
    f = mantissa - 1.0
    s = f / (2.0 + f)
    q = _horner_model(arm64._LOG2_COEFFS, s * s)
    with localcontext() as ctx:
        ctx.prec = 60
        result = float(Decimal(exponent)
                       + Decimal(s) * Decimal(q))   # FMLA
    return _flush_f32_bits(_f32_bits(_round_f32(result)))


def _ulp_diff(bits_a, bits_b):
    def monotonic(bits):
        return bits if bits < 0x80000000 else 0x80000000 - bits
    return abs(monotonic(bits_a) - monotonic(bits_b))


class TestExpLogAndPadding(unittest.TestCase):
    """beta-78 last-23: exp/log estimates + embedded-data words."""

    def test_exp_log_encodings(self):
        # Bases verified with llvm-mc -triple arm64-apple-ios17.0:
        # dup v7.2d,x8 / fcvtl v2.2d,v1.2s / fcvtl2 v3.2d,v1.4s /
        # fcvtn v0.2s,v2.2d / fcvtn2 v0.4s,v3.2d / shl v4.2d,#52 /
        # ushr v4.2d,v2.2d,#52 / bsl v3.16b,v4.16b,v0.16b /
        # cmeq v3.4s,v3.4s,#0 / ushr v3.4s,v0.4s,#23.
        forms = {
            "vexptefp": vmx_form(1, 0, 3, 394),
            "vlogefp": vmx_form(1, 0, 3, 458),
            "vexptefp128": vmx128_form(6, 100, 0, 33, 0x6B << 4),
            "vlogefp128": vmx128_form(6, 100, 0, 33, 0x6F << 4),
        }
        for name, word in forms.items():
            with self.subTest(name=name):
                result = compile_function([word, BLR], 0x1000)
                self.assertEqual(result.unsupported, [])
                self.assertEqual(result.supported, 2)
                code = words_of(result.code)
                for encoding in (0x0E617822, 0x4E617823, 0x0E616840,
                                 0x4E616860, 0x4E080D07, 0x6E601C83,
                                 0x4EA09863, 0x6F290403):
                    self.assertIn(encoding, code)
                # No FPCR.FZ wrap: denormal inputs stay unflushed
                # (Translator flushes only the result).
                self.assertNotIn(arm64.a64_msr_fpcr(17), code)
                if "exp" in name:
                    self.assertIn(0x4F745484, code)   # shl.2d #52
                    coeff = arm64._EXP2_COEFFS[-1]
                else:
                    self.assertIn(0x6F4C0444, code)   # ushr.2d #52
                    coeff = arm64._LOG2_COEFFS[-1]
                # First Horner coefficient materialized into x8.
                self.assertIn(arm64.a64_movz(8, coeff & 0xFFFF),
                              code)

    def test_exp2_model_accuracy_and_edges(self):
        rng = random.Random(0xE22)
        samples = [_f32_bits(rng.uniform(-160.0, 140.0))
                   for _ in range(20000)]
        samples += [_f32_bits(k + frac)
                    for k in range(-150, 129, 7)
                    for frac in (0.0, 0.25, 0.5, 0.49999997,
                                 0.99999994)]
        worst = 0
        for bits in samples:
            reference = _flush_f32_bits(_f32_bits(_round_f32(
                math.exp2(_f32_from_bits(bits)))))
            worst = max(worst,
                        _ulp_diff(_exp2_model_bits(bits), reference))
        self.assertLessEqual(worst, 1)
        edges = {
            0x00000000: 0x3F800000,   # exp2(+0) = 1
            0x80000000: 0x3F800000,   # exp2(-0) = 1
            0x3F800000: 0x40000000,   # exp2(1) = 2
            0xBF800000: 0x3F000000,   # exp2(-1) = 0.5
            0x7F800000: 0x7F800000,   # exp2(+inf) = +inf
            0xFF800000: 0x00000000,   # exp2(-inf) = +0
            0x43000000: 0x7F800000,   # exp2(128) overflows
            0xC2FC0000: 0x00800000,   # exp2(-126) = min normal
            0xC2FE0000: 0x00000000,   # exp2(-127) flushed to +0
            0x00000001: 0x3F800000,   # denormal input, unflushed
            0x7FC00001: 0x7FC00001,   # qNaN payload kept
            0x7F800001: 0x7FC00001,   # sNaN quieted
        }
        for bits, expected in edges.items():
            self.assertEqual(_exp2_model_bits(bits), expected,
                             hex(bits))

    def test_log2_model_accuracy_and_edges(self):
        rng = random.Random(0x102)
        samples = []
        for _ in range(20000):
            exponent = rng.randint(0, 254)      # incl. denormals
            samples.append(exponent << 23
                           | rng.getrandbits(23))
        samples += [_f32_bits(1.0 + delta)
                    for delta in (0.0, 2**-23, -(2**-24), 0.5,
                                  -0.5)]
        worst = 0
        for bits in samples:
            x = _f32_from_bits(bits)
            if x <= 0 or math.isinf(x):
                continue
            reference = _flush_f32_bits(
                _f32_bits(_round_f32(math.log2(x))))
            worst = max(worst,
                        _ulp_diff(_log2_model_bits(bits), reference))
        self.assertLessEqual(worst, 1)
        edges = {
            0x00000000: 0xFF800000,   # log2(+0) = -inf
            0x80000000: 0xFF800000,   # log2(-0) = -inf
            0x3F800000: 0x00000000,   # log2(1) = +0
            0x40000000: 0x3F800000,   # log2(2) = 1
            0x3F000000: 0xBF800000,   # log2(0.5) = -1
            0xBF800000: 0x7FC00000,   # log2(-1) = qNaN
            0xFF800000: 0x7FC00000,   # log2(-inf) = qNaN
            0x7F800000: 0x7F800000,   # log2(+inf) = +inf
            0x00800000: 0xC2FC0000,   # log2(min normal) = -126
            0x7FC00001: 0x7FC00001,   # qNaN payload kept
            0x7F800001: 0x7FC00001,   # sNaN quieted
        }
        for bits, expected in edges.items():
            self.assertEqual(_log2_model_bits(bits), expected,
                             hex(bits))
        # Denormal input is NOT flushed: finite result near -149,
        # where FPCR.FZ would have produced -inf.
        denormal = _log2_model_bits(0x00000001)
        self.assertLess(_ulp_diff(
            denormal,
            _f32_bits(_round_f32(math.log2(_f32_from_bits(1))))),
            2)

    def test_embedded_data_padding(self):
        data_words = {
            "op0": 0x00012345,
            "rld-invalid": 30 << 26 | 3 << 21 | 4 << 16 | 5 << 3,
            "vmx128-shift10": vmx128_form(
                6, 1, 2, 3, 1 << 10 | 10 << 6 | 1 << 4),
            "vmx128-shift11": vmx128_form(
                6, 1, 2, 3, 1 << 10 | 11 << 6 | 1 << 4),
        }
        for name, word in data_words.items():
            with self.subTest(name=name):
                result = compile_function([word, BLR], 0x1000)
                self.assertEqual(result.unsupported, [])
                self.assertEqual(result.padding, 1)
                self.assertEqual(result.supported, 1)   # BLR only
                self.assertTrue(result.complete)
                # data trap: brk #0x361 + guest pc + guest word
                code = words_of(result.code)
                self.assertEqual(code.count(arm64.a64_brk(0x361)), 1)
                i = code.index(arm64.a64_brk(0x361))
                self.assertEqual(code[i + 1:i + 3], [0x1000, word])
        # Zero word: padding without a trap (fallthrough NOP).
        result = compile_function([0, BLR], 0x1000)
        self.assertEqual(result.padding, 1)
        self.assertNotIn(arm64.a64_brk(), words_of(result.code))

    def test_import_thunk_routes_to_hle(self):
        # XEX thunk record/mtctr/bctr -> tail _ppc_call_indirect
        # with x2 = thunk pc, not a data BRK (beta-85 crash).
        words = [0x01000123, 0x00000000, 0x7D6903A6, 0x4E800420]
        result = compile_function(words, 0x835027C4)
        self.assertEqual(result.unsupported, [])
        self.assertIn("_ppc_call_indirect",
                      [sym for _off, sym in result.relocations])
        self.assertNotIn(arm64.a64_brk(0x361),
                         words_of(result.code)[:12])

    def test_shift10_11_lookalikes_are_real_instructions(self):
        # Only the marker=1 fallthrough is data.  Code4 10/11
        # words matching converts, exp/log128 or vpermwi128
        # decode as those instructions (Translator ordering),
        # and shift9 fallthrough stays honestly unsupported.
        real = [
            vmx128_form(6, 1, 2, 3, 10 << 6 | 1 << 5 | 1 << 4),
            # vcsxwfp128 (code7 0x2B)
            vmx128_form(6, 1, 2, 3, 11 << 6 | 1 << 5 | 1 << 4),
            # vcuxwfp128 (code7 0x2F)
            vmx128_form(6, 1, 0, 3, 0x6B << 4),   # vexptefp128
            vmx128_form(6, 1, 0, 3, 0x6F << 4),   # vlogefp128
            vmx128_form(6, 1, 2, 3, 10 << 6 | 1 << 4),
            # vpermwi128 form (bit10=0, bit9=1, bit5=0)
        ]
        for word in real:
            result = compile_function([word, BLR], 0x1000)
            self.assertEqual(result.unsupported, [], hex(word))
            self.assertEqual(result.padding, 0, hex(word))
            self.assertEqual(result.supported, 2, hex(word))
        shift9 = vmx128_form(6, 1, 2, 3, 1 << 10 | 9 << 6 | 1 << 4)
        result = compile_function([shift9, BLR], 0x1000)
        self.assertEqual(len(result.unsupported), 1)
        self.assertIn("vmx128-op6-shift9", result.unsupported[0][2])
        self.assertEqual(result.padding, 0)

    def test_sradi_xo827_is_real(self):
        # XS-form: xo 826 = sh < 32, xo 827 = sh >= 32 (bit1).
        for xo, sh in ((826, 5), (827, 37)):
            word = x_form(31, 3, 4, 5, xo, rc=1)
            result = compile_function([word, BLR], 0x1000)
            self.assertEqual(result.unsupported, [])
            self.assertEqual(result.padding, 0)
            self.assertEqual(result.supported, 2)
            self.assertIn(arm64.a64_asr_imm(8, 9, sh),
                          words_of(result.code))

    def test_beta78_last23_categories(self):
        # One synthetic word per Deadpool beta-78 unsupported
        # count: rld:10, op31-xo827:4, vexptefp128:4,
        # vlogefp128:3, vmx128:2 (shift10 + shift11).
        words = [30 << 26 | 3 << 21 | 4 << 16 | 5 << 3] * 10
        words += [x_form(31, 3, 4, 5, 827, rc=1)] * 4
        words += [vmx128_form(6, 1, 0, 3, 0x6B << 4)] * 4
        words += [vmx128_form(6, 1, 0, 3, 0x6F << 4)] * 3
        words += [vmx128_form(6, 1, 2, 3,
                              1 << 10 | code << 6 | 1 << 4)
                  for code in (10, 11)]
        self.assertEqual(len(words), 23)
        result = compile_function(words + [BLR], 0x1000)
        self.assertEqual(result.unsupported, [])
        self.assertEqual(result.padding, 12)    # rld + shift data
        self.assertEqual(result.supported, 12)  # 11 real + BLR
        self.assertTrue(result.complete)
        self.assertEqual(
            words_of(result.code).count(arm64.a64_brk(0x361)), 12)


def parse_macho(data):
    magic, cputype, _sub, filetype, ncmds, sizeofcmds, _flags, _res = \
        struct.unpack_from("<IiiIIIII", data, 0)
    cmds = []
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, off)
        cmds.append((cmd, off, size))
        off += size
    return magic, cputype, filetype, cmds, sizeofcmds


class TestGlobalInteriorWrappers(unittest.TestCase):
    """Two-pass global wrappers: cross-function interior targets
    resolve to a defined _sub_<target> instead of staying external
    (the beta-79 link-proof gap: most direct targets are interior
    entry points of *other* .pdata functions)."""

    def macho_parts(self, obj):
        """(text words, {symbol: (type, value)}, [(reloc_off, sym)])."""
        _magic, _cpu, _ft, cmds, _sz = parse_macho(obj)
        sect = cmds[0][1] + 72
        _addr, size, offset, _align, reloff, nreloc, _flags = \
            struct.unpack_from("<QQIIIII", obj, sect + 32)
        text = words_of(obj[offset:offset + size])
        _c, _s, symoff, nsyms, stroff, _strsize = struct.unpack_from(
            "<IIIIII", obj, cmds[2][1])
        symbols = []
        for i in range(nsyms):
            n_strx, n_type, _n_sect, _desc, n_value = \
                struct.unpack_from("<IBBHQ", obj, symoff + 16 * i)
            end = obj.index(b"\x00", stroff + n_strx)
            name = obj[stroff + n_strx:end].decode()
            symbols.append((name, n_type, n_value))
        relocs = []
        for i in range(nreloc):
            r_address, r_info = struct.unpack_from(
                "<iI", obj, reloff + 8 * i)
            relocs.append((r_address, symbols[r_info & 0xFFFFFF][0]))
        return text, {name: (t, v) for name, t, v in symbols}, relocs

    def assert_dispatch(self, text, symbols, fn_symbol, target):
        """Containing fn jump-table-dispatches any aligned x2 in
        [start, end] right after the prologue (sub/cmp/b.hi/b.ne/
        adr/ldr/add/br); target is covered by construction."""
        base = symbols[fn_symbol][1] // 4
        start = int(fn_symbol[5:], 16)
        self.assertEqual(text[base + 5], arm64.a64_movz(8, start))
        self.assertEqual(text[base + 6], 0xCB080048)  # sub x8,x2,x8
        self.assertEqual(text[base + 13], 0xB868692A)  # ldr w10,[x9,x8]
        self.assertEqual(text[base + 15], 0xD61F0140)  # br x10
        self.assertGreaterEqual(target, start)
        return base

    def assert_wrapper(self, text, symbols, relocs, target, container):
        """_sub_<target> is defined: movz x2, target; b container."""
        name = f"_sub_{target:08x}"
        self.assertIn(name, symbols)
        n_type, off = symbols[name]
        self.assertEqual(n_type, 0x0F)          # N_SECT | N_EXT
        self.assertEqual(text[off // 4], arm64.a64_movz(2, target))
        self.assertEqual(text[off // 4 + 1], 0x14000000)
        self.assertIn((off + 4, f"_sub_{container:08x}"), relocs)

    def test_cross_function_interior_call_resolves(self):
        functions = {
            0x1000: [b_form(0x1008, lk=1), BLR],   # bl 0x2008
            0x2000: [BLR, BLR, BLR, BLR],          # 0x2008 interior
            0x4000: [b_form(0x5000, lk=1), BLR],   # bl 0x9000 outside
        }
        assigned = arm64._global_interior_wrappers(
            functions, set(functions))
        self.assertEqual(assigned[0x2000], [0x2008])
        self.assertEqual(assigned[0x1000], [])
        obj, stats = write_macho_object(functions)
        self.assertIn("_sub_00002008", stats["defined_symbols"])
        self.assertEqual(stats["undefined_symbols"], ["_sub_00009000"])
        proof = stats["link_proof"]
        # bl interior + bl outside + wrapper b = 3 relocs, 2 resolved.
        self.assertEqual(proof["relocations"], 3)
        self.assertEqual(proof["resolved_internal"], 2)
        self.assertEqual(proof["external_sub_symbols"], 1)
        self.assertEqual(proof["runtime_hook_relocations"], 0)
        self.assertEqual(proof["out_of_range_relocations"], 0)
        text, symbols, relocs = self.macho_parts(obj)
        self.assert_wrapper(text, symbols, relocs, 0x2008, 0x2000)
        base = self.assert_dispatch(text, symbols, "_sub_00002000",
                                    0x2008)
        # Jump-table entry for 0x2008 (guest offset 8) lands on
        # the third guest word: prologue 5 + dispatch 11 + two
        # BLR sequences of 6 words each = base + 28.
        adr = text[base + 12]
        delta = (((adr >> 5) & 0x7FFFF) << 2) | (adr >> 29)
        table = base + 12 + delta // 4
        entry = struct.unpack("<i", struct.pack(
            "<I", text[table + 2]))[0]
        self.assertEqual(table + entry // 4, base + 28)
        self.assertEqual(text[base + 28], arm64.a64_movz(8, 1))

    def test_tail_branch_to_interior_of_other_function(self):
        functions = {
            0x1000: [b_form(0x100C)],              # b 0x200c (tail)
            0x2000: [BLR, BLR, BLR, BLR],
            0x3000: [bc_form(12, 2, -0xFF8), BLR],  # beq 0x2008 tail
        }
        assigned = arm64._global_interior_wrappers(
            functions, set(functions))
        self.assertEqual(assigned[0x2000], [0x2008, 0x200C])
        obj, stats = write_macho_object(functions)
        self.assertEqual(stats["undefined_symbols"], [])
        proof = stats["link_proof"]
        # 2 tail relocs + 2 wrapper relocs, all resolved internal.
        self.assertEqual(proof["relocations"], 4)
        self.assertEqual(proof["resolved_internal"], 4)
        self.assertEqual(proof["external_sub_symbols"], 0)
        text, symbols, relocs = self.macho_parts(obj)
        self.assert_wrapper(text, symbols, relocs, 0x200C, 0x2000)
        self.assert_wrapper(text, symbols, relocs, 0x2008, 0x2000)
        # A non-lk branch to a local label inside its own function
        # is not a reloc and gets no wrapper.
        _obj, stats = write_macho_object(
            {0x1000: [b_form(8), BLR, BLR]})
        self.assertEqual(stats["defined_symbols"],
                         ["_sub_00001000", "_subend_00001000_0000100c"])
        self.assertEqual(stats["link_proof"]["relocations"], 0)

    def test_overlapping_ranges_deterministic(self):
        # Smallest containing range wins: 0x1018 is the end of all
        # three ranges; the 8-byte function at 0x1010 claims it.
        functions = {
            0x1000: [b_form(0x18, lk=1)] + [BLR] * 7,
            0x1008: [BLR] * 4,
            0x1010: [BLR] * 2,
        }
        assigned = arm64._global_interior_wrappers(
            functions, set(functions))
        self.assertEqual(assigned[0x1010], [0x1018])
        self.assertEqual(assigned[0x1000], [])
        self.assertEqual(assigned[0x1008], [])
        obj, stats = write_macho_object(functions)
        self.assertEqual(
            stats["defined_symbols"].count("_sub_00001018"), 1)
        text, symbols, relocs = self.macho_parts(obj)
        self.assert_wrapper(text, symbols, relocs, 0x1018, 0x1010)
        self.assert_dispatch(text, symbols, "_sub_00001010", 0x1018)
        # Equal-size overlap: lowest address wins, regardless of
        # dict insertion order.  0x1010 is inside both 16-byte
        # ranges (end of 0x1000, interior of 0x1008).
        functions = {
            0x1008: [BLR] * 4,
            0x2000: [b_form(-0xFF0, lk=1), BLR],   # bl 0x1010
            0x1000: [BLR] * 4,
        }
        assigned = arm64._global_interior_wrappers(
            functions, set(functions))
        self.assertEqual(assigned[0x1000], [0x1010])
        self.assertEqual(assigned[0x1008], [])
        obj, _stats = write_macho_object(functions)
        text, symbols, relocs = self.macho_parts(obj)
        self.assert_wrapper(text, symbols, relocs, 0x1010, 0x1000)

    def test_outside_start_end_and_known_targets(self):
        functions = {
            # bl B start, bl B end (0x2010), bl outside (0x9000).
            0x1000: [b_form(0x1000, lk=1), b_form(0x100C, lk=1),
                     b_form(0x7FF8, lk=1), BLR],
            0x2000: [BLR, BLR, BLR, BLR],
        }
        obj, stats = write_macho_object(functions)
        # Start already defined (once); end gets an epilogue
        # wrapper; outside stays external.
        self.assertEqual(
            stats["defined_symbols"].count("_sub_00002000"), 1)
        self.assertIn("_sub_00002010", stats["defined_symbols"])
        self.assertEqual(stats["undefined_symbols"], ["_sub_00009000"])
        text, symbols, relocs = self.macho_parts(obj)
        self.assert_wrapper(text, symbols, relocs, 0x2010, 0x2000)
        self.assert_dispatch(text, symbols, "_sub_00002000", 0x2010)
        # A known entry provided elsewhere is never re-wrapped,
        # even when it lies inside an emitted function.
        _obj, stats = write_macho_object(
            {0x1000: [b_form(0x1008, lk=1), BLR],
             0x2000: [BLR, BLR, BLR, BLR]},
            known_entries={0x2008})
        self.assertNotIn("_sub_00002008", stats["defined_symbols"])
        self.assertEqual(stats["undefined_symbols"], ["_sub_00002008"])

    def test_link_proof_counts_reflect_resolution(self):
        bctrl = 19 << 26 | 20 << 21 | 528 << 1 | 1
        functions = {
            0x1000: [b_form(0x1008, lk=1), BLR],   # bl 0x2008
            0x1100: [b_form(0xF08, lk=1), BLR],    # bl 0x2008
            0x1200: [b_form(0xE08)],               # b 0x2008 (tail)
            0x1300: [b_form(0x7D00, lk=1), bctrl, BLR],  # ext + hook
            0x2000: [BLR, BLR, BLR, BLR],
        }
        _obj, stats = write_macho_object(functions)
        proof = stats["link_proof"]
        # 2 bl + 1 tail to the shared interior target, 1 bl
        # outside, 1 runtime hook, 1 wrapper b: only the outside
        # target and the hook stay unresolved.
        self.assertEqual(proof["relocations"], 6)
        self.assertEqual(proof["resolved_internal"], 4)
        self.assertEqual(proof["runtime_hook_relocations"], 1)
        self.assertEqual(proof["external_sub_symbols"], 1)
        self.assertEqual(proof["undefined_symbols"],
                         ["_ppc_call_indirect", "_sub_00009000"])
        self.assertFalse(proof["linked"])

    def test_misaligned_container_not_eligible(self):
        # 0x1010 lies inside the smaller misaligned range
        # [0x1002, 0x1012] but is not instruction-aligned in it,
        # so the aligned larger container claims it (dispatch
        # label must exist).
        functions = {
            0x1000: [BLR] * 8,
            0x1002: [BLR] * 4,
            0x2000: [b_form(-0xFF0, lk=1), BLR],   # bl 0x1010
        }
        assigned = arm64._global_interior_wrappers(
            functions, set(functions))
        self.assertEqual(assigned[0x1000], [0x1010])
        self.assertEqual(assigned[0x1002], [])

    def test_global_assignment_scale(self):
        # 5000 functions, each calling the next one's interior:
        # every target claimed exactly once by its container.
        functions = {}
        for i in range(5000):
            pc = 0x10000 + i * 0x20
            delta = 0x28 if i < 4999 else 0x10000   # next+8 / outside
            functions[pc] = [b_form(delta, lk=1), BLR, BLR, BLR]
        assigned = arm64._global_interior_wrappers(
            functions, set(functions))
        claimed = [t for targets in assigned.values() for t in targets]
        self.assertEqual(len(claimed), 4999)
        self.assertEqual(len(set(claimed)), 4999)
        self.assertEqual(assigned[0x10000 + 0x20], [0x10000 + 0x28])


class TestMachO(unittest.TestCase):
    def setUp(self):
        self.functions = {
            0x1000: [d_form(14, 3, 0, 42), b_form(0xFC, lk=1), BLR],
            0x1100: [d_form(32, 3, 4, 0),              # lwz
                     d_form(48, 1, 4, 0),              # lfs f1
                     a_form(63, 1, 2, 3, 4, 29),       # fmadd
                     ldst128_form(100, 4, 5, 0x0C),    # lvx128
                     vmx128_form(5, 100, 70, 33, 1 << 4),  # vaddfp128
                     vmx_form(1, 2, 3, 512),           # vaddubs (sat)
                     BLR],
        }
        self.obj, self.stats = write_macho_object(self.functions)

    def test_header_and_commands(self):
        magic, cputype, filetype, cmds, sizeofcmds = parse_macho(self.obj)
        self.assertEqual(magic, 0xFEEDFACF)
        self.assertEqual(cputype, 0x0100000C)
        self.assertEqual(filetype, 1)                    # MH_OBJECT
        self.assertEqual([c for c, _o, _s in cmds],
                         [0x19, 0x32, 0x2, 0xB])         # seg/build/sym/dysym
        seg_off = cmds[0][1]
        sect = seg_off + 72
        self.assertEqual(self.obj[sect:sect + 6], b"__text")
        self.assertEqual(self.obj[sect + 16:sect + 22], b"__TEXT")
        _addr, size, offset, align, reloff, nreloc, flags = \
            struct.unpack_from("<QQIIIII", self.obj,
                               sect + 32)
        self.assertEqual(align, 2)
        self.assertEqual(flags, 0x80000400)              # PURE|SOME instr
        self.assertEqual(size, self.stats["code_size"])
        self.assertEqual(self.obj[offset:offset + 4],
                         struct.pack("<I", arm64.PROLOGUE[0]))
        build_off = cmds[1][1]
        _cmd, _size, platform, minos, _sdk, _ntools = \
            struct.unpack_from("<IIIIII", self.obj, build_off)
        self.assertEqual(platform, 2)                    # iOS
        self.assertEqual(minos, 17 << 16)
        self.assertGreater(reloff, 0)
        self.assertEqual(nreloc, 1)

    def test_symtab_and_relocations(self):
        _magic, _cpu, _ft, cmds, _sz = parse_macho(self.obj)
        sym_off_cmd = cmds[2][1]
        _c, _s, symoff, nsyms, stroff, strsize = struct.unpack_from(
            "<IIIIII", self.obj, sym_off_cmd)
        symbols = []
        for i in range(nsyms):
            n_strx, n_type, n_sect, _desc, n_value = struct.unpack_from(
                "<IBBHQ", self.obj, symoff + 16 * i)
            end = self.obj.index(b"\x00", stroff + n_strx)
            name = self.obj[stroff + n_strx:end].decode()
            symbols.append((name, n_type, n_sect, n_value))
        self.assertEqual([s[0] for s in symbols],
                         ["_sub_00001000", "_sub_00001100",
                          "_subend_00001000_0000100c",
                          "_subend_00001100_0000111c"])
        self.assertEqual(symbols[0][1], 0x0F)            # N_SECT|N_EXT
        self.assertEqual(symbols[0][2], 1)
        self.assertEqual(symbols[0][3], 0)
        self.assertGreater(symbols[1][3], 0)
        # Dysymtab: 4 defined (2 bodies + 2 ranges), 0 undefined.
        dysym = cmds[3][1]
        fields = struct.unpack_from("<II" + "I" * 18, self.obj, dysym)
        self.assertEqual(fields[4], 0)                   # iextdefsym
        self.assertEqual(fields[5], 4)                   # nextdefsym
        self.assertEqual(fields[6], 4)                   # iundefsym
        self.assertEqual(fields[7], 0)                   # nundefsym
        # Relocation: BRANCH26, pcrel, length 2, extern, symbol 1.
        sect = cmds[0][1] + 72
        reloff, nreloc = struct.unpack_from("<II", self.obj, sect + 56)
        self.assertEqual(nreloc, 1)
        r_address, r_info = struct.unpack_from("<iI", self.obj, reloff)
        self.assertEqual(r_info & 0xFFFFFF, 1)
        self.assertEqual((r_info >> 24) & 1, 1)          # pcrel
        self.assertEqual((r_info >> 25) & 3, 2)          # length
        self.assertEqual((r_info >> 27) & 1, 1)          # extern
        self.assertEqual(r_info >> 28, 2)                # ARM64_RELOC_BRANCH26
        text_off = struct.unpack_from("<I", self.obj, sect + 48)[0]
        bl_word = struct.unpack_from("<I", self.obj,
                                     text_off + r_address)[0]
        self.assertEqual(bl_word, 0x94000000)

    def test_wrapper_defined_symbols(self):
        # Interior bl target becomes a defined wrapper symbol; the
        # BL reloc resolves to it, not to an undefined symbol.
        obj, stats = write_macho_object(
            {0x1000: [b_form(8, lk=1), BLR, BLR]})
        self.assertEqual(stats["defined_symbols"],
                         ["_sub_00001000", "_subend_00001000_0000100c",
                          "_sub_00001008"])
        self.assertEqual(stats["undefined_symbols"], [])
        self.assertTrue(stats["complete"])
        # Overlapping functions sharing an interior target define the
        # wrapper once (duplicate guard).
        _obj, stats = write_macho_object({
            0x1000: [b_form(8, lk=1), BLR, BLR],
            0x1004: [b_form(4, lk=1), BLR],
        })
        self.assertEqual(stats["defined_symbols"].count("_sub_00001008"),
                         1)
        # Trap hook is an undefined runtime symbol.
        _obj, stats = write_macho_object({0x1000: [17 << 26, BLR]})
        self.assertEqual(stats["undefined_symbols"], ["_ppc_trap"])

    def test_undefined_symbols_and_stats(self):
        obj, stats = write_macho_object(
            {0x1000: [b_form(0x400, lk=1),
                      19 << 26 | 20 << 21 | 528 << 1 | 1,   # bctrl
                      BLR]})
        self.assertEqual(stats["undefined_symbols"],
                         ["_ppc_call_indirect", "_sub_00001400"])
        self.assertEqual(stats["defined_symbols"],
                         ["_sub_00001000", "_subend_00001000_0000100c"])
        self.assertEqual(stats["relocations"], 2)
        self.assertTrue(stats["complete"])
        self.assertEqual(stats["object_size"], len(obj))

    @unittest.skipUnless(shutil.which("llvm-objdump"),
                         "llvm-objdump not available")
    def test_llvm_objdump_disassembles(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "guest.o"
            path.write_bytes(self.obj)
            out = subprocess.run(
                ["llvm-objdump", "-d", str(path)],
                capture_output=True, text=True, check=True).stdout
        self.assertIn("ret", out)
        self.assertIn("_sub_00001000", out)

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld"),
                         "clang/ld.lld not available")
    def test_link_proof_stats(self):
        # bl to a defined function + bl to an external target +
        # bctr (runtime hook): proof must split the three.
        bl_self = (18 << 26) | 1                    # bl +0
        bl_ext = (18 << 26) | (0x1000) | 1          # bl +0x1000
        bctr = (19 << 26) | (20 << 21) | (528 << 1)
        blr = (19 << 26) | (20 << 21) | (16 << 1)
        _obj, stats = write_macho_object(
            {0x82000000: [bl_self, bl_ext, bctr, blr]})
        proof = stats["link_proof"]
        self.assertFalse(proof["linked"])
        self.assertEqual(proof["relocations"], 3)
        self.assertEqual(proof["resolved_internal"], 1)
        self.assertEqual(proof["runtime_hook_relocations"], 1)
        self.assertEqual(proof["external_sub_symbols"], 1)
        self.assertEqual(proof["out_of_range_relocations"], 0)
        self.assertLessEqual(proof["max_branch_delta"],
                             proof["text_bytes"])
        self.assertIn("_ppc_call_indirect",
                      proof["undefined_symbols"])

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld"),
                         "clang/ld.lld not available")
    def test_link_proof_ios_arm64(self):
        stub = """
            extern void sub_00001000(void *ctx, unsigned char *base);
            void ppc_call_indirect(void *ctx, unsigned char *base,
                                   unsigned target) {}
            static char ctx[8192];
            static unsigned char base[65536];
            int main(void) { sub_00001000(ctx, base); return 0; }
        """
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "stub.c").write_text(stub)
            (tmp / "guest.o").write_bytes(self.obj)
            subprocess.run(
                ["clang", "-target", "arm64-apple-ios17.0", "-c",
                 str(tmp / "stub.c"), "-o", str(tmp / "stub.o")],
                capture_output=True, text=True, check=True)
            proc = subprocess.run(
                ["ld.lld", "-flavor", "darwin", "-arch", "arm64",
                 "-platform_version", "ios", "17.0", "17.0",
                 "-e", "_main", str(tmp / "stub.o"), str(tmp / "guest.o"),
                 "-o", str(tmp / "guest_exe")],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            magic = struct.unpack_from(
                "<I", (tmp / "guest_exe").read_bytes(), 0)[0]
            self.assertEqual(magic, 0xFEEDFACF)

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld"),
                         "clang/ld.lld not available")
    def test_link_proof_wrapper_and_trap(self):
        # Interior-entry wrapper is a defined symbol the stub can
        # call directly; _ppc_trap resolves from the stub runtime.
        obj, stats = write_macho_object({0x1000: [
            b_form(12, lk=1),          # bl 0x100c (interior)
            17 << 26,                  # sc -> _ppc_trap
            BLR,
            BLR,                       # 0x100c interior entry
            vmx_form(1, 0, 3, 394),    # vexptefp
            vmx128_form(6, 1, 0, 3, 0x6F << 4),   # vlogefp128
            30 << 26 | 3 << 21 | 4 << 16 | 5 << 3,  # rld data
            vmx128_form(6, 1, 2, 3, 1 << 10 | 10 << 6 | 1 << 4),
            # VMX128 op6 shift10 data word
            x_form(31, 3, 4, 5, 827, rc=1),       # sradi sh=37
            BLR,
        ]})
        self.assertEqual(stats["unsupported"], 0)
        self.assertEqual(stats["padding"], 2)
        self.assertEqual(stats["defined_symbols"],
                         ["_sub_00001000", "_subend_00001000_00001028",
                          "_sub_0000100c"])
        self.assertEqual(stats["undefined_symbols"], ["_ppc_trap"])
        stub = """
            extern void sub_00001000(void *ctx, unsigned char *base,
                                     unsigned entry);
            extern void sub_0000100c(void *ctx, unsigned char *base);
            void ppc_trap(void *ctx, unsigned char *base,
                          unsigned pc, unsigned word) {}
            static char ctx[8192];
            static unsigned char base[65536];
            int main(void) {
                sub_00001000(ctx, base, 0x1000);
                sub_0000100c(ctx, base);
                return 0;
            }
        """
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "stub.c").write_text(stub)
            (tmp / "guest.o").write_bytes(obj)
            subprocess.run(
                ["clang", "-target", "arm64-apple-ios17.0", "-c",
                 str(tmp / "stub.c"), "-o", str(tmp / "stub.o")],
                capture_output=True, text=True, check=True)
            proc = subprocess.run(
                ["ld.lld", "-flavor", "darwin", "-arch", "arm64",
                 "-platform_version", "ios", "17.0", "17.0",
                 "-e", "_main", str(tmp / "stub.o"), str(tmp / "guest.o"),
                 "-o", str(tmp / "guest_exe")],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
