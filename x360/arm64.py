"""Direct PPC -> AArch64 machine-code backend.

This is the no-clang path for AppleX360: instead of lifting PPC to C and
hoping a compiler exists on iOS, guest functions are translated straight
to AArch64 instruction words and wrapped in a Mach-O relocatable object
(``MH_OBJECT``, arm64) that a linker can combine with the guest runtime.

Coverage (v3): the integer core plus scalar FPU (op48-55/59/63, FP
indexed loads/stores), VMX128/AltiVec (op4/5/6, vector loads/stores
incl. partial lvlx/lvrx forms), carry arithmetic, ``rld*`` rotates,
cache ops as host-coherent nops (``dcbz`` zeroes), indexed update
forms, global interior-entry wrappers for direct ``bl``/``bcl`` and
tail-branch reloc targets inside any emitted function (entry
wrappers + ``x2`` dispatch, no code duplication), segment/MSR state
(``mfmsr/mtmsr/mfsr/mtsr/mfsrin/mtsrin``), single-thread reservations
(``lwarx/stwcx.`` family), traps (``twi/tdi/tw/sc`` via the runtime
``_ppc_trap`` log-and-continue hook), ``vcmpbfp`` (+128),
``vrlimi128``, ``vupkd3d128`` types 0-6, ``vpkd3d128``,
``vslo128``/``vsro128``, CR logical ops / ``mcrf`` / ``isync``,
``mtfsf``/``mcrfs``, ``lmw/stmw``, ``lswi/stswi``, ``mftb``
(host ``cntvct_el0``) and ``vexptefp``/``vlogefp`` (+128, double
polynomial, <= 1 float ulp vs ``exp2f``/``log2f``; see
``_vec_exp_log``).  Embedded data words in ``.pdata`` ranges
(nonzero op0, invalid ``rld`` forms, op6 VMX128 shift code4
10/11) are padding-counted and BRK-trapped if executed, exactly
like Translator.swift; op31 xo827 is *not* data -- it is
``sradi`` with sh bit5 set (sh >= 32) and is translated.
Semantics mirror ``x360/lift.py`` and the
Swift ``Translator.swift`` where it has corrections/extras (VMX128
store XOs, saturating/pack/merge/shift families, CR6 dotted compares,
VSCR saturation bit, D3D pack/unpack approximations).  VMX FP
arithmetic runs under FPCR.FZ so denormal inputs/results flush like
``PPC_FLUSHF``; scalar FPU does not flush.  FPSCR arithmetic
exception bits are not modelled (Rc copies FPSCR[28:31] into CR1,
exactly like lift.py).

Honesty contract (same as the rest of AppleX360): anything outside the
implemented subset -- OE overflow recording, ``lswx/stswx``,
privileged ``rfi``/tlb/``eciwx`` family, most
SPRs, ``vupkd3d128`` types above 6, ... -- is counted in
``unsupported`` (named where known) and emitted as a ``BRK`` trap.
Nothing is silently approximated into a fake "complete" build; the
Compile stage stays orange (and packages stay ``playable: false``)
until a title reports zero unsupported instructions *and* the
runtime/HLE is linked into the guest.

ABI (identical to the C translator in ``x360/lift.py``, plus the
entry selector in ``x2``)::

    void sub_XXXXXXXX(PPCContext *ctx /* x0 */, uint8_t *base /* x1 */,
                      uint32_t entry /* x2, interior-entry dispatch */)

A direct call to ``sub_<pc>`` falls through the dispatch to the
function start (call sites emitted here set ``x2`` to the exact call
target, so a stale ``x2`` cannot misdispatch; a runtime calling
``sub_<pc>`` directly should likewise pass ``entry = pc``).  Wrapper
assignment is a global two-pass over every emitted function (see
``_global_interior_wrappers``): every direct-branch target that
becomes a relocation -- ``lk`` always, non-``lk`` unless it is a
local label inside its own function -- and that lies inside some
emitted function range ``[address, end]`` without being a function
start gets a defined wrapper symbol ``_sub_<target>`` after the
containing body: it loads ``x2 = target`` and tail branches (``B``
relocation) to the containing ``_sub_<pc>``, whose dispatch jumps to
the interior label (``target == end`` dispatches to the epilogue).
Overlapping containers resolve deterministically to the smallest
range, then the lowest address.  Targets outside every emitted
range stay external for HLE thunks / unresolved stubs.  Guest traps
call the runtime hook
``_ppc_trap(ctx, base, pc, word)`` (x0-x3), the log-and-continue
equivalent of Translator's ``PPC_TRAP``; indirect calls keep using
``_ppc_call_indirect(ctx, base, target)``.

Guest registers are memory-resident in ``PPCContext`` (offsets below,
matching the Swift preamble).  The prologue pins ``x19 = ctx`` and
``x20 = base`` (callee-saved, so they survive calls); ``x8``-``x17``
are scratch.  Every guest instruction loads its operands from the
context, computes, and stores results back -- literal translation, no
register allocation, no optimisation.  Semantics deliberately mirror
``x360/lift.py`` (e.g. Rc compares the low 32 bits signed against 0,
``addic`` carry is carry-out of the 64-bit add of the sign-extended
immediate, 32-bit shift results are zero-extended).
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

# --- PPCContext layout (Swift preamble; byte offsets) ------------------------

CTX_R = 0            # r[i] at i * 8, 32 x uint64
CTX_F = 256          # f[32] doubles
CTX_VR = 512         # vr[128] x 16 bytes
CTX_LR = 2560
CTX_CTR = 2568
CTX_CR = 2576        # uint32; CR0 LT is bit 31
CTX_XER = 2580       # uint32; SO=bit31, OV=bit30, CA=bit29
CTX_FPSCR = 2584
CTX_VSCR = 2588
CTX_SR = 2592        # sr[16] x uint32 (segment registers)
CTX_MSR = 2656       # uint64
CTX_RES_ADDR = 2664  # uint32 reservation address
CTX_RES_VAL = 2672   # uint64 reservation value
CTX_RES_VALID = 2680  # int reservation-valid flag

XER_CA_BIT = 29
XER_SO_BIT = 31

BRK_IMM = 0x360      # trap marker for unsupported guest instructions

# Scratch / pinned registers.
CTX_REG = 19
BASE_REG = 20
XZR = 31

# AArch64 condition codes.
COND_EQ, COND_NE, COND_CS, COND_CC = 0, 1, 2, 3
COND_MI, COND_VS, COND_GE = 4, 6, 10
COND_HI, COND_LS, COND_LT, COND_GT, COND_LE = 8, 9, 11, 12, 13


def _sign(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


# --- AArch64 encoders ---------------------------------------------------------
# Every base encoding here was verified against
# ``clang -target arm64-apple-ios17.0`` output (see tests/test_arm64.py).

def a64_add_imm(rd, rn, imm12, sf=1, sub=False, setflags=False):
    base = (0x91000000 | (sub << 30) | (setflags << 29))
    if not sf:
        base &= 0x7FFFFFFF
    return base | (imm12 & 0xFFF) << 10 | rn << 5 | rd


def a64_reg(base, rm, rn, rd, sf=1):
    word = base | rm << 16 | rn << 5 | rd
    return word if sf else word & 0x7FFFFFFF


def a64_mov_reg(rd, rm):
    return 0xAA0003E0 | rm << 16 | rd          # orr rd, xzr, rm


def a64_movz(rd, imm16, hw=0, sf=1):
    word = 0xD2800000 | hw << 21 | (imm16 & 0xFFFF) << 5 | rd
    return word if sf else word & 0x7FFFFFFF


def a64_movk(rd, imm16, hw=0):
    return 0xF2800000 | hw << 21 | (imm16 & 0xFFFF) << 5 | rd


def a64_movn(rd, imm16, hw=0):
    return 0x92800000 | hw << 21 | (imm16 & 0xFFFF) << 5 | rd


def a64_ldr_imm(rt, rn, offset, size=8):
    """Unsigned scaled-immediate load (size 8 = x, 4 = w)."""
    base = 0xF9400000 if size == 8 else 0xB9400000
    scale = 3 if size == 8 else 2
    assert offset % (1 << scale) == 0 and 0 <= offset >> scale <= 0xFFF
    return base | (offset >> scale) << 10 | rn << 5 | rt


def a64_str_imm(rt, rn, offset, size=8):
    base = 0xF9000000 if size == 8 else 0xB9000000
    scale = 3 if size == 8 else 2
    assert offset % (1 << scale) == 0 and 0 <= offset >> scale <= 0xFFF
    return base | (offset >> scale) << 10 | rn << 5 | rt


# Register-offset (unscaled, LSL #0) load/store bases by access size.
_LDR_REG = {8: 0xF8606800, 4: 0xB8606800, 2: 0x78606800, 1: 0x38606800}
_STR_REG = {8: 0xF8206800, 4: 0xB8206800, 2: 0x78206800, 1: 0x38206800}


def a64_ldr_reg(rt, rn, rm, size):
    return _LDR_REG[size] | rm << 16 | rn << 5 | rt


def a64_str_reg(rt, rn, rm, size):
    return _STR_REG[size] | rm << 16 | rn << 5 | rt


def a64_cmp_reg(rn, rm, sf=1):
    return a64_reg(0xEB00001F, rm, rn, 31, sf)   # subs xzr, rn, rm


def a64_cmp_imm(rn, imm12, sf=1):
    return a64_add_imm(31, rn, imm12, sf=sf, sub=True, setflags=True)


def a64_cset(rd, cond):
    # cset rd, cond == csinc rd, xzr, xzr, invert(cond)
    return 0x9A9F07E0 | ((cond ^ 1) << 12) | rd


def a64_ubfx(rd, rn, lsb, width, sf=1):
    base = 0xD3400000 if sf else 0x53000000
    return base | lsb << 16 | (lsb + width - 1) << 10 | rn << 5 | rd


def a64_lsl_imm(rd, rn, shift, sf=1):
    bits = 64 if sf else 32
    base = 0xD3400000 if sf else 0x53000000
    return (base | ((bits - shift) % bits) << 16
            | (bits - 1 - shift) << 10 | rn << 5 | rd)


def a64_lsr_imm(rd, rn, shift, sf=1):
    bits = 64 if sf else 32
    base = 0xD3400000 if sf else 0x53000000
    return base | shift << 16 | (bits - 1) << 10 | rn << 5 | rd


def a64_asr_imm(rd, rn, shift, sf=1):
    bits = 64 if sf else 32
    base = 0x93400000 if sf else 0x13000000
    return base | shift << 16 | (bits - 1) << 10 | rn << 5 | rd


def a64_ror_imm(rd, rn, shift, sf=1):
    base = 0x93C00000 if sf else 0x13800000     # extr rd, rn, rn, #shift
    return base | rn << 16 | shift << 10 | rn << 5 | rd


def a64_b_cond(cond, offset_bytes):
    assert offset_bytes % 4 == 0
    imm19 = offset_bytes // 4
    assert -(1 << 18) <= imm19 < (1 << 18), "b.cond out of range"
    return 0x54000000 | (imm19 & 0x7FFFF) << 5 | cond


def a64_b(offset_bytes, link=False):
    assert offset_bytes % 4 == 0
    imm26 = offset_bytes // 4
    assert -(1 << 25) <= imm26 < (1 << 25), "b/bl out of range"
    return (0x94000000 if link else 0x14000000) | (imm26 & 0x3FFFFFF)


def a64_brk(imm16=BRK_IMM):
    return 0xD4200000 | (imm16 & 0xFFFF) << 5


# --- FP / NEON encoders -------------------------------------------------------
# Bases verified against clang -target arm64-apple-ios17.0 (see tests).
# Scalar FP and NEON three-register forms share the rm/rn/rd fields.
# Guest f[] lives in ctx as doubles; vr[] as 16-byte PPCVec unions, so
# NEON word/float lane 0 is the guest leftmost element and NEON byte
# lane i is lift.py's vr[].b[i] (little-endian union byte order).

_FP_LDST_IMM = {  # kind: (ldr base, str base, scale)
    "d": (0xFD400000, 0xFD000000, 3),
    "s": (0xBD400000, 0xBD000000, 2),
    "q": (0x3DC00000, 0x3D800000, 4),
}


def a64_ldr_fp_imm(rt, rn, offset, kind="d"):
    base, _str, scale = _FP_LDST_IMM[kind]
    assert offset % (1 << scale) == 0 and 0 <= offset >> scale <= 0xFFF
    return base | (offset >> scale) << 10 | rn << 5 | rt


def a64_str_fp_imm(rt, rn, offset, kind="d"):
    _ldr, base, scale = _FP_LDST_IMM[kind]
    assert offset % (1 << scale) == 0 and 0 <= offset >> scale <= 0xFFF
    return base | (offset >> scale) << 10 | rn << 5 | rt


def a64_fp3(base, rm, rn, rd):
    """Scalar FP / NEON three-register form."""
    return base | rm << 16 | rn << 5 | rd


def a64_fp2(base, rn, rd):
    """Scalar FP / NEON two-register form."""
    return base | rn << 5 | rd


def a64_fmadd(base, rm, rn, ra, rd):
    return base | rm << 16 | ra << 10 | rn << 5 | rd


# Lane-size field (bits 23-22) for NEON integer three-register forms.
NEON_SIZE = {"b": 0, "h": 1, "w": 2, "s": 2}


def a64_neon3(base, size, rm, rn, rd):
    return base | NEON_SIZE[size] << 22 | rm << 16 | rn << 5 | rd


def _imm5(size, idx):
    """NEON element-index imm5 encoding for dup/ins/umov."""
    if size == "b":
        return (idx << 1) | 1
    if size == "h":
        return (idx << 2) | 2
    if size in ("s", "w"):
        return (idx << 3) | 4
    return (idx << 4) | 8          # "d"


def a64_dup_elem(rd, rn, size, idx):
    return 0x4E000400 | _imm5(size, idx) << 16 | rn << 5 | rd


def a64_dup_gpr(rd, rn, size):
    base = {"b": 0x4E010C00, "h": 0x4E020C00,
            "s": 0x4E040C00, "w": 0x4E040C00}[size]
    return base | rn << 5 | rd


def a64_ins_gpr(rd, idx, rn, size):
    return 0x4E001C00 | _imm5(size, idx) << 16 | rn << 5 | rd


def a64_ins_elem(rd, dst_idx, rn, src_idx, size="s"):
    imm4 = src_idx << (2 if size == "s" else 1 if size == "h" else 0)
    return (0x6E000400 | _imm5(size, dst_idx) << 16 | imm4 << 11
            | rn << 5 | rd)


def a64_umov(rd, rn, size, idx):
    base = 0x4E003C00 if size == "d" else 0x0E003C00
    return base | _imm5(size, idx) << 16 | rn << 5 | rd


def a64_ext(rd, rn, rm, imm4):
    return 0x6E000000 | rm << 16 | (imm4 & 15) << 11 | rn << 5 | rd


def a64_tbl(rd, rn, rm, two_regs):
    return (0x4E030000 | (1 << 13 if two_regs else 0)
            | rm << 16 | rn << 5 | rd)


def a64_movi_zero(rd):
    return 0x4F00E400 | rd          # movi rd.16b, #0


def a64_fcvt_fixed(base, scale, rn, rd):
    """Vector fixed-point convert; scale 1..31 (0 uses the plain form)."""
    assert 1 <= scale <= 31
    return base | (64 - scale) << 16 | rn << 5 | rd


def a64_ldrb_imm(rt, rn, offset):
    assert 0 <= offset <= 0xFFF
    return 0x39400000 | offset << 10 | rn << 5 | rt


def a64_strb_imm(rt, rn, offset):
    assert 0 <= offset <= 0xFFF
    return 0x39000000 | offset << 10 | rn << 5 | rt


def a64_mrs_fpcr(rt):
    return 0xD53B4400 | rt


def a64_msr_fpcr(rt):
    return 0xD51B4400 | rt


def a64_mrs_fpsr(rt):
    return 0xD53B4420 | rt


def a64_msr_fpsr(rt):
    return 0xD51B4420 | rt


def a64_orr_fz(rd, rn):
    """orr rd, rn, #(1 << 24) -- set FPCR.FZ (logical-immediate form)."""
    return 0xB2680000 | rn << 5 | rd


def a64_tst_qc(rn):
    """tst rn, #(1 << 27) -- FPSR.QC saturation flag."""
    return 0xF2650000 | rn << 5 | 31


def a64_csel(rd, rn, rm, cond):
    """csel rd, rn, rm, cond (64-bit)."""
    return 0x9A800000 | rm << 16 | cond << 12 | rn << 5 | rd


def a64_mrs_cntvct(rt):
    """mrs rt, cntvct_el0 -- host virtual counter for mftb."""
    return 0xD53BE040 | rt


def a64_shl_imm_s(rd, rn, shift):
    """shl rd.4s, rn.4s, #shift (0..31)."""
    assert 0 <= shift <= 31
    return 0x4F205400 | shift << 16 | rn << 5 | rd


def a64_ushr_imm_s(rd, rn, shift):
    """ushr rd.4s, rn.4s, #shift (1..31)."""
    assert 1 <= shift <= 31
    return 0x6F200400 | (32 - shift) << 16 | rn << 5 | rd


A64_NOP = 0xD503201F
A64_RET = 0xD65F03C0

PROLOGUE = (
    0xA9BE7BFD,   # stp x29, x30, [sp, #-32]!
    0x910003FD,   # mov x29, sp
    0xA90153F3,   # stp x19, x20, [sp, #16]
    a64_mov_reg(CTX_REG, 0),    # mov x19, x0
    a64_mov_reg(BASE_REG, 1),   # mov x20, x1
)
EPILOGUE = (
    0xA94153F3,   # ldp x19, x20, [sp, #16]
    0xA8C27BFD,   # ldp x29, x30, [sp], #32
)


def materialize_len(value: int) -> int:
    value &= 0xFFFFFFFFFFFFFFFF
    if (~value) & 0xFFFFFFFFFFFFFFFF < 0x10000:
        return 1
    chunks = [(value >> (16 * i)) & 0xFFFF for i in range(4)]
    return max(1, sum(1 for c in chunks if c))


# --- result -------------------------------------------------------------------

@dataclass
class CompileResult:
    code: bytes
    relocations: list = field(default_factory=list)   # [(offset, symbol)]
    unsupported: list = field(default_factory=list)   # [(pc, word, reason)]
    instructions: int = 0      # total guest words
    supported: int = 0
    padding: int = 0           # zero + embedded-data words (BRK)
    pc: int = 0
    # [(symbol, byte_offset)] interior-entry wrappers defined in code,
    # after the body epilogue+ret (see compile_function).
    extra_symbols: list = field(default_factory=list)

    @property
    def complete(self) -> bool:
        """True only when every non-padding word was translated."""
        return not self.unsupported


# --- emitter ------------------------------------------------------------------

class _Emitter:
    def __init__(self, pc_map: dict, known_entries: set):
        self.words: list[int] = []
        self.relocations: list[tuple[int, str]] = []
        self.patches: list[tuple[int, str, int]] = []  # (index, kind, guest pc)
        self.pc_map = pc_map
        self.known_entries = known_entries

    @property
    def offset(self) -> int:
        return 4 * len(self.words)

    def emit(self, word: int) -> int:
        self.words.append(word & 0xFFFFFFFF)
        return len(self.words) - 1

    def emit_all(self, words) -> None:
        for w in words:
            self.emit(w)

    # -- context / guest register access --
    def load_gpr(self, rd, guest):
        self.emit(a64_ldr_imm(rd, CTX_REG, CTX_R + guest * 8))

    def store_gpr(self, rs, guest):
        self.emit(a64_str_imm(rs, CTX_REG, CTX_R + guest * 8))

    def load_ctx64(self, rd, offset):
        self.emit(a64_ldr_imm(rd, CTX_REG, offset))

    def store_ctx64(self, rs, offset):
        self.emit(a64_str_imm(rs, CTX_REG, offset))

    def load_ctx32(self, rd, offset):
        self.emit(a64_ldr_imm(rd, CTX_REG, offset, size=4))

    def store_ctx32(self, rs, offset):
        self.emit(a64_str_imm(rs, CTX_REG, offset, size=4))

    def materialize(self, rd, value):
        value &= 0xFFFFFFFFFFFFFFFF
        inv = (~value) & 0xFFFFFFFFFFFFFFFF
        if inv < 0x10000:
            self.emit(a64_movn(rd, inv))
            return
        chunks = [(value >> (16 * i)) & 0xFFFF for i in range(4)]
        first = True
        for hw, chunk in enumerate(chunks):
            if not chunk and not (first and not any(chunks)):
                continue
            if first:
                self.emit(a64_movz(rd, chunk, hw))
                first = False
            else:
                self.emit(a64_movk(rd, chunk, hw))

    # -- flags -> guest CR / XER --
    def cr_from_flags(self, field_idx, signed):
        """Write CR field from NZCV left by a preceding cmp.

        bits = LT<<3 | GT<<2 | EQ<<1 | SO (SO copied from XER), inserted
        at shift 28-4*field, exactly like PPC_SET_CR in lift.py.
        Clobbers x11-x13; cset does not disturb NZCV.
        """
        lt = COND_LT if signed else COND_CC
        gt = COND_GT if signed else COND_HI
        self.emit(a64_cset(11, lt))
        self.emit(a64_cset(12, gt))
        self.emit(a64_cset(13, COND_EQ))
        self.emit(a64_lsl_imm(11, 11, 3))
        self.emit(a64_lsl_imm(12, 12, 2))
        self.emit(a64_lsl_imm(13, 13, 1))
        self.emit(a64_reg(0xAA000000, 12, 11, 11))       # orr x11, x11, x12
        self.emit(a64_reg(0xAA000000, 13, 11, 11))       # orr x11, x11, x13
        self.load_ctx32(12, CTX_XER)
        self.emit(a64_ubfx(12, 12, XER_SO_BIT, 1))       # SO bit
        self.emit(a64_reg(0xAA000000, 12, 11, 11))
        shift = 28 - 4 * field_idx
        self.load_ctx32(12, CTX_CR)
        self.materialize(13, (~(0xF << shift)) & 0xFFFFFFFF)
        self.emit(a64_reg(0x8A000000, 13, 12, 12, sf=0))  # and w12, w12, w13
        if shift:
            self.emit(a64_lsl_imm(11, 11, shift))
        self.emit(a64_reg(0xAA000000, 11, 12, 12, sf=0))  # orr w12, w12, w11
        self.store_ctx32(12, CTX_CR)

    def cr0_from_x8(self):
        """Rc recording: CR0 = signed compare of low 32 bits vs 0 (lift.py)."""
        self.emit(a64_cmp_imm(8, 0, sf=0))
        self.cr_from_flags(0, signed=True)

    def ca_from_flags(self):
        """XER[CA] = carry-out left in NZCV by adds/subs. Clobbers x11-x13."""
        self.emit(a64_cset(11, COND_CS))
        self.load_ctx32(12, CTX_XER)
        self.materialize(13, (~(1 << XER_CA_BIT)) & 0xFFFFFFFF)
        self.emit(a64_reg(0x8A000000, 13, 12, 12, sf=0))
        self.emit(a64_lsl_imm(11, 11, XER_CA_BIT))
        self.emit(a64_reg(0xAA000000, 11, 12, 12, sf=0))
        self.store_ctx32(12, CTX_XER)

    # -- guest FP / vector register access (host v0-v7 are scratch) --
    def load_f(self, rd, guest):
        self.emit(a64_ldr_fp_imm(rd, CTX_REG, CTX_F + guest * 8, "d"))

    def store_f(self, rs, guest):
        self.emit(a64_str_fp_imm(rs, CTX_REG, CTX_F + guest * 8, "d"))

    def load_vr(self, rd, guest):
        self.emit(a64_ldr_fp_imm(rd, CTX_REG, CTX_VR + guest * 16, "q"))

    def store_vr(self, rs, guest):
        self.emit(a64_str_fp_imm(rs, CTX_REG, CTX_VR + guest * 16, "q"))

    def insert_cr_field(self, field_idx, bits_reg=11):
        """CR[field] = low 4 bits of bits_reg. Clobbers x16, x17."""
        shift = 28 - 4 * field_idx
        self.load_ctx32(16, CTX_CR)
        self.materialize(17, (~(0xF << shift)) & 0xFFFFFFFF)
        self.emit(a64_reg(0x8A000000, 17, 16, 16, sf=0))  # and w16
        if shift:
            self.emit(a64_lsl_imm(bits_reg, bits_reg, shift))
        self.emit(a64_reg(0xAA000000, bits_reg, 16, 16, sf=0))
        self.store_ctx32(16, CTX_CR)

    def cr1_from_fpscr(self):
        """Rc recording for FP ops: CR1 = FPSCR[28:31] (lift.py)."""
        self.load_ctx32(11, CTX_FPSCR)
        self.emit(a64_ubfx(11, 11, 28, 4))
        self.insert_cr_field(1)

    def cr6_from_v0(self):
        """Dotted vector compare: CR6 = all-ones ? 8 : none ? 2 : 0
        (no SO copy, matching Translator.swift).  Mask is in v0."""
        self.emit(a64_umov(8, 0, "d", 0))
        self.emit(a64_umov(9, 0, "d", 1))
        self.emit(a64_reg(0xAA000000, 9, 8, 10))         # orr x10 (any)
        self.emit(a64_reg(0x8A000000, 9, 8, 8))          # and x8 (all)
        self.emit(a64_cmp_imm(10, 0))
        self.emit(a64_cset(11, COND_EQ))                 # none
        self.emit(a64_lsl_imm(11, 11, 1))
        self.emit(a64_add_imm(31, 8, 1, setflags=True))  # cmn x8, #1
        self.emit(a64_cset(12, COND_EQ))                 # all == -1
        self.emit(a64_lsl_imm(12, 12, 3))
        self.emit(a64_reg(0xAA000000, 12, 11, 11))
        self.insert_cr_field(6)

    def fz_on(self):
        """Set FPCR.FZ (saved FPCR in x16): VMX denormal flush.
        Nothing between fz_on/fz_off may clobber x16."""
        self.emit(a64_mrs_fpcr(16))
        self.emit(a64_orr_fz(17, 16))
        self.emit(a64_msr_fpcr(17))

    def fz_off(self):
        self.emit(a64_msr_fpcr(16))

    def qc_clear(self):
        """Clear FPSR.QC before a saturating integer vector op."""
        self.emit(a64_mrs_fpsr(16))
        self.materialize(17, (~(1 << 27)) & 0xFFFFFFFFFFFFFFFF)
        self.emit(a64_reg(0x8A000000, 17, 16, 16))       # and x16
        self.emit(a64_msr_fpsr(16))

    def qc_to_vscr(self):
        """If FPSR.QC set, set guest VSCR bit31 (Translator sat ops)."""
        self.emit(a64_mrs_fpsr(16))
        self.emit(a64_tst_qc(16))
        self.emit(a64_cset(17, COND_NE))
        self.load_ctx32(8, CTX_VSCR)
        self.emit(a64_lsl_imm(17, 17, 31))
        self.emit(a64_reg(0xAA000000, 17, 8, 8, sf=0))   # orr w8
        self.store_ctx32(8, CTX_VSCR)

    def patch_cond(self, idx, cond):
        self.words[idx] = a64_b_cond(cond, self.offset - 4 * idx)

    # -- control flow helpers --
    def set_lr(self, pc):
        self.materialize(8, (pc + 4) & 0xFFFFFFFF)
        self.store_ctx64(8, CTX_LR)

    def call_args(self):
        self.emit(a64_mov_reg(0, CTX_REG))
        self.emit(a64_mov_reg(1, BASE_REG))

    def trap_call(self, pc, word):
        """BL _ppc_trap(ctx, base, pc, word): runtime log-and-continue,
        the PPC_TRAP equivalent.  Clobbers caller-saved x0-x3 (x2 is
        only live during entry dispatch, already done by then)."""
        self.call_args()
        self.materialize(2, pc & 0xFFFFFFFF)
        self.materialize(3, word & 0xFFFFFFFF)
        self.bl_reloc("_ppc_trap")

    def data_trap(self, pc, word):
        """brk #0x361 + guest pc + guest word (crash handler
        reads the two words after the BRK; Arm64Backend.swift
        dataTrap mirror)."""
        self.emit(a64_brk(0x361))
        self.emit(pc & 0xFFFFFFFF)
        self.emit(word & 0xFFFFFFFF)

    def bl_reloc(self, symbol, target=None):
        if target is not None:
            # _sub_ call: x2 = exact entry target, so the callee's
            # interior-entry dispatch cannot false-match a stale x2
            # left by a prior wrapper call (direct sub_<pc> entry
            # selects the function start).  _ppc_call_indirect
            # already carries its target in x2; _ppc_trap sets x2=pc.
            self.materialize(2, target & 0xFFFFFFFF)
        idx = self.emit(0x94000000)                      # bl <reloc>
        self.relocations.append((4 * idx, symbol))

    def b_reloc(self, symbol, target=None):
        if target is not None:
            self.materialize(2, target & 0xFFFFFFFF)     # as bl_reloc
        idx = self.emit(0x14000000)                      # b <reloc>
        self.relocations.append((4 * idx, symbol))

    def branch_patch(self, kind, target_pc):
        """Intra-function branch; kind is 'b', 'bl' or ('cond', cond)."""
        idx = self.emit(A64_NOP)                         # patched in pass 2
        self.patches.append((idx, kind, target_pc))

    def skip_if_x8_zero(self):
        """cmp x8, #0; b.eq <placeholder>. Returns placeholder index."""
        self.emit(a64_cmp_imm(8, 0))
        return self.emit(A64_NOP)

    def patch_skip(self, idx):
        self.words[idx] = a64_b_cond(COND_EQ, self.offset - 4 * idx)

    def eval_bo(self, bo, bi):
        """Evaluate bc BO/BI into x8 (1 = branch taken).

        BO&16 ignore CR; BO&8 expected CR bit BI (bit 31-BI);
        BO&4 don't decrement CTR; BO&2 branch if CTR==0 after decrement
        (else if CTR!=0).  CTR decrement is unconditional when BO&4 is
        clear, matching lift.py's _branch_condition.  Clobbers x9, x10.
        """
        self.emit(a64_movz(8, 1))
        if not bo & 4:
            self.load_ctx64(9, CTX_CTR)
            self.emit(a64_add_imm(9, 9, 1, sub=True))
            self.store_ctx64(9, CTX_CTR)
            self.emit(a64_cmp_imm(9, 0))
            self.emit(a64_cset(10, COND_EQ if bo & 2 else COND_NE))
            self.emit(a64_reg(0x8A000000, 10, 8, 8))     # and x8, x8, x10
        if not bo & 16:
            self.load_ctx32(9, CTX_CR)
            self.emit(a64_ubfx(9, 9, 31 - bi, 1))
            if not bo & 8:
                self.emit(a64_movz(10, 1))
                self.emit(a64_reg(0xCA000000, 10, 9, 9))  # eor x9, x9, x10
            self.emit(a64_reg(0x8A000000, 9, 8, 8))

    def finish(self):
        for idx, kind, target_pc in self.patches:
            target_off = self.pc_map[target_pc]
            delta = target_off - 4 * idx
            if kind == "b":
                self.words[idx] = a64_b(delta)
            elif kind == "bl":
                self.words[idx] = a64_b(delta, link=True)
            else:
                self.words[idx] = a64_b_cond(kind[1], delta)
        return struct.pack("<%dI" % len(self.words), *self.words)


# --- per-instruction translation ----------------------------------------------
# Each returns None when supported, "padding" for a zero word or an
# embedded data word (the decoder itself emits the BRK trap for data
# words; the caller only counts them), or a reason string when
# unsupported (caller emits BRK and records it).

def _ea_dform(e: _Emitter, ra, disp):
    """EA32 -> x15, host address base+EA -> x14. Clobbers x9, x10."""
    if ra == 0:
        e.materialize(14, disp & 0xFFFFFFFF)
    else:
        e.load_gpr(9, ra)
        e.materialize(10, disp)               # sign-extended by caller
        e.emit(a64_reg(0x8B000000, 10, 9, 14))          # add x14, x9, x10
    e.emit(a64_ubfx(14, 14, 0, 32))                     # truncate EA to 32
    e.emit(a64_mov_reg(15, 14))
    e.emit(a64_reg(0x8B000000, 14, BASE_REG, 14))       # add x14, x20, x14


def _ea_indexed(e: _Emitter, ra, rb):
    e.load_gpr(10, rb)
    if ra == 0:
        e.emit(a64_mov_reg(14, 10))
    else:
        e.load_gpr(9, ra)
        e.emit(a64_reg(0x8B000000, 10, 9, 14))
    e.emit(a64_ubfx(14, 14, 0, 32))
    e.emit(a64_mov_reg(15, 14))
    e.emit(a64_reg(0x8B000000, 14, BASE_REG, 14))


def _do_load(e, rt, size, sext, byte_reversed, update, ra):
    """Load from [x14] (EA32 in x15) into guest rt. Guest is big-endian;
    byte_reversed forms (lwbrx & friends) skip the swap on a LE host."""
    e.emit(a64_ldr_reg(8, 14, XZR, size))
    if not byte_reversed:
        if size == 8:
            e.emit(0xDAC00C00 | 8 << 5 | 8)             # rev x8, x8
        elif size == 4:
            e.emit(0x5AC00800 | 8 << 5 | 8)             # rev w8, w8
        elif size == 2:
            e.emit(0x5AC00400 | 8 << 5 | 8)             # rev16 w8, w8
    if sext and size == 2:
        e.emit(0x93403C00 | 8 << 5 | 8)                 # sxth x8, w8
    elif sext and size == 4:
        e.emit(0x93407C00 | 8 << 5 | 8)                 # sxtw x8, w8
    e.store_gpr(8, rt)
    if update:
        e.store_gpr(15, ra)          # after value store: EA wins if rt == ra


def _do_store(e, rs, size, byte_reversed, update, ra):
    e.load_gpr(8, rs)
    if not byte_reversed:
        if size == 8:
            e.emit(0xDAC00C00 | 8 << 5 | 8)
        elif size == 4:
            e.emit(0x5AC00800 | 8 << 5 | 8)
        elif size == 2:
            e.emit(0x5AC00400 | 8 << 5 | 8)
    e.emit(a64_str_reg(8, 14, XZR, size))
    if update:
        e.store_gpr(15, ra)


_D_LOAD_STORE = {
    # opcode: (size, is_load, update, sign_extend)
    32: (4, True, False, False), 33: (4, True, True, False),    # lwz/lwzu
    34: (1, True, False, False), 35: (1, True, True, False),    # lbz/lbzu
    36: (4, False, False, False), 37: (4, False, True, False),  # stw/stwu
    38: (1, False, False, False), 39: (1, False, True, False),  # stb/stbu
    40: (2, True, False, False), 41: (2, True, True, False),    # lhz/lhzu
    42: (2, True, False, True), 43: (2, True, True, True),     # lha/lhau
    44: (2, False, False, False), 45: (2, False, True, False),  # sth/sthu
}

# op31 XO (10-bit, as in lift.py) -> mnemonic for the supported forms.
_OP31 = {
    266: "add", 40: "subf", 28: "and", 444: "or", 316: "xor",
    476: "nand", 124: "nor", 284: "eqv", 412: "orc", 60: "andc",
    104: "neg", 24: "slw", 536: "srw", 792: "sraw", 824: "srawi",
    954: "extsb", 922: "extsh", 986: "extsw", 26: "cntlzw",
    235: "mullw", 75: "mulhw", 11: "mulhwu", 491: "divw", 459: "divwu",
    233: "mulld", 489: "divd", 457: "divdu",
    73: "mulhd", 9: "mulhdu",
    # carry arithmetic (non-OE only)
    10: "addc", 138: "adde", 8: "subfc", 136: "subfe",
    202: "addze", 200: "subfze", 234: "addme", 232: "subfme",
    # 64-bit shifts / count
    27: "sld", 539: "srd", 794: "srad", 826: "sradi", 827: "sradi",
    # sradi is XS-form: 9-bit XO 413 in bits 2-10, sh bit5 in
    # bit1, Rc in bit0, so (word >> 1) & 0x3FF is 826 (sh < 32)
    # or 827 (sh >= 32).  Both are real instructions, translated
    # below -- never data/padding.
    58: "cntlzd",
    0: "cmp", 32: "cmpl",
    23: "lwzx", 87: "lbzx", 279: "lhzx", 343: "lhax",
    151: "stwx", 215: "stbx", 407: "sthx",
    534: "lwbrx", 790: "lhbrx", 662: "stwbrx", 918: "sthbrx",
    # indexed update + 64-bit + byte-reversed 64-bit
    55: "lwzux", 119: "lbzux", 183: "stwux", 247: "stbux",
    311: "lhzux", 439: "sthux", 375: "lhaux",
    21: "ldx", 53: "ldux", 149: "stdx", 181: "stdux", 341: "lwax",
    532: "ldbrx", 660: "stdbrx",
    # FP indexed loads/stores
    535: "lfsx", 567: "lfsux", 599: "lfdx", 631: "lfdux",
    663: "stfsx", 695: "stfsux", 727: "stfdx", 759: "stfdux",
    983: "stfiwx",
    # AltiVec loads/stores (vr = rt, 32 regs)
    103: "lvx", 231: "stvx", 359: "lvxl", 487: "stvxl",
    7: "lvebx", 39: "lvehx", 71: "lvewx",
    135: "stvebx", 167: "stvehx", 199: "stvewx",
    6: "lvsl", 38: "lvsr",
    519: "lvlx", 551: "lvrx", 647: "stvlx", 679: "stvrx",
    775: "lvlxl", 807: "lvrxl", 903: "stvlxl", 935: "stvrxl",
    # cache ops (host-coherent nops; dcbz zeroes)
    598: "sync", 854: "eieio", 86: "dcbf", 54: "dcbst",
    278: "dcbt", 246: "dcbtst", 982: "icbi", 470: "dcbi",
    1014: "dcbz",
    19: "mfcr", 144: "mtcrf", 339: "mfspr", 467: "mtspr",
    # segment / MSR state in context (Translator.swift)
    83: "mfmsr", 146: "mtmsr", 114: "mfsr", 178: "mtsr",
    242: "mfsrin", 210: "mtsrin",
    # single-thread reservations (Translator.swift model)
    20: "lwarx", 84: "ldarx", 52: "lbarx", 116: "lharx",
    150: "stwcx", 214: "stdcx", 228: "stbcx", 364: "sthcx",
    4: "tw", 371: "mftb", 597: "lswi", 725: "stswi",
}
# Known op31 forms deliberately left unsupported (named, BRK-trapped).
_OP31_UNSUPPORTED = {
    50: "rfi", 306: "tlbie", 370: "tlbia", 434: "slbie",
    512: "mcrxr", 310: "eciwx", 438: "ecowx",
    533: "lswx", 661: "stswx",
}
# Store-conditional forms: bit0 is part of the encoding (the "."), not
# an Rc recording bit; CR0 is always written.  Either bit0 value is
# accepted, matching Translator.swift's decode.
_STORE_COND = {"stwcx", "stdcx", "stbcx", "sthcx"}
# XO forms whose OE variant (xo + 512) records overflow: unsupported.
_OE_FORMS = {"add", "subf", "neg", "mullw", "mulld",
             "divw", "divwu", "divd", "divdu",
             "addc", "adde", "subfc", "subfe",
             "addze", "subfze", "addme", "subfme"}
_RC_FORMS = {"add", "subf", "and", "or", "xor", "nand", "nor", "eqv",
             "orc", "andc", "neg", "slw", "srw", "sraw", "srawi",
             "extsb", "extsh", "extsw", "cntlzw",
             "mullw", "mulhw", "mulhwu", "divw", "divwu",
             "mulld", "divd", "divdu", "mulhd", "mulhdu",
             "addc", "adde", "subfc", "subfe",
             "addze", "subfze", "addme", "subfme",
             "sld", "srd", "srad", "sradi", "cntlzd"}


def _compile_op31(e, word, pc, rt, ra, rb):
    xo = (word >> 1) & 0x3FF
    rc = word & 1
    name = _OP31.get(xo)
    if name is None:
        base = _OP31.get(xo - 512)
        if base in _OE_FORMS:
            return f"{base} with OE (overflow recording) not implemented"
        if xo in _OP31_UNSUPPORTED:
            return f"{_OP31_UNSUPPORTED[xo]} not implemented"
        return f"op31-xo{xo} not implemented"
    if rc and name not in _RC_FORMS and name not in _STORE_COND:
        return f"{name} with Rc/reserved bit set not implemented"
    # Validate update forms before emitting anything (BRK invariant).
    if name in ("lwzux", "lbzux", "stwux", "stbux", "lhzux", "sthux",
                "lhaux", "ldux", "stdux",
                "lfsux", "lfdux", "stfsux", "stfdux") and ra == 0:
        return f"{name} with RA=0 is invalid"

    def record(dest_guest):
        e.store_gpr(8, dest_guest)
        if rc:
            e.cr0_from_x8()

    if name in ("add", "subf"):
        e.load_gpr(9, ra)
        e.load_gpr(10, rb)
        base = 0x8B000000 if name == "add" else 0xCB000000
        # subf rT, rA, rB == rB - rA
        rn, rm = (9, 10) if name == "add" else (10, 9)
        e.emit(a64_reg(base, rm, rn, 8))
        record(rt)
    elif name in ("and", "or", "xor", "nand", "nor", "eqv", "orc", "andc"):
        e.load_gpr(9, rt)
        e.load_gpr(10, rb)
        if name == "or" and rt == rb:                    # mr
            e.emit(a64_mov_reg(8, 9))
        elif name == "nor" and rt == rb:                 # not
            e.emit(a64_reg(0xAA200000, 9, XZR, 8))       # mvn x8, x9
        else:
            base = {"and": 0x8A000000, "or": 0xAA000000, "xor": 0xCA000000,
                    "andc": 0x8A200000, "orc": 0xAA200000,
                    "nand": 0x8A000000, "nor": 0xAA000000,
                    "eqv": 0xCA000000}[name]
            e.emit(a64_reg(base, 10, 9, 8))
            if name in ("nand", "nor", "eqv"):
                e.emit(a64_reg(0xAA200000, 8, XZR, 8))   # mvn x8, x8
        record(ra)
    elif name == "neg":
        e.load_gpr(9, ra)
        e.emit(a64_reg(0xCB000000, 9, XZR, 8))           # sub x8, xzr, x9
        record(rt)
    elif name in ("slw", "srw", "sraw"):
        e.load_gpr(9, rt)
        e.load_gpr(10, rb)
        e.emit(a64_ubfx(10, 10, 0, 6))                   # count & 63
        base = {"slw": 0x9AC02000, "srw": 0x9AC02400,
                "sraw": 0x9AC02800}[name]                # lslv/lsrv/asrv
        e.emit(a64_reg(base, 10, 9, 8, sf=0))            # 32-bit, zero-ext
        e.emit(a64_cmp_imm(10, 32))
        idx = e.emit(A64_NOP)                            # b.lo skip
        e.words[idx] = a64_b_cond(3, 8)                  # COND_CC (lo), +2
        if name == "sraw":
            e.emit(a64_asr_imm(8, 9, 31, sf=0))         # sign fill
        else:
            e.emit(a64_movz(8, 0))                       # count >= 32 -> 0
        record(ra)
    elif name == "srawi":
        e.load_gpr(9, rt)
        e.emit(a64_asr_imm(8, 9, rb, sf=0))
        record(ra)
    elif name in ("extsb", "extsh", "extsw"):
        e.load_gpr(9, rt)
        base = {"extsb": 0x93401C00, "extsh": 0x93403C00,
                "extsw": 0x93407C00}[name]
        e.emit(base | 9 << 5 | 8)
        record(ra)
    elif name == "cntlzw":
        e.load_gpr(9, rt)
        e.emit(0x5AC01000 | 9 << 5 | 8)                  # clz w8, w9
        record(ra)
    elif name in ("mullw", "mulhw", "mulhwu", "divw", "divwu",
                  "mulld", "divd", "divdu"):
        e.load_gpr(9, ra)
        e.load_gpr(10, rb)
        if name == "mullw":
            e.emit(a64_reg(0x9B007C00, 10, 9, 8, sf=0))  # mul w8, w9, w10
        elif name in ("mulhw", "mulhwu"):
            if name == "mulhw":
                e.emit(0x93407C00 | 9 << 5 | 9)          # sxtw x9, w9
                e.emit(0x93407C00 | 10 << 5 | 10)
            else:
                e.emit(a64_ubfx(9, 9, 0, 32))
                e.emit(a64_ubfx(10, 10, 0, 32))
            e.emit(a64_reg(0x9B007C00, 10, 9, 8))        # mul x8, x9, x10
            e.emit(a64_lsr_imm(8, 8, 32))
            e.emit(a64_ubfx(8, 8, 0, 32))
        elif name == "mulld":
            e.emit(a64_reg(0x9B007C00, 10, 9, 8))
        elif name in ("divw", "divwu"):
            base = 0x9AC00C00 if name == "divw" else 0x9AC00800
            e.emit(a64_reg(base, 10, 9, 8, sf=0))        # sdiv/udiv w
        else:
            base = 0x9AC00C00 if name == "divd" else 0x9AC00800
            e.emit(a64_reg(base, 10, 9, 8))              # sdiv/udiv x
        # AArch64 divide-by-zero yields 0, matching lift.py's guard.
        record(rt)
    elif name in ("cmp", "cmpl"):
        bf = (word >> 23) & 7
        is64 = (word >> 21) & 1
        e.load_gpr(9, ra)
        e.load_gpr(10, rb)
        e.emit(a64_cmp_reg(9, 10, sf=is64))
        e.cr_from_flags(bf, signed=(name == "cmp"))
    elif name in ("lwzx", "lbzx", "lhzx", "lhax",
                  "stwx", "stbx", "sthx",
                  "lwbrx", "lhbrx", "stwbrx", "sthbrx"):
        size = 4 if "w" in name else 2 if "h" in name else 1
        byte_reversed = "brx" in name
        _ea_indexed(e, ra, rb)
        if name.startswith("l"):
            _do_load(e, rt, size, sext=(name == "lhax"),
                     byte_reversed=byte_reversed, update=False, ra=ra)
        else:
            _do_store(e, rt, size, byte_reversed=byte_reversed,
                      update=False, ra=ra)
    elif name in ("addc", "adde", "subfc", "subfe",
                  "addze", "subfze", "addme", "subfme"):
        # PPC_ADD_CA forms (lift.py).  CA-in is preset into NZCV.C by
        # cmp CAreg,#1 (C = CA), then adcs/sbcs; CA-out is NZCV.C.
        e.load_gpr(9, ra)
        if name in ("addc", "adde", "subfc", "subfe"):
            e.load_gpr(10, rb)
        if name in ("addme", "subfme"):
            e.emit(a64_movn(10, 0))                      # x10 = -1
        if name not in ("addc", "subfc"):
            e.load_ctx32(11, CTX_XER)
            e.emit(a64_ubfx(11, 11, XER_CA_BIT, 1))
            e.emit(a64_cmp_imm(11, 1))                   # C = CA
        if name == "addc":
            e.emit(a64_reg(0xAB000000, 10, 9, 8))        # adds
        elif name == "subfc":
            e.emit(a64_reg(0xEB000000, 9, 10, 8))        # subs rb-ra
        elif name == "adde":
            e.emit(a64_reg(0xBA000000, 10, 9, 8))        # adcs
        elif name == "subfe":
            e.emit(a64_reg(0xFA000000, 9, 10, 8))        # sbcs rb-ra-1+CA
        elif name == "addze":
            e.emit(a64_reg(0xBA000000, XZR, 9, 8))       # adcs ra+CA
        elif name == "subfze":
            e.emit(a64_reg(0xFA000000, 9, XZR, 8))       # sbcs -ra-1+CA
        elif name == "addme":
            e.emit(a64_reg(0xBA000000, 10, 9, 8))        # adcs ra-1+CA
        else:                                            # subfme
            e.emit(a64_reg(0xFA000000, 9, 10, 8))        # sbcs -1-ra-1+CA
        e.ca_from_flags()
        record(rt)
    elif name in ("mulhd", "mulhdu"):
        e.load_gpr(9, ra)
        e.load_gpr(10, rb)
        base = 0x9B407C00 if name == "mulhd" else 0x9BC07C00
        e.emit(a64_reg(base, 10, 9, 8))                  # smulh/umulh
        record(rt)
    elif name in ("sld", "srd", "srad"):
        # Count is rb & 127; >= 64 yields 0 (sign fill for srad).
        e.load_gpr(9, rt)
        e.load_gpr(10, rb)
        e.emit(a64_ubfx(10, 10, 0, 7))
        e.emit(a64_cmp_imm(10, 64))
        skip = e.emit(A64_NOP)
        e.words[skip] = a64_b_cond(COND_CC, 12)          # b.lo normal
        if name == "srad":
            e.emit(a64_asr_imm(8, 9, 63))
        else:
            e.emit(a64_movz(8, 0))
        done = e.emit(A64_NOP)
        e.words[done] = a64_b(8)
        base = {"sld": 0x9AC02000, "srd": 0x9AC02400,
                "srad": 0x9AC02800}[name]                # lslv/lsrv/asrv
        e.emit(a64_reg(base, 10, 9, 8))
        record(ra)
    elif name == "sradi":
        sh = rb | ((word & 2) << 4)                      # sh bit5 = bit1
        e.load_gpr(9, rt)
        e.emit(a64_asr_imm(8, 9, sh))
        record(ra)
    elif name == "cntlzd":
        e.load_gpr(9, rt)
        e.emit(0xDAC01000 | 9 << 5 | 8)                  # clz x8, x9
        record(ra)
    elif name in ("lwzux", "lbzux", "stwux", "stbux", "lhzux", "sthux",
                  "lhaux", "ldx", "ldux", "stdx", "stdux", "lwax",
                  "ldbrx", "stdbrx"):
        table = {"lwzux": (4, True, False, True), "lbzux": (1, True, False, True),
                 "stwux": (4, False, False, True), "stbux": (1, False, False, True),
                 "lhzux": (2, True, False, True), "sthux": (2, False, False, True),
                 "lhaux": (2, True, True, True),
                 "ldx": (8, True, False, False), "ldux": (8, True, False, True),
                 "stdx": (8, False, False, False), "stdux": (8, False, False, True),
                 "lwax": (4, True, True, False)}
        _ea_indexed(e, ra, rb)
        if name in ("ldbrx", "stdbrx"):                  # little-endian
            if name == "ldbrx":
                _do_load(e, rt, 8, False, True, False, ra)
            else:
                _do_store(e, rt, 8, True, False, ra)
        else:
            size, is_load, sext, update = table[name]
            if is_load:
                _do_load(e, rt, size, sext, False, update, ra)
            else:
                _do_store(e, rt, size, False, update, ra)
    elif name in ("lfsx", "lfsux", "lfdx", "lfdux",
                  "stfsx", "stfsux", "stfdx", "stfdux", "stfiwx"):
        _ea_indexed(e, ra, rb)
        _fp_load_store(e, name, rt, update=name.endswith("ux"), ra=ra)
    elif name in ("lvx", "stvx", "lvxl", "stvxl", "lvebx", "lvehx",
                  "lvewx", "stvebx", "stvehx", "stvewx", "lvsl", "lvsr",
                  "lvlx", "lvrx", "stvlx", "stvrx",
                  "lvlxl", "lvrxl", "stvlxl", "stvrxl"):
        _vec_load_store(e, name, rt, ra, rb)
    elif name == "dcbz":
        _ea_indexed(e, ra, rb)
        e.emit(a64_mov_reg(13, 15))                      # EA32
        e.emit(a64_lsr_imm(13, 13, 7))
        e.emit(a64_lsl_imm(13, 13, 7))                   # ea & ~127 (Xenon line)
        e.emit(a64_reg(0x8B000000, 13, BASE_REG, 13))
        for off in range(0, 128, 8):
            e.emit(a64_str_imm(XZR, 13, off))
    elif name in ("sync", "eieio", "dcbf", "dcbst", "dcbt", "dcbtst",
                  "icbi", "dcbi"):
        e.emit(A64_NOP)                                  # host-coherent
    elif name in ("mfmsr", "mtmsr", "mfsr", "mtsr",
                  "mfsrin", "mtsrin"):
        # Segment/MSR state lives in the context (Translator.swift):
        # msr is u64 @2656, sr[16] is u32 @2592.  mfsr/mtsr index is
        # ra>>1; *srin index is the top nibble of r[rb] (dynamic).
        if name == "mfmsr":
            e.load_ctx64(8, CTX_MSR)
            e.store_gpr(8, rt)
        elif name == "mtmsr":
            e.load_gpr(8, rt)
            e.store_ctx64(8, CTX_MSR)
        elif name == "mfsr":
            e.load_ctx32(8, CTX_SR + (ra >> 1) * 4)
            e.store_gpr(8, rt)
        elif name == "mtsr":
            e.load_gpr(8, rt)
            e.store_ctx32(8, CTX_SR + (ra >> 1) * 4)   # low 32 bits
        else:
            e.load_gpr(9, rb)                          # before rt load
            e.emit(a64_ubfx(9, 9, 28, 4))              # idx & 15
            e.emit(a64_lsl_imm(9, 9, 2))               # byte offset
            e.emit(a64_add_imm(9, 9, CTX_SR))          # ctx offset
            if name == "mfsrin":
                e.emit(a64_ldr_reg(8, CTX_REG, 9, 4))
                e.store_gpr(8, rt)
            else:                                      # mtsrin
                e.load_gpr(8, rt)
                e.emit(a64_str_reg(8, CTX_REG, 9, 4))
    elif name in ("lwarx", "ldarx", "lbarx", "lharx"):
        # Reservation load: BE load, then res_addr/res_val/res_valid.
        size = {"lwarx": 4, "ldarx": 8, "lbarx": 1, "lharx": 2}[name]
        _ea_indexed(e, ra, rb)                         # x14 host, x15 EA32
        _do_load(e, rt, size, False, False, False, ra)  # value left in x8
        e.store_ctx32(15, CTX_RES_ADDR)
        e.store_ctx64(8, CTX_RES_VAL)
        e.emit(a64_movz(9, 1))
        e.store_ctx32(9, CTX_RES_VALID)
    elif name in _STORE_COND:
        # ok = res_valid && res_addr == EA32; store only if ok;
        # res_valid = 0 either way; CR0 = SO | (ok ? 2 : 0), exactly
        # Translator's PPC_SET_CR(0,0,0) with EQ cleared when !ok.
        size = {"stwcx": 4, "stdcx": 8, "stbcx": 1, "sthcx": 2}[name]
        _ea_indexed(e, ra, rb)
        e.load_ctx32(9, CTX_RES_VALID)
        e.load_ctx32(10, CTX_RES_ADDR)
        e.emit(a64_cmp_reg(10, 15))
        e.emit(a64_cset(11, COND_EQ))                  # addr matches
        e.emit(a64_cmp_imm(9, 0))
        e.emit(a64_cset(12, COND_NE))                  # valid
        e.emit(a64_reg(0x8A000000, 12, 11, 11))        # ok in x11
        e.emit(a64_cmp_imm(11, 0))
        skip = e.emit(A64_NOP)                         # b.eq past store
        _do_store(e, rt, size, False, False, ra)       # clobbers x8 only
        e.patch_skip(skip)
        e.emit(a64_movz(9, 0))
        e.store_ctx32(9, CTX_RES_VALID)
        e.load_ctx32(12, CTX_XER)
        e.emit(a64_ubfx(12, 12, XER_SO_BIT, 1))        # SO
        e.emit(a64_lsl_imm(11, 11, 1))                 # ok -> EQ bit
        e.emit(a64_reg(0xAA000000, 12, 11, 11))
        e.insert_cr_field(0)                           # bits in x11
    elif name == "tw":
        # Translator traps unconditionally (TO not evaluated for tw).
        e.trap_call(pc, word)
    elif name == "mftb":
        # Host virtual counter.  Translator's PPC_TIMEBASE is a
        # synthetic +=1000 counter; cntvct_el0 is monotonic with a
        # different rate/origin -- documented divergence.
        e.emit(a64_mrs_cntvct(8))
        e.store_gpr(8, rt)
    elif name in ("lswi", "stswi"):
        # count = rb ? rb : 32 bytes, BE, regs wrap &31.  EA is
        # ra==0 ? 0 : r[ra] (Translator ea(ra, 0)), captured in x15
        # before any guest register write; each byte address wraps
        # at 32 bits like the C uint32_t ea + i.
        count = rb if rb else 32
        if ra == 0:
            e.emit(a64_movz(15, 0))
        else:
            e.load_gpr(15, ra)
            e.emit(a64_ubfx(15, 15, 0, 32))
        for i in range(count):
            reg = (rt + i // 4) & 31
            shift = 24 - 8 * (i % 4)
            if i:
                e.emit(a64_add_imm(13, 15, i))
                e.emit(a64_ubfx(13, 13, 0, 32))
            else:
                e.emit(a64_mov_reg(13, 15))
            e.emit(a64_reg(0x8B000000, 13, BASE_REG, 13))  # host addr
            if name == "lswi":
                if i % 4 == 0:
                    e.store_gpr(XZR, reg)              # zero first
                e.emit(a64_ldr_reg(8, 13, XZR, 1))
                e.load_gpr(9, reg)
                if shift:
                    e.emit(a64_lsl_imm(8, 8, shift))
                e.emit(a64_reg(0xAA000000, 8, 9, 9))
                e.store_gpr(9, reg)
            else:
                e.load_gpr(9, reg)
                if shift:
                    e.emit(a64_lsr_imm(9, 9, shift))
                e.emit(a64_str_reg(9, 13, XZR, 1))
    elif name == "mfcr":
        e.load_ctx32(8, CTX_CR)
        e.store_gpr(8, rt)
    elif name == "mtcrf":
        fxm = (word >> 12) & 0xFF
        mask = 0
        for i in range(8):
            if fxm & (1 << (7 - i)):
                mask |= 0xF << (28 - i * 4)
        e.load_gpr(8, rt)
        e.load_ctx32(9, CTX_CR)
        e.materialize(10, mask)
        e.emit(a64_reg(0x8A000000, 10, 8, 8, sf=0))      # and w8, w8, w10
        e.emit(a64_reg(0x8A200000, 10, 9, 9, sf=0))      # bic w9, w9, w10
        e.emit(a64_reg(0xAA000000, 8, 9, 9, sf=0))       # orr w9, w9, w8
        e.store_ctx32(9, CTX_CR)
    elif name in ("mfspr", "mtspr"):
        spr = (((word >> 11) & 31) << 5) | ((word >> 16) & 31)
        if spr == 256:                                   # VRSAVE: no effect
            if name == "mfspr":
                e.emit(a64_movz(8, 0))
                e.store_gpr(8, rt)
            else:
                e.emit(A64_NOP)
            return None
        offset = {8: CTX_LR, 9: CTX_CTR}.get(spr)
        if offset is None and spr != 1:                  # 1 = XER
            return f"{name} spr={spr} not implemented (only lr/ctr/xer/vrsave)"
        if name == "mfspr":
            if spr == 1:
                e.load_ctx32(8, CTX_XER)
            else:
                e.load_ctx64(8, offset)
            e.store_gpr(8, rt)
        else:
            e.load_gpr(8, rt)
            if spr == 1:
                e.store_ctx32(8, CTX_XER)
            else:
                e.store_ctx64(8, offset)
    return None


# --- scalar FPU ---------------------------------------------------------------
# Host FP scratch: d0/s0 result, d1 fra, d2 frb, d3 frc.  Guest f[] are
# doubles in ctx; single-precision A-form computes in S regs (operands
# rounded to float first, result widened back), mirroring lift.py's
# (double)(float)(expr) for the normal case where operands are exact
# singles.  Scalar FPU does not flush denormals.

def _fp_load_store(e, name, frt, update, ra):
    """FP load/store with host address in x14, EA32 in x15."""
    if name.startswith("lfs"):
        e.emit(a64_ldr_reg(8, 14, XZR, 4))
        e.emit(0x5AC00800 | 8 << 5 | 8)                  # rev w8, w8
        e.emit(a64_fp2(0x1E270000, 8, 0))                # fmov s0, w8
        e.emit(a64_fp2(0x1E22C000, 0, 0))                # fcvt d0, s0
        e.store_f(0, frt)
    elif name.startswith("lfd"):
        e.emit(a64_ldr_reg(8, 14, XZR, 8))
        e.emit(0xDAC00C00 | 8 << 5 | 8)                  # rev x8, x8
        e.emit(a64_fp2(0x9E670000, 8, 0))                # fmov d0, x8
        e.store_f(0, frt)
    elif name.startswith("stfs"):
        e.load_f(0, frt)
        e.emit(a64_fp2(0x1E624000, 0, 0))                # fcvt s0, d0
        e.emit(a64_fp2(0x1E260000, 0, 8))                # fmov w8, s0
        e.emit(0x5AC00800 | 8 << 5 | 8)                  # rev w8, w8
        e.emit(a64_str_reg(8, 14, XZR, 4))
    elif name == "stfiwx":
        e.load_f(0, frt)
        e.emit(a64_fp2(0x9E660000, 0, 8))                # fmov x8, d0
        e.emit(0x5AC00800 | 8 << 5 | 8)                  # rev w8, w8 (low32)
        e.emit(a64_str_reg(8, 14, XZR, 4))
    else:                                                # stfd*
        e.load_f(0, frt)
        e.emit(a64_fp2(0x9E660000, 0, 8))                # fmov x8, d0
        e.emit(0xDAC00C00 | 8 << 5 | 8)                  # rev x8, x8
        e.emit(a64_str_reg(8, 14, XZR, 8))
    if update:
        e.store_gpr(15, ra)


_FP_D_FORM = {48: "lfs", 49: "lfsu", 50: "lfd", 51: "lfdu",
              52: "stfs", 53: "stfsu", 54: "stfd", 55: "stfdu"}

_FP_A = {18: "fdiv", 20: "fsub", 21: "fadd", 22: "fsqrt", 23: "fsel",
         24: "fre", 25: "fmul", 26: "frsqrte", 28: "fmsub",
         29: "fmadd", 30: "fnmsub", 31: "fnmadd"}

_FP_X = {0: "fcmpu", 32: "fcmpo", 12: "frsp", 14: "fctiw",
         15: "fctiwz", 40: "fneg", 72: "fmr", 136: "fnabs",
         264: "fabs", 814: "fctid", 815: "fctidz", 846: "fcfid",
         583: "mffs", 38: "mtfsb1", 70: "mtfsb0", 134: "mtfsfi",
         711: "mtfsf", 64: "mcrfs"}


def _compile_fp(e, word, op, frt, fra, frb):
    """op59 single / op63 double A-form + op63 X-form (lift _decode_fp)."""
    rc = word & 1
    frc = (word >> 6) & 31
    xo_a = (word >> 1) & 31
    xo_x = (word >> 1) & 0x3FF
    # X-form first: fneg xo_x=40 has xo_a=20, colliding with fsub.
    if op == 63 and xo_x in _FP_X:
        name = _FP_X[xo_x]
        if name == "mtfsf":
            # FM is the fra field; selected FPSCR fields take the
            # corresponding nibbles of frb's low 32 bits (Translator).
            mask = 0
            for i in range(8):
                if fra & (1 << (7 - i)):
                    mask |= 0xF << (28 - i * 4)
            e.load_f(2, frb)
            e.emit(a64_fp2(0x9E660000, 2, 8))            # fmov x8, d2
            e.load_ctx32(9, CTX_FPSCR)
            e.materialize(10, mask)
            e.emit(a64_reg(0x8A000000, 10, 8, 8, sf=0))  # and w8
            e.emit(a64_reg(0x8A200000, 10, 9, 9, sf=0))  # bic w9
            e.emit(a64_reg(0xAA000000, 8, 9, 9, sf=0))   # orr w9
            e.store_ctx32(9, CTX_FPSCR)
            if rc:
                e.cr1_from_fpscr()
            return None
        if name == "mcrfs":
            # CR[bf] = FPSCR[bfa] (Translator does not clear FPSCR
            # exception bits despite the comment there).
            bf = (word >> 23) & 7
            bfa = (word >> 18) & 7
            e.load_ctx32(11, CTX_FPSCR)
            e.emit(a64_ubfx(11, 11, 28 - bfa * 4, 4))
            e.insert_cr_field(bf)                        # bits in x11
            if rc:
                e.cr1_from_fpscr()
            return None
        if name in ("fcmpu", "fcmpo"):
            bf = (word >> 23) & 7
            e.load_f(1, fra)
            e.load_f(2, frb)
            e.emit(a64_fp3(0x1E602000, 2, 1, 0))         # fcmp d1, d2
            # LT is MI (N=1 only): cond LT would also fire unordered.
            e.emit(a64_cset(11, COND_MI))
            e.emit(a64_cset(12, COND_GT))
            e.emit(a64_cset(13, COND_EQ))
            e.emit(a64_cset(14, COND_VS))                # unordered
            e.emit(a64_lsl_imm(11, 11, 3))
            e.emit(a64_lsl_imm(12, 12, 2))
            e.emit(a64_lsl_imm(13, 13, 1))
            e.emit(a64_reg(0xAA000000, 12, 11, 11))
            e.emit(a64_reg(0xAA000000, 13, 11, 11))
            e.emit(a64_reg(0xAA000000, 14, 11, 11))
            e.insert_cr_field(bf)                        # no SO (PPC_FCMP)
            return None
        if name == "mffs":
            e.load_ctx32(8, CTX_FPSCR)
            e.emit(a64_fp2(0x9E670000, 8, 0))            # fmov d0, x8
            e.store_f(0, frt)
        elif name in ("mtfsb0", "mtfsb1"):
            bt = (word >> 21) & 31
            bit = 1 << (31 - bt)
            e.load_ctx32(8, CTX_FPSCR)
            e.materialize(9, bit if name == "mtfsb1" else (~bit) & 0xFFFFFFFF)
            base = 0xAA000000 if name == "mtfsb1" else 0x8A000000
            e.emit(a64_reg(base, 9, 8, 8, sf=0))         # orr/and w8
            e.store_ctx32(8, CTX_FPSCR)
        elif name == "mtfsfi":
            bf = (word >> 23) & 7
            imm = (word >> 12) & 15
            shift = 28 - bf * 4
            e.load_ctx32(8, CTX_FPSCR)
            e.materialize(9, (~(0xF << shift)) & 0xFFFFFFFF)
            e.emit(a64_reg(0x8A000000, 9, 8, 8, sf=0))
            e.materialize(9, imm << shift)
            e.emit(a64_reg(0xAA000000, 9, 8, 8, sf=0))
            e.store_ctx32(8, CTX_FPSCR)
        else:
            e.load_f(2, frb)
            if name == "frsp":
                e.emit(a64_fp2(0x1E624000, 2, 0))        # fcvt s0, d2
                e.emit(a64_fp2(0x1E22C000, 0, 0))        # fcvt d0, s0
            elif name in ("fctiw", "fctiwz"):
                # lift: (int64)(int32)llrint/trunc.  ARM fcvtzs w
                # saturates on overflow where the C cast wraps/UB;
                # saturating is the documented divergence.
                if name == "fctiw":
                    e.emit(a64_fp2(0x1E644000, 2, 2))    # frintn d2, d2
                e.emit(a64_fp2(0x1E780000, 2, 8))        # fcvtzs w8, d2
                e.emit(0x93407C00 | 8 << 5 | 8)          # sxtw x8, w8
                e.emit(a64_fp2(0x9E670000, 8, 0))        # fmov d0, x8
            elif name in ("fctid", "fctidz"):
                if name == "fctid":
                    e.emit(a64_fp2(0x1E644000, 2, 2))    # frintn d2, d2
                e.emit(a64_fp2(0x9E780000, 2, 8))        # fcvtzs x8, d2
                e.emit(a64_fp2(0x9E670000, 8, 0))        # fmov d0, x8
            elif name == "fcfid":
                e.emit(a64_fp2(0x9E660000, 2, 8))        # fmov x8, d2
                e.emit(a64_fp2(0x9E620000, 8, 0))        # scvtf d0, x8
            elif name == "fmr":
                e.emit(a64_fp2(0x1E604000, 2, 0))        # fmov d0, d2
            elif name == "fneg":
                e.emit(a64_fp2(0x1E614000, 2, 0))
            elif name == "fabs":
                e.emit(a64_fp2(0x1E60C000, 2, 0))
            else:                                        # fnabs
                e.emit(a64_fp2(0x1E60C000, 2, 0))        # fabs d0, d2
                e.emit(a64_fp2(0x1E614000, 0, 0))        # fneg d0, d0
            e.store_f(0, frt)
        if rc:
            e.cr1_from_fpscr()
        return None

    if xo_a not in _FP_A:
        return f"fp op{op} xo_a={xo_a} not implemented"
    name = _FP_A[xo_a]
    single = op == 59
    # Operand regs: 1=fra, 2=frb, 3=frc (only those the form uses).
    need = {"fadd": (1, 2), "fsub": (1, 2), "fdiv": (1, 2),
            "fmul": (1, 3), "fmadd": (1, 2, 3), "fmsub": (1, 2, 3),
            "fnmadd": (1, 2, 3), "fnmsub": (1, 2, 3),
            "fsel": (1, 2, 3), "fsqrt": (2,), "fre": (2,),
            "frsqrte": (2,)}[name]
    guest = {1: fra, 2: frb, 3: frc}
    for reg in need:
        e.load_f(reg, guest[reg])
        if single:
            e.emit(a64_fp2(0x1E624000, reg, reg))        # fcvt s, d
    # Single forms clear bit22 (2-reg) / bit21 (fmadd family).
    if name in ("fadd", "fsub", "fdiv", "fmul"):
        base = {"fadd": 0x1E602800, "fsub": 0x1E603800,
                "fdiv": 0x1E601800, "fmul": 0x1E600800}[name]
        if single:
            base &= ~0x400000
        rm = 3 if name == "fmul" else 2
        e.emit(a64_fp3(base, rm, 1, 0))
    elif name in ("fmadd", "fmsub", "fnmadd", "fnmsub"):
        # PPC fmsub (a*c-b) is ARM fnmsub; PPC fnmsub (b-a*c) is ARM
        # fmsub (clang-verified fma operand order).
        base = {"fmadd": 0x1F400000, "fmsub": 0x1F608000,
                "fnmadd": 0x1F600000, "fnmsub": 0x1F408000}[name]
        if single:
            base &= ~0x200000
        e.emit(a64_fmadd(base, 3, 1, 2, 0))              # a*c +/- b
    elif name == "fsel":
        # fra >= 0 ? frc : frb; NaN compares unordered -> frb.
        e.emit((0x1E202008 if single else 0x1E602008) | 1 << 5)  # fcmp #0
        base = 0x1E200C00 if single else 0x1E600C00
        e.emit(a64_fp3(base | COND_GE << 12, 2, 3, 0))   # fcsel ge
    elif name == "fsqrt":
        base = 0x1E21C000 if single else 0x1E61C000
        e.emit(a64_fp2(base, 2, 0))
    else:                                                # fre / frsqrte
        # Exact reciprocal like lift.py (not the hardware estimate).
        if name == "frsqrte":
            base = 0x1E21C000 if single else 0x1E61C000
            e.emit(a64_fp2(base, 2, 2))                  # fsqrt frb
        e.emit((0x1E2E1000 if single else 0x1E6E1000) | 1)  # fmov 1.0
        base = 0x1E201800 if single else 0x1E601800
        e.emit(a64_fp3(base, 2, 1, 0))                   # fdiv 1/frb
    if single:
        e.emit(a64_fp2(0x1E22C000, 0, 0))                # fcvt d0, s0
    e.store_f(0, frt)
    if rc:
        e.cr1_from_fpscr()
    return None


# --- vector loads/stores --------------------------------------------------------
# Host NEON scratch v0-v5; GPR scratch x8-x17 (x14 host addr, x15 EA32
# from _ea_indexed).  Alignment is applied to EA32, never to the host
# address, so no assumption about guest base alignment.

def _ea_aligned_host(e, bits):
    """x13 = base + (EA32 & ~((1<<bits)-1))."""
    e.emit(a64_mov_reg(13, 15))
    e.emit(a64_lsr_imm(13, 13, bits))
    e.emit(a64_lsl_imm(13, 13, bits))
    e.emit(a64_reg(0x8B000000, 13, BASE_REG, 13))


def _vec_pattern(e, rd=0):
    """rd = byte pattern 0,1,...,15 (lvsl base / shift index base)."""
    e.materialize(8, 0x0706050403020100)
    e.emit(a64_ins_gpr(rd, 0, 8, "d"))
    e.materialize(8, 0x0F0E0D0C0B0A0908)
    e.emit(a64_ins_gpr(rd, 1, 8, "d"))


def _vec_load_store(e, name, vd, ra, rb):
    _ea_indexed(e, ra, rb)
    ctx_off = CTX_VR + vd * 16
    if name in ("lvx", "lvxl", "lvx128", "lvxl128"):
        _ea_aligned_host(e, 4)
        e.emit(a64_ldr_fp_imm(0, 13, 0, "q"))
        e.emit(a64_fp2(0x6E200800, 0, 0))                # rev32.16b
        e.store_vr(0, vd)
    elif name in ("stvx", "stvxl", "stvx128", "stvxl128"):
        e.load_vr(0, vd)
        e.emit(a64_fp2(0x6E200800, 0, 0))                # rev32.16b
        _ea_aligned_host(e, 4)
        e.emit(a64_str_fp_imm(0, 13, 0, "q"))
    elif name in ("lvsl", "lvsr", "lvsl128", "lvsr128"):
        _vec_pattern(e, 0)                               # clobbers x8
        e.emit(a64_ubfx(8, 15, 0, 4))                    # sh = ea & 15
        if name.startswith("lvsr"):
            e.emit(a64_add_imm(9, XZR, 16))
            e.emit(a64_reg(0xCB000000, 8, 9, 8))         # 16 - sh
        e.emit(a64_dup_gpr(1, 8, "b"))
        e.emit(a64_neon3(0x4E208400, "b", 1, 0, 0))      # add.16b
        e.store_vr(0, vd)
    elif name in ("lvebx", "stvebx", "lvehx", "stvehx",
                  "lvewx", "stvewx", "lvewx128", "stvewx128"):
        size = 1 if "eb" in name else 2 if "eh" in name else 4
        shift = {1: 0, 2: 1, 4: 2}[size]
        # Lane index in ctx: byte ea&15, half (ea>>1)&7, word (ea>>2)&3.
        e.emit(a64_ubfx(8, 15, shift, 4 - shift))
        if shift:
            e.emit(a64_lsl_imm(8, 8, shift))
        e.emit(a64_add_imm(8, 8, ctx_off))               # ctx byte offset
        if size == 1:
            host = 14
        else:
            _ea_aligned_host(e, shift)
            host = 13
        if name.startswith("lv"):
            e.emit(a64_ldr_reg(9, host, XZR, size))
            if size == 4:
                e.emit(0x5AC00800 | 9 << 5 | 9)          # rev w9
            elif size == 2:
                e.emit(0x5AC00400 | 9 << 5 | 9)          # rev16 w9
            e.emit(a64_str_reg(9, CTX_REG, 8, size))
        else:
            e.emit(a64_ldr_reg(9, CTX_REG, 8, size))
            if size == 4:
                e.emit(0x5AC00800 | 9 << 5 | 9)
            elif size == 2:
                e.emit(0x5AC00400 | 9 << 5 | 9)
            e.emit(a64_str_reg(9, host, XZR, size))
    else:
        # Partial lvlx/lvrx/stvlx/stvrx (+128/LRU spellings), per
        # Translator.swift: sh = ea & 15.  Left forms touch guest
        # bytes ea..block-end <-> register bytes 0..15-sh; right
        # forms touch block-start..ea-1 <-> register bytes
        # 16-sh..15.  Loads zero the rest.  Every byte is
        # conditional: nothing outside the range is read or written.
        left = "lvlx" in name or "stvlx" in name
        is_load = name.startswith("lv")
        e.emit(a64_ubfx(16, 15, 0, 4))                   # sh
        e.emit(a64_add_imm(17, XZR, 16))
        e.emit(a64_reg(0xCB000000, 16, 17, 17))          # x17 = 16 - sh
        if not left:
            e.emit(a64_add_imm(13, 14, 16, sub=True))    # host ea - 16
        for i in range(16):
            # Skip condition on x17 (=16-sh) vs i.
            e.emit(a64_cmp_imm(17, i))
            skip = e.emit(A64_NOP)
            if is_load:
                src = 14 if left else 13
                e.emit(a64_ldrb_imm(8, src, i))
                done = e.emit(A64_NOP)
                e.words[done] = a64_b(8)
                e.patch_cond(skip, COND_LS if left else COND_HI)
                e.emit(a64_movz(8, 0))
                e.emit(a64_strb_imm(8, CTX_REG, ctx_off + i))
            else:
                e.emit(a64_ldrb_imm(8, CTX_REG, ctx_off + i))
                dst = 14 if left else 13
                e.emit(a64_strb_imm(8, dst, i))
                e.patch_cond(skip, COND_LS if left else COND_HI)
    return None


# --- VMX128 / AltiVec -----------------------------------------------------------
# Host NEON scratch: v0 result, v1 va, v2 vb, v3 vc/index/count,
# v4/v5 temps.  FP arithmetic/converts/rounding/recip/max-min/madd/
# msum run under FPCR.FZ (denormal flush, PPC_FLUSHF inputs+result);
# compares and integer ops do not.

_VEC_FP3 = {"vaddfp": 0x4E20D400, "vsubfp": 0x4EA0D400,
            "vmulfp": 0x6E20DC00, "vmaxfp": 0x4E20F400,
            "vminfp": 0x4EA0F400}
_VEC_LOGIC = {"vand": 0x4E201C00, "vor": 0x4EA01C00, "vxor": 0x6E201C00,
              "vandc": 0x4E601C00, "vnor": 0x4EE01C00}
_VEC_SAT = {  # name: (base, size, saturating add/sub -> VSCR)
    "vaddubs": (0x6E200C00, "b", True), "vadduhs": (0x6E200C00, "h", True),
    "vadduws": (0x6E200C00, "w", True), "vaddsbs": (0x4E200C00, "b", True),
    "vaddshs": (0x4E200C00, "h", True), "vaddsws": (0x4E200C00, "w", True),
    "vsububs": (0x6E202C00, "b", True), "vsubuhs": (0x6E202C00, "h", True),
    "vsubuws": (0x6E202C00, "w", True), "vsubsbs": (0x4E202C00, "b", True),
    "vsubshs": (0x4E202C00, "h", True), "vsubsws": (0x4E202C00, "w", True),
    "vmaxub": (0x6E206400, "b", False), "vmaxuh": (0x6E206400, "h", False),
    "vmaxuw": (0x6E206400, "w", False), "vmaxsb": (0x4E206400, "b", False),
    "vmaxsh": (0x4E206400, "h", False), "vmaxsw": (0x4E206400, "w", False),
    "vminub": (0x6E206C00, "b", False), "vminuh": (0x6E206C00, "h", False),
    "vminuw": (0x6E206C00, "w", False), "vminsb": (0x4E206C00, "b", False),
    "vminsh": (0x4E206C00, "h", False), "vminsw": (0x4E206C00, "w", False),
    "vavgub": (0x6E201400, "b", False), "vavguh": (0x6E201400, "h", False),
    "vavguw": (0x6E201400, "w", False), "vavgsb": (0x4E201400, "b", False),
    "vavgsh": (0x4E201400, "h", False), "vavgsw": (0x4E201400, "w", False),
}
_VEC_PACKS = {"vpkuhum", "vpkuwum", "vpkuhus", "vpkuwus",
              "vpkshus", "vpkswus", "vpkshss", "vpkswss"}


def _vec_bin(e, base, vd, va, vb, flush=False):
    e.load_vr(1, va)
    e.load_vr(2, vb)
    if flush:
        e.fz_on()
    e.emit(a64_fp3(base, 2, 1, 0))
    if flush:
        e.fz_off()
    e.store_vr(0, vd)


def _vec_pack(e, name, vd, va, vb):
    """Pack va -> low half, vb -> high half (lift _pack_c order)."""
    half = name[4] in "h"          # vpku h um / vpk s h us: src halfwords
    size_bit = 0 if half else 1 << 22   # xtn dest .8b vs .4h
    modulo = name.endswith("um") or name.endswith("um128")
    signed_src = name[3] == "s"
    unsigned_dst = name[5] == "u"
    if modulo:
        lo, hi = 0x0E212800, 0x4E212800          # xtn / xtn2
    elif unsigned_dst and signed_src:
        lo, hi = 0x2E212800, 0x6E212800          # sqxtun / sqxtun2
    elif unsigned_dst:
        lo, hi = 0x2E214800, 0x6E214800          # uqxtn / uqxtn2
    else:
        lo, hi = 0x0E214800, 0x4E214800          # sqxtn / sqxtn2
    e.load_vr(1, va)
    e.load_vr(2, vb)
    e.emit(a64_fp2(lo | size_bit, 1, 0))
    e.emit(a64_fp2(hi | size_bit, 2, 0))
    e.store_vr(0, vd)


def _vec_convert(e, name, vd, vb, scale):
    """vcfux/vcfsx/vctuxs/vctsxs + 128 spellings, under FZ."""
    e.load_vr(2, vb)
    e.fz_on()
    if name in ("vcfux", "vcuxwfp128"):
        base, fixed = 0x6E21D800, 0x6F00E400     # ucvtf
    elif name in ("vcfsx", "vcsxwfp128"):
        base, fixed = 0x4E21D800, 0x4F00E400     # scvtf
    elif name in ("vctuxs", "vcfpuxws128"):
        base, fixed = 0x6EA1B800, 0x6F00FC00     # fcvtzu
    else:
        base, fixed = 0x4EA1B800, 0x4F00FC00     # fcvtzs
    if scale:
        e.emit(a64_fcvt_fixed(fixed, scale, 2, 0))
    else:
        e.emit(a64_fp2(base, 2, 0))
    e.fz_off()
    e.store_vr(0, vd)


def _vec_unary_fp(e, name, vd, vb):
    """Rounding / reciprocal family, under FZ."""
    e.load_vr(2, vb)
    e.fz_on()
    if name in ("vrfin", "vrfin128"):
        e.emit(a64_fp2(0x4E218800, 2, 0))        # frintn.4s
    elif name in ("vrfiz", "vrfiz128"):
        e.emit(a64_fp2(0x4EA19800, 2, 0))        # frintz.4s
    elif name in ("vrfip", "vrfip128"):
        e.emit(a64_fp2(0x4EA18800, 2, 0))        # frintp.4s
    elif name in ("vrfim", "vrfim128"):
        e.emit(a64_fp2(0x4E219800, 2, 0))        # frintm.4s
    else:                                        # vrefp / vrsqrtefp
        if "rsqrte" in name:
            e.emit(a64_fp2(0x6EA1F800, 2, 2))    # fsqrt.4s
        e.emit(0x4F03F600 | 4)                   # fmov v4.4s, #1.0
        e.emit(a64_fp3(0x6E20FC00, 2, 4, 0))     # fdiv.4s
    e.fz_off()
    e.store_vr(0, vd)


# vexptefp/vlogefp (+128) polynomial coefficients, as float64 bit
# patterns (identical list in Arm64Backend.swift).  NEON has no
# exp2/log2 instruction, so each float lane is widened to float64
# (fcvtl/fcvtl2), evaluated there, and narrowed back (fcvtn/2):
#
#   exp2: k = rint(clamp(x, -150, 128)), r = x - k in [-1/2, 1/2],
#         2^x = 2^k * sum_i (ln2^i / i!) r^i, i = 0..9, Horner
#         FMLA; scaling adds k << 52 to the result exponent bits.
#         Truncation error < 7e-12 relative.
#   log2: x = m * 2^e with m reduced to [sqrt(1/2), sqrt(2)) by
#         exponent-field extraction (denormal inputs widen to
#         normal doubles, so they stay finite -- Translator does
#         not flush the input, only the result), f = m - 1,
#         s = f / (2 + f), |s| <= 0.1716,
#         log2(x) = e + s * sum_i ((2/ln2) / (2i+1)) s^(2i),
#         i = 0..7 (atanh series).  Truncation error < 2e-14 abs.
#
# Both are therefore correctly rounded to float except for rare
# double-rounding boundary cases: <= 1 ulp vs exp2f/log2f (the
# Python model in tests/test_arm64.py verifies this on samples
# incl. edges).  Specials mirror Translator's
# PPC_FLUSHF(exp2f(x)) / PPC_FLUSHF(log2f(x)): NaN -> quiet NaN
# (input payload | 0x400000), exp2(+inf) = +inf, exp2(-inf) = +0,
# exp2 overflow (>= 128) = +inf, log2(+-0) = -inf, log2(x < 0,
# incl. -inf) = canonical qNaN 0x7FC00000, log2(+inf) = +inf.
# The result is denormal-flushed by explicit bit masking
# (exponent field 0 -> sign bit only, PPC_FLUSHF exactly) rather
# than FPCR.FZ, so denormal *inputs* are not flushed.  Assumes
# caller FPCR is round-to-nearest with FZ clear, like the rest
# of the backend; FPSCR exception bits are not modelled.
_EXP2_COEFFS = (0x3FF0000000000000, 0x3FE62E42FEFA39EF,
                0x3FCEBFBDFF82C58F, 0x3FAC6B08D704A0C0,
                0x3F83B2AB6FBA4E77, 0x3F55D87FE78A6731,
                0x3F2430912F86C787, 0x3EEFFCBFC588B0C7,
                0x3EB62C0223A5C824, 0x3E7B5253D395E7C4)
_LOG2_COEFFS = (0x40071547652B82FE, 0x3FEEC709DC3A03FD,
                0x3FE2776C50EF9BFE, 0x3FDA61762A7ADED9,
                0x3FD484B13D7C02A9, 0x3FD0C9A84994022D,
                0x3FCC68F568D31760, 0x3FC89F3B1694CFFE)


def _vec_const_d(e, reg, bits):
    """dup v<reg>.2d, x8 with x8 = bits (float64/int64 pattern)."""
    e.materialize(8, bits)
    e.emit(0x4E080C00 | 8 << 5 | reg)           # dup .2d, x8


def _vec_const_s(e, reg, bits):
    """dup v<reg>.4s, w8 with w8 = bits (float32/int32 pattern)."""
    e.materialize(8, bits)
    e.emit(a64_dup_gpr(reg, 8, "s"))


def _vec_horner_d(e, coeffs, x_reg, p_reg, tmp_reg):
    """p = sum coeffs[i] * x^i in float64 (FMLA Horner, p/tmp
    alternate as accumulator).  Returns the accumulator register.
    Clobbers x8 (constant materialization) only besides p/tmp."""
    _vec_const_d(e, p_reg, coeffs[-1])
    cur, nxt = p_reg, tmp_reg
    for coeff in reversed(coeffs[:-1]):
        _vec_const_d(e, nxt, coeff)
        # fmla nxt.2d, x, cur: nxt = coeff + x * cur
        e.emit(a64_fp3(0x4E60CC00, cur, x_reg, nxt))
        cur, nxt = nxt, cur
    return cur


def _vec_exp_log(e, name, vd, vb):
    """vexptefp/vlogefp (+128): see coefficient comment above.
    v1 = input (preserved for special-case selects), v2/v3 = the
    two float64 halves, v0 = float result, v4-v7 temps."""
    is_exp = "exp" in name
    e.load_vr(1, vb)
    for half in range(2):
        d = 2 + half
        # fcvtl / fcvtl2 d.2d, v1.2s / v1.4s
        e.emit((0x0E617800 if half == 0 else 0x4E617800)
               | 1 << 5 | d)
        if is_exp:
            _vec_const_d(e, 7, 0x4060000000000000)      # 128.0
            e.emit(a64_fp3(0x4EE0F400, 7, d, d))        # fmin.2d
            _vec_const_d(e, 7, 0xC062C00000000000)      # -150.0
            e.emit(a64_fp3(0x4E60F400, 7, d, d))        # fmax.2d
            e.emit(a64_fp2(0x4E618800, d, 4))           # frintn.2d k
            e.emit(a64_fp3(0x4EE0D400, 4, d, 5))        # fsub r = x-k
            p = _vec_horner_d(e, _EXP2_COEFFS, 5, 6, 7)
            e.emit(a64_fp2(0x4EE1B800, 4, 4))           # fcvtzs.2d k
            # shl v4.2d, v4.2d, #52 (immh:immb = 64 + 52)
            e.emit(0x4F005400 | (64 + 52) << 16 | 4 << 5 | 4)
            e.emit(a64_fp3(0x4EE08400, 4, p, d))        # add.2d scale
        else:
            # e = exponent field - 1023 (sign/mantissa ignored;
            # specials are selected over the result below, and
            # denormal floats widen to normal doubles first).
            # ushr v4.2d, d.2d, #52 (immh:immb = 128 - 52)
            e.emit(0x6F000400 | (128 - 52) << 16 | d << 5 | 4)
            _vec_const_d(e, 7, 0x7FF)
            e.emit(a64_fp3(0x4E201C00, 7, 4, 4))        # and.16b
            _vec_const_d(e, 7, 1023)
            e.emit(a64_fp3(0x6EE08400, 7, 4, 4))        # sub.2d
            e.emit(a64_fp2(0x4E61D800, 4, 4))           # scvtf.2d e
            # m = mantissa with exponent field forced to 1023.
            _vec_const_d(e, 7, 0x000FFFFFFFFFFFFF)
            e.emit(a64_fp3(0x4E201C00, 7, d, d))        # and.16b
            _vec_const_d(e, 7, 0x3FF0000000000000)      # 1.0 bits
            e.emit(a64_fp3(0x4EA01C00, 7, d, d))        # orr.16b
            # If m > sqrt(2): m /= 2, e += 1 (mask kept in v6).
            _vec_const_d(e, 7, 0x3FF6A09E667F3BCD)      # sqrt(2)
            e.emit(a64_fp3(0x6EE0E400, 7, d, 6))        # fcmgt.2d
            _vec_const_d(e, 7, 0x3FE0000000000000)      # 0.5
            e.emit(a64_fp3(0x6E60DC00, 7, d, 5))        # fmul m/2
            e.emit(a64_fp3(0x4EA01C00, 6, 6, 7))        # orr mask copy
            e.emit(a64_fp3(0x6E601C00, d, 5, 7))        # bsl m sel
            e.emit(a64_fp3(0x4EA01C00, 7, 7, d))        # orr mov m
            _vec_const_d(e, 7, 0x3FF0000000000000)      # 1.0
            e.emit(a64_fp3(0x4E60D400, 7, 4, 5))        # fadd e + 1
            e.emit(a64_fp3(0x6E601C00, 4, 5, 6))        # bsl e sel
            e.emit(a64_fp3(0x4EA01C00, 6, 6, 4))        # orr mov e
            _vec_const_d(e, 7, 0x3FF0000000000000)      # 1.0
            e.emit(a64_fp3(0x4EE0D400, 7, d, d))        # fsub f = m-1
            _vec_const_d(e, 7, 0x4000000000000000)      # 2.0
            e.emit(a64_fp3(0x4E60D400, 7, d, 6))        # fadd 2 + f
            e.emit(a64_fp3(0x6E60FC00, 6, d, 5))        # fdiv s
            e.emit(a64_fp3(0x6E60DC00, 5, 5, 6))        # fmul s^2
            q = _vec_horner_d(e, _LOG2_COEFFS, 6, d, 7)
            # fmla e.2d, s, q: e += s * q, then move into d.
            e.emit(a64_fp3(0x4E60CC00, q, 5, 4))
            e.emit(a64_fp3(0x4EA01C00, 4, 4, d))        # orr mov
    e.emit(0x0E616800 | 2 << 5 | 0)                     # fcvtn v0.2s
    e.emit(0x4E616800 | 3 << 5 | 0)                     # fcvtn2 v0.4s
    if not is_exp:
        # log2(+-0) = -inf (mask v3, value v4, zero in v2).
        e.emit(a64_movi_zero(2))
        e.emit(a64_fp3(0x4E20E400, 2, 1, 3))            # fcmeq.4s
        _vec_const_s(e, 4, 0xFF800000)                  # -inf
        e.emit(a64_fp3(0x6E601C00, 0, 4, 3))            # bsl
        e.emit(a64_fp3(0x4EA01C00, 3, 3, 0))            # orr mov
        # log2(x < 0) = canonical qNaN (incl. -inf; -0 is not < 0).
        e.emit(a64_fp3(0x6EA0E400, 1, 2, 3))            # fcmgt 0 > x
        _vec_const_s(e, 4, 0x7FC00000)                  # qNaN
        e.emit(a64_fp3(0x6E601C00, 0, 4, 3))            # bsl
        e.emit(a64_fp3(0x4EA01C00, 3, 3, 0))            # orr mov
        # log2(+inf) = +inf (exact bit-pattern compare).
        _vec_const_s(e, 3, 0x7F800000)                  # +inf bits
        e.emit(a64_fp3(0x6EA08C00, 3, 1, 3))            # cmeq.4s
        _vec_const_s(e, 4, 0x7F800000)                  # +inf
        e.emit(a64_fp3(0x6E601C00, 0, 4, 3))            # bsl
        e.emit(a64_fp3(0x4EA01C00, 3, 3, 0))            # orr mov
    # NaN input -> quiet NaN with input payload (both ops; the
    # clamped/extracted computation above never traps on NaN).
    e.emit(a64_fp3(0x4E20E400, 1, 1, 3))                # fcmeq x == x
    e.emit(a64_fp2(0x6E205800, 3, 3))                   # mvn NaN mask
    _vec_const_s(e, 4, 0x00400000)                      # quiet bit
    e.emit(a64_fp3(0x4EA01C00, 4, 1, 4))                # orr qNaN
    e.emit(a64_fp3(0x6E601C00, 0, 4, 3))                # bsl
    e.emit(a64_fp3(0x4EA01C00, 3, 3, 0))                # orr mov
    # PPC_FLUSHF result: exponent field 0 -> sign bit only.
    e.emit(a64_ushr_imm_s(3, 0, 23))                    # ushr.4s
    _vec_const_s(e, 4, 0xFF)
    e.emit(a64_fp3(0x4E201C00, 4, 3, 3))                # and exp
    e.emit(a64_fp2(0x4EA09800, 3, 3))                   # cmeq #0
    _vec_const_s(e, 4, 0x80000000)                      # sign mask
    e.emit(a64_fp3(0x4E201C00, 4, 0, 4))                # and sign
    e.emit(a64_fp3(0x6E601C00, 0, 4, 3))                # bsl
    e.emit(a64_fp3(0x4EA01C00, 3, 3, 0))                # orr mov
    e.store_vr(0, vd)


def _vec_compare(e, base, size, vd, va, vb, dotted):
    e.load_vr(1, va)
    e.load_vr(2, vb)
    if size == "s":
        e.emit(a64_fp3(base, 2, 1, 0))
    else:
        e.emit(a64_neon3(base, size, 2, 1, 0))
    e.store_vr(0, vd)
    if dotted:
        e.cr6_from_v0()


def _vec_shift_count(e, vb, size):
    """v3 = vb lanes masked to the element shift count; v1 = va loaded
    by caller.  Returns element bit width."""
    bits = {"b": 8, "h": 16, "w": 32}[size]
    e.load_vr(2, vb)
    e.emit(a64_movz(8, bits - 1))
    e.emit(a64_dup_gpr(4, 8, size))
    e.emit(a64_fp3(0x4E201C00, 4, 2, 3))         # and (count mask)
    return bits


def _vec_elem_shift(e, name, vd, va, vb):
    size = name[-1]                              # b/h/w
    e.load_vr(1, va)
    _vec_shift_count(e, vb, size)
    if name.startswith("vsl"):
        e.emit(a64_neon3(0x6E204400, size, 3, 1, 0))   # ushl
    else:
        e.emit(a64_neon3(0x6E20B800, size, 0, 3, 3))   # neg count
        base = 0x4E204400 if "sra" in name else 0x6E204400
        e.emit(a64_neon3(base, size, 3, 1, 0))         # sshl/ushl
    e.store_vr(0, vd)


def _vec_rotate(e, vd, va, vb, size):
    bits = {"b": 8, "h": 16, "w": 32}[size]
    e.load_vr(1, va)
    _vec_shift_count(e, vb, size)
    e.emit(a64_neon3(0x6E204400, size, 3, 1, 0))       # ushl left
    e.emit(a64_movz(8, bits))
    e.emit(a64_dup_gpr(4, 8, size))
    e.emit(a64_neon3(0x6E208400, size, 4, 3, 3))       # sub count-bits
    e.emit(a64_neon3(0x6E204400, size, 3, 1, 4))       # ushl right part
    e.emit(a64_fp3(0x4EA01C00, 4, 0, 0))               # orr.16b
    e.store_vr(0, vd)


def _vec_whole_shift(e, name, vd, va, vb):
    """vsl/vsr (bit shift by vb.b[15]&7) and vslo/vsro (octet shift
    by vb.b[15]&15), Translator.swift b[] formulas."""
    e.load_vr(1, va)
    e.load_vr(2, vb)
    if name in ("vslo", "vsro"):
        _vec_pattern(e, 4)                               # clobbers x8
        e.emit(a64_umov(8, 2, "b", 15))
        e.emit(a64_ubfx(8, 8, 0, 4))                    # sh & 15
        e.emit(a64_dup_gpr(3, 8, "b"))
        base = 0x4E208400 if name == "vslo" else 0x6E208400
        e.emit(a64_neon3(base, "b", 3, 4, 3))         # idx = pat +/- sh
        # tbl gives 0 for index >= 16: exactly the zero fill.
        e.emit(a64_tbl(0, 1, 3, two_regs=False))
    elif name == "vsl":
        e.emit(a64_umov(8, 2, "b", 15))
        e.emit(a64_ubfx(8, 8, 0, 3))                    # sh & 7
        e.emit(a64_dup_gpr(3, 8, "b"))
        e.emit(a64_add_imm(9, 8, 8, sub=True))          # sh - 8
        e.emit(a64_dup_gpr(4, 9, "b"))
        e.emit(a64_movi_zero(5))
        e.emit(a64_ext(5, 1, 5, 1))                     # neighbour bytes
        e.emit(a64_neon3(0x6E204400, "b", 4, 5, 5))     # ushl neighbour
        e.emit(a64_neon3(0x6E204400, "b", 3, 1, 0))     # ushl va
        e.emit(a64_fp3(0x4EA01C00, 5, 0, 0))            # orr
    else:                                                # vsr
        e.emit(a64_umov(8, 2, "b", 15))
        e.emit(a64_ubfx(8, 8, 0, 3))
        e.emit(a64_reg(0xCB000000, 8, XZR, 9))          # -sh
        e.emit(a64_dup_gpr(3, 9, "b"))
        e.emit(a64_add_imm(9, XZR, 8))
        e.emit(a64_reg(0xCB000000, 8, 9, 9))            # 8 - sh
        e.emit(a64_dup_gpr(4, 9, "b"))
        e.emit(a64_movi_zero(5))
        e.emit(a64_ext(5, 5, 1, 15))                    # neighbour bytes
        e.emit(a64_neon3(0x6E204400, "b", 4, 5, 5))
        e.emit(a64_neon3(0x6E204400, "b", 3, 1, 0))
        e.emit(a64_fp3(0x4EA01C00, 5, 0, 0))
    e.store_vr(0, vd)


def _splat32(e, rd, value):
    """rd.4s = splat of a 32-bit constant (via GPR dup)."""
    e.materialize(8, value)
    e.emit(a64_dup_gpr(rd, 8, "s"))


def _vec_cmpbfp(e, vd, va, vb, dotted):
    """vcmpbfp/vcmpbfp128 bounds compare (Translator lane formula):
    m = NaN ? 0xC0000000 : (a < -b ? 0x80000000 : 0) |
    (a > b ? 0x40000000 : 0).  Compares run unflushed, like the
    other vector compares.  Dotted CR6 = all lanes m==0 ? 2 : 0,
    which is exactly cr6_from_v0 here (m is never all-ones)."""
    e.load_vr(1, va)
    e.load_vr(2, vb)
    e.emit(a64_fp2(0x6EA0F800, 2, 3))                    # fneg v3, v2
    e.emit(a64_fp3(0x6EA0E400, 2, 1, 4))                 # fcmgt a > b
    e.emit(a64_fp3(0x6EA0E400, 1, 3, 5))                 # fcmgt -b > a
    _splat32(e, 7, 0x40000000)
    e.emit(a64_fp3(0x4E201C00, 7, 4, 4))                 # and above bits
    _splat32(e, 7, 0x80000000)
    e.emit(a64_fp3(0x4E201C00, 7, 5, 5))                 # and below bits
    e.emit(a64_fp3(0x4EA01C00, 5, 4, 0))                 # orr -> v0
    e.emit(a64_fp3(0x4E20E400, 1, 1, 4))                 # fcmeq a == a
    e.emit(a64_fp3(0x4E20E400, 2, 2, 5))                 # fcmeq b == b
    e.emit(a64_fp3(0x4E201C00, 5, 4, 4))                 # valid (no NaN)
    _splat32(e, 7, 0xC0000000)
    e.emit(a64_fp3(0x4E601C00, 4, 7, 7))                 # bic: NaN bits
    e.emit(a64_fp3(0x4E201C00, 4, 0, 0))                 # and: valid m
    e.emit(a64_fp3(0x4EA01C00, 7, 0, 0))                 # orr
    e.store_vr(0, vd)
    if dotted:
        e.cr6_from_v0()


def _vec_rlimi128(e, vd, vb, rot, mask_bit):
    """vrlimi128: r = rotl32(vb lanes, rot); mask_bit ? vd = r :
    vd = (vd & 0xFFFF0000) | (r & 0xFFFF).  vd_old is captured in v1
    before the store, so vd == vb is safe."""
    e.load_vr(2, vb)
    if not mask_bit:
        e.load_vr(1, vd)
    if rot == 0:
        e.emit(a64_fp3(0x4EA01C00, 2, 2, 0))             # mov v0, v2
    else:
        e.emit(a64_shl_imm_s(0, 2, rot))
        e.emit(a64_ushr_imm_s(3, 2, 32 - rot))
        e.emit(a64_fp3(0x4EA01C00, 3, 0, 0))             # orr rotate
    if not mask_bit:
        _splat32(e, 4, 0xFFFF0000)
        e.emit(a64_fp3(0x4E201C00, 4, 1, 1))             # vd_old high
        _splat32(e, 4, 0x0000FFFF)
        e.emit(a64_fp3(0x4E201C00, 4, 0, 0))             # r low
        e.emit(a64_fp3(0x4EA01C00, 1, 0, 0))             # merge
    e.store_vr(0, vd)


def _half_to_float_lane(e, src_half, dst_lane):
    """v0.s[dst] = PPC_HALF_TO_FLOAT(v2.h[src]) exactly: exponent 0
    flushes mantissa (sign only), exponent 31 is a normal exponent.
    Clobbers x8-x11; source vector v2 is preserved."""
    e.emit(a64_umov(8, 2, "h", src_half))
    e.emit(a64_ubfx(9, 8, 10, 5))                        # exponent
    e.emit(a64_cmp_imm(9, 0))
    e.emit(a64_cset(10, COND_NE))                        # exp != 0
    e.emit(a64_reg(0xCB000000, 10, XZR, 10))             # mask -1 / 0
    e.emit(a64_add_imm(9, 9, 112))                       # exp + 112
    e.emit(a64_lsl_imm(9, 9, 23))
    e.emit(a64_ubfx(11, 8, 0, 10))                       # mantissa
    e.emit(a64_lsl_imm(11, 11, 13))
    e.emit(a64_reg(0xAA000000, 9, 11, 11))               # exp|mant
    e.emit(a64_reg(0x8A000000, 10, 11, 11))              # flush if exp0
    e.emit(a64_ubfx(9, 8, 15, 1))                        # sign
    e.emit(a64_lsl_imm(9, 9, 31))
    e.emit(a64_reg(0xAA000000, 9, 11, 8))                # bits in w8
    e.emit(a64_ins_gpr(0, dst_lane, 8, "s"))


def _shortn_to_float_lane(e, src_half, dst_lane):
    """v0.s[dst] = (int16)v2.h[src] / 32767.0f (float division).
    Scalar scratch s4/s5 so v0 (result) and v2 (source) survive."""
    e.emit(a64_umov(8, 2, "h", src_half))
    e.emit(0x93403C00 | 8 << 5 | 8)                      # sxth x8, w8
    e.emit(a64_fp2(0x1E220000, 8, 4))                    # scvtf s4, w8
    e.materialize(9, 0x46FFFE00)                         # 32767.0f bits
    e.emit(a64_fp2(0x1E270000, 9, 5))                    # fmov s5, w9
    e.emit(a64_fp3(0x1E201800, 5, 4, 4))                 # fdiv s4, s4, s5
    e.emit(a64_fp2(0x1E260000, 4, 8))                    # fmov w8, s4
    e.emit(a64_ins_gpr(0, dst_lane, 8, "s"))


def _vec_upkd3d128(e, vd, vb, type_):
    """vupkd3d128 types 0-6 (Translator.swift).  Source captured in
    v2 before building v0, so vd == vb is safe.  Caller validates
    type_ <= 6 before emitting (BRK invariant)."""
    e.load_vr(2, vb)
    e.emit(a64_movi_zero(0))
    if type_ in (3, 5):
        src = (6, 7) if type_ == 3 else (4, 5, 6, 7)
        for lane, half in enumerate(src):
            _half_to_float_lane(e, half, lane)
    elif type_ in (4, 6):
        src = (6, 7) if type_ == 4 else (4, 5, 6, 7)
        for lane, half in enumerate(src):
            _shortn_to_float_lane(e, half, lane)
    elif type_ == 0:
        # D3DCOLOR: w[i] = 0x40400000 | (b[12+i] << 15)
        for lane in range(4):
            e.emit(a64_umov(8, 2, "b", 12 + lane))
            e.emit(a64_lsl_imm(8, 8, 15))
            e.materialize(9, 0x40400000)
            e.emit(a64_reg(0xAA000000, 9, 8, 8, sf=0))
            e.emit(a64_ins_gpr(0, lane, 8, "s"))
    else:
        # UDEC3/DEC3N: fields of w[3] in the 3.0f mantissa.
        e.emit(a64_umov(10, 2, "s", 3))                  # w in x10
        for lane, (shift, width, place) in enumerate(
                ((22, 10, 13), (12, 10, 13), (2, 10, 13), (0, 2, 21))):
            e.emit(a64_ubfx(8, 10, shift, width))
            e.emit(a64_lsl_imm(8, 8, place))
            e.materialize(9, 0x40400000)
            e.emit(a64_reg(0xAA000000, 9, 8, 8, sf=0))
            e.emit(a64_ins_gpr(0, lane, 8, "s"))
    if type_ in (3, 4):
        e.materialize(8, 0x3F800000)                     # f[3] = 1.0f
        e.emit(a64_ins_gpr(0, 3, 8, "s"))                # f[2] stays 0
    e.store_vr(0, vd)


def _float_to_half_lane(e, src_lane, dst_half):
    """v1.h[dst] = PPC_FLOAT_TO_HALF(v2.f[src]) exactly: exp >= 31
    saturates to sign|0x7FFF, exp <= 0 flushes to sign, mantissa
    truncates.  Clobbers x8-x12; v1 (output) / v2 (source) survive."""
    e.emit(a64_umov(8, 2, "s", src_lane))                # float bits
    e.emit(a64_ubfx(12, 8, 31, 1))                       # sign bit...
    e.emit(a64_lsl_imm(12, 12, 15))                      # ...at bit15
    e.emit(a64_ubfx(9, 8, 23, 8))                        # exp field
    e.emit(a64_add_imm(9, 9, 112, sub=True))             # exp - 112
    e.emit(a64_ubfx(10, 8, 0, 23))                       # mantissa
    e.emit(a64_lsr_imm(10, 10, 13))
    e.emit(a64_lsl_imm(11, 9, 10))                       # normal cand.
    e.emit(a64_reg(0xAA000000, 10, 11, 11))
    e.emit(a64_reg(0xAA000000, 12, 11, 11))
    e.emit(a64_cmp_imm(9, 0))
    e.emit(a64_csel(11, 12, 11, COND_LE))                # exp<=0: sign
    e.materialize(10, 0x7FFF)
    e.emit(a64_reg(0xAA000000, 12, 10, 10))              # sign|0x7FFF
    e.emit(a64_cmp_imm(9, 31))
    e.emit(a64_csel(11, 10, 11, COND_GE))                # exp>=31: sat
    e.emit(a64_ins_gpr(1, dst_half, 11, "h"))


def _pack_float_lane(e, src_lane, scale_bits, bias_bits, lo, hi):
    """x8 = clamp(trunc(v2.f[src] * scale + bias), lo, hi), the
    PPC_PACK_D3D lane formula.  ARM fcvtzs saturates on overflow
    and maps NaN to 0 where the C cast is UB -- documented
    divergence, same as fctiw.  Scalar scratch s4-s6; clobbers
    x8-x11 (x12 accumulator is preserved)."""
    e.emit(a64_umov(8, 2, "s", src_lane))
    e.emit(a64_fp2(0x1E270000, 8, 4))                    # fmov s4, w8
    e.materialize(9, scale_bits)
    e.emit(a64_fp2(0x1E270000, 9, 5))                    # fmov s5, w9
    e.emit(a64_fp3(0x1E200800, 5, 4, 4))                 # fmul s4, s4, s5
    if bias_bits:
        e.materialize(9, bias_bits)
        e.emit(a64_fp2(0x1E270000, 9, 6))                # fmov s6, w9
        e.emit(a64_fp3(0x1E202800, 6, 4, 4))             # fadd s4, s4, s6
    e.emit(a64_fp2(0x1E380000, 4, 8))                    # fcvtzs w8, s4
    e.emit(0x93407C00 | 8 << 5 | 8)                      # sxtw x8, w8
    e.materialize(9, hi)
    e.emit(a64_cmp_reg(8, 9))
    e.emit(a64_csel(8, 9, 8, COND_GT))                   # min(x, hi)
    e.materialize(10, lo)
    e.emit(a64_cmp_reg(8, 10))
    e.emit(a64_csel(8, 10, 8, COND_LT))                  # max(x, lo)


def _vec_pkd3d128(e, vd, vb, type_, mask, shift):
    """vpkd3d128 / PPC_PACK_D3D exactly as Translator.swift: output
    starts zeroed (mask 0) or as vd_old (other masks); 64-bit types
    write low halfwords h[8-n..], 32-bit types write w[3-shift].
    vb (v2) and vd_old (v1) are captured before the store, so
    vd == vb is safe."""
    e.load_vr(2, vb)
    if mask == 0:
        e.emit(a64_movi_zero(1))
    else:
        e.load_vr(1, vd)
    if type_ in (3, 5):
        n = 2 if type_ == 3 else 4
        for i in range(n):
            _float_to_half_lane(e, i, 8 - n + i)
    elif type_ in (4, 6):
        n = 2 if type_ == 4 else 4
        for i in range(n):
            _pack_float_lane(e, i, 0x46FFFE00, 0, -32767, 32767)
            e.emit(a64_ins_gpr(1, 8 - n + i, 8, "h"))
    else:
        e.emit(a64_movz(12, 0))                          # packed word
        if type_ == 0:
            for i in range(4):
                _pack_float_lane(e, i, 0x437F0000, 0, 0, 255)
                if 24 - 8 * i:
                    e.emit(a64_lsl_imm(8, 8, 24 - 8 * i))
                e.emit(a64_reg(0xAA000000, 8, 12, 12, sf=0))
        else:
            # UDEC3 (1) / DEC3N (2 and the Translator else-branch 7)
            scale = 0x447FC000 if type_ == 1 else 0x43FF8000   # 1023/511
            bias = 0 if type_ == 1 else 0x43FF8000             # 0/511
            for i in range(3):
                _pack_float_lane(e, i, scale, bias, 0, 1023)
                e.emit(a64_lsl_imm(8, 8, 22 - 10 * i))
                e.emit(a64_reg(0xAA000000, 8, 12, 12, sf=0))
            _pack_float_lane(e, 3,
                             0x40400000 if type_ == 1 else 0x3F800000,
                             0 if type_ == 1 else 0x3F800000, 0, 3)
            e.emit(a64_reg(0xAA000000, 8, 12, 12, sf=0))
        e.emit(a64_ins_gpr(1, 3 - shift, 12, "s"))
    e.store_vr(1, vd)


def _compile_vmx(e, word, pc, op, rt, ra, rb):
    vd128 = rt | (((word >> 2) & 3) << 5)
    va128 = ra | (((word >> 10) & 1) << 6) | (((word >> 5) & 1) << 5)
    vb128 = rb | ((word & 3) << 5)

    if op == 4 and (word & 3) == 3:
        # VMX128 load/store.  Store XOs are the Translator.swift
        # corrected mapping (stvx128=0x1C, stvxl128=0x3C,
        # stvewx128=0x18); lift.py's old keys were wrong.  Unknown
        # XO falls through to the AltiVec decoder (VA forms such as
        # vperm have low bits 11).
        xo = (word >> 4) & 0x7F
        names = {0x00: "lvsl128", 0x04: "lvsr128", 0x08: "lvewx128",
                 0x0C: "lvx128", 0x2C: "lvxl128", 0x40: "lvlx128",
                 0x44: "lvrx128", 0x60: "lvlxl128", 0x64: "lvrxl128",
                 0x1C: "stvx128", 0x3C: "stvxl128", 0x18: "stvewx128",
                 0x50: "stvlx128", 0x54: "stvrx128",
                 0x70: "stvlxl128", 0x74: "stvrxl128"}
        if xo in names:
            return _vec_load_store(e, names[xo], vd128, ra, rb)
    if op in (5, 6):
        return _compile_vmx128(e, word, pc, op, ra, vd128, va128, vb128)
    if op == 4 and (word >> 4) & 1:
        # vsldoi128 (marker bit4; AltiVec forms below have bit4=0)
        shb = (word >> 6) & 15
        e.load_vr(1, va128)
        e.load_vr(2, vb128)
        e.emit(a64_ext(0, 1, 2, shb))
        e.store_vr(0, vd128)
        return None

    # --- standard AltiVec op4 ---
    xo = word & 0x7FF
    vd, va, vb = rt, ra, rb
    vc = (word >> 6) & 31
    va_form = word & 0x3F

    if xo in (10, 74, 1034, 1098):               # vaddfp/vsubfp/vmaxfp/vminfp
        name = {10: "vaddfp", 74: "vsubfp",
                1034: "vmaxfp", 1098: "vminfp"}[xo]
        _vec_bin(e, _VEC_FP3[name], vd, va, vb, flush=True)
        return None
    logic = {1028: "vand", 1156: "vor", 1220: "vxor",
             1092: "vandc", 1284: "vnor"}
    if xo in logic:
        if xo == 1284:                           # vnor = ~(va|vb)
            e.load_vr(1, va)
            e.load_vr(2, vb)
            e.emit(a64_fp3(0x4EA01C00, 2, 1, 0))       # orr
            e.emit(a64_fp2(0x6E205800, 0, 0))          # mvn
            e.store_vr(0, vd)
        else:
            _vec_bin(e, _VEC_LOGIC[logic[xo]], vd, va, vb)
        return None
    int_bin = {0: ("b", 0x4E208400), 64: ("h", 0x4E208400),
               128: ("w", 0x4E208400), 1024: ("b", 0x6E208400),
               1088: ("h", 0x6E208400), 1152: ("w", 0x6E208400)}
    if xo in int_bin:                            # vaddubm..vsubuwm (modulo)
        size, base = int_bin[xo]
        e.load_vr(1, va)
        e.load_vr(2, vb)
        e.emit(a64_neon3(base, size, 2, 1, 0))
        e.store_vr(0, vd)
        return None
    merge = {12: ("b", False), 268: ("b", True), 76: ("h", False),
             332: ("h", True), 140: ("w", False), 396: ("w", True)}
    if xo in merge:                              # vmrgh*/vmrgl* = zip1/zip2
        size, high = merge[xo]
        e.load_vr(1, va)
        e.load_vr(2, vb)
        base = 0x4E007800 if high else 0x4E003800
        e.emit(a64_neon3(base, size, 2, 1, 0))
        e.store_vr(0, vd)
        return None
    if xo in (652, 780, 844, 908, 524, 588):     # vsplt* element/immediate
        if xo in (652, 524, 588):
            size = {652: "w", 524: "b", 588: "h"}[xo]
            idx = va & {"w": 3, "b": 15, "h": 7}[size]
            e.load_vr(2, vb)
            e.emit(a64_dup_elem(0, 2, size, idx))
        else:
            size = {780: "b", 844: "h", 908: "w"}[xo]
            e.materialize(8, _sign(va, 5))
            e.emit(a64_dup_gpr(0, 8, size))
        e.store_vr(0, vd)
        return None
    conv = {778: "vcfux", 842: "vcfsx", 906: "vctuxs", 970: "vctsxs"}
    if xo in conv:
        _vec_convert(e, conv[xo], vd, vb, scale=va)
        return None
    unary = {522: "vrfin", 586: "vrfiz", 650: "vrfip", 714: "vrfim",
             266: "vrefp", 330: "vrsqrtefp",
             394: "vexptefp", 458: "vlogefp"}
    if xo in unary:
        if xo in (394, 458):                     # vexptefp/vlogefp
            _vec_exp_log(e, unary[xo], vd, vb)
        else:
            _vec_unary_fp(e, unary[xo], vd, vb)
        return None
    vc_xo = xo & ~0x400
    if vc_xo == 966:                             # vcmpbfp / vcmpbfp.
        _vec_cmpbfp(e, vd, va, vb, dotted=bool(xo & 0x400))
        return None
    cmp_word = {198: 0x4E20E400, 454: 0x6E20E400, 710: 0x6EA0E400,
                134: 0x6E208C00, 646: 0x6E203400, 902: 0x4E203400}
    if vc_xo in cmp_word:                        # FP + word compares
        size = "s" if vc_xo in (198, 454, 710) else "w"
        _vec_compare(e, cmp_word[vc_xo], size, vd, va, vb,
                     dotted=bool(xo & 0x400))
        return None
    cmp_bh = {6: ("b", 0x6E208C00), 70: ("h", 0x6E208C00),
              518: ("b", 0x6E203400), 582: ("h", 0x6E203400),
              774: ("b", 0x4E203400), 838: ("h", 0x4E203400)}
    if vc_xo in cmp_bh:                          # byte/half compares
        size, base = cmp_bh[vc_xo]
        _vec_compare(e, base, size, vd, va, vb, dotted=bool(xo & 0x400))
        return None
    if va_form in (42, 43, 44, 46, 47):          # VA form
        if va_form == 46:                        # vmaddfp va*vc+vb
            e.load_vr(0, vb)
            e.load_vr(1, va)
            e.load_vr(2, vc)
            e.fz_on()
            e.emit(a64_fp3(0x4E20CC00, 2, 1, 0))       # fmla
            e.fz_off()
        elif va_form == 47:                      # vnmsubfp vb-va*vc
            e.load_vr(0, vb)
            e.load_vr(1, va)
            e.load_vr(2, vc)
            e.fz_on()
            e.emit(a64_fp3(0x4EA0CC00, 2, 1, 0))       # fmls
            e.fz_off()
        elif va_form == 42:                      # vsel (mask vc)
            e.load_vr(0, vb)
            e.load_vr(1, va)
            e.load_vr(3, vc)
            e.emit(a64_fp3(0x6EA01C00, 3, 1, 0))       # bit
        elif va_form == 43:                      # vperm (index vc & 31)
            e.load_vr(1, va)
            e.load_vr(2, vb)
            e.load_vr(3, vc)
            e.emit(a64_movz(8, 31))
            e.emit(a64_dup_gpr(4, 8, "b"))
            e.emit(a64_fp3(0x4E201C00, 4, 3, 3))       # and index
            e.emit(a64_tbl(0, 1, 3, two_regs=True))
        else:                                    # vsldoi
            e.load_vr(1, va)
            e.load_vr(2, vb)
            e.emit(a64_ext(0, 1, 2, vc & 15))
        e.store_vr(0, vd)
        return None
    sat_names = {512: "vaddubs", 576: "vadduhs", 640: "vadduws",
                 768: "vaddsbs", 832: "vaddshs", 896: "vaddsws",
                 1536: "vsububs", 1600: "vsubuhs", 1664: "vsubuws",
                 1792: "vsubsbs", 1856: "vsubshs", 1920: "vsubsws",
                 2: "vmaxub", 66: "vmaxuh", 130: "vmaxuw",
                 514: "vmaxsb", 578: "vmaxsh", 642: "vmaxsw",
                 258: "vminub", 322: "vminuh", 386: "vminuw",
                 770: "vminsb", 834: "vminsh", 898: "vminsw",
                 1026: "vavgub", 1090: "vavguh", 1154: "vavguw",
                 1282: "vavgsb", 1346: "vavgsh", 1410: "vavgsw"}
    if xo in sat_names:
        base, size, is_sat = _VEC_SAT[sat_names[xo]]
        e.load_vr(1, va)
        e.load_vr(2, vb)
        if is_sat:
            e.qc_clear()
        e.emit(a64_neon3(base, size, 2, 1, 0))
        e.store_vr(0, vd)
        if is_sat:
            e.qc_to_vscr()
        return None
    pack_names = {14: "vpkuhum", 78: "vpkuwum", 142: "vpkuhus",
                  206: "vpkuwus", 270: "vpkshus", 334: "vpkswus",
                  398: "vpkshss", 462: "vpkswss"}
    if xo in pack_names:
        _vec_pack(e, pack_names[xo], vd, va, vb)
        return None
    if xo == 1540:                               # mfvscr: w[3] = vscr
        e.emit(a64_movi_zero(0))
        e.load_ctx32(8, CTX_VSCR)
        e.emit(a64_ins_gpr(0, 3, 8, "s"))
        e.store_vr(0, vd)
        return None
    if xo == 1604:                               # mtvscr
        e.load_vr(0, vb)
        e.emit(a64_umov(8, 0, "s", 3))
        e.store_ctx32(8, CTX_VSCR)
        return None
    if xo in (4, 68, 132):                       # vrlb/vrlh/vrlw
        _vec_rotate(e, vd, va, vb, {4: "b", 68: "h", 132: "w"}[xo])
        return None
    shift_names = {260: "vslb", 324: "vslh", 388: "vslw",
                   516: "vsrb", 580: "vsrh", 644: "vsrw",
                   772: "vsrab", 836: "vsrah", 900: "vsraw"}
    if xo in shift_names:
        _vec_elem_shift(e, shift_names[xo], vd, va, vb)
        return None
    if xo in (452, 708, 1036, 1100):             # vsl/vsr/vslo/vsro
        _vec_whole_shift(e, {452: "vsl", 708: "vsr",
                             1036: "vslo", 1100: "vsro"}[xo], vd, va, vb)
        return None
    unpack = {526: (0x0F08A400,), 654: (0x4F08A400,),
              590: (0x0F10A400,), 718: (0x4F10A400,)}
    if xo in unpack:                             # vupkh*/vupkl* (sxtl)
        e.load_vr(2, vb)
        e.emit(a64_fp2(unpack[xo][0], 2, 0))
        e.store_vr(0, vd)
        return None
    return f"vmx-xo{xo} not implemented"


def _compile_vmx128(e, word, pc, op, ra, vd, va, vb):
    code4 = (word >> 6) & 0xF
    marker = (word >> 4) & 1
    if op == 5 and marker == 1:
        names = {0: "vaddfp128", 1: "vsubfp128", 2: "vmulfp128",
                 3: "vmaddfp128", 4: "vmaddcfp128", 5: "vnmsubfp128",
                 6: "vmsum3fp128", 7: "vmsum4fp128", 8: "vand128",
                 9: "vandc128", 10: "vnor128", 11: "vor128",
                 12: "vxor128", 13: "vsel128", 14: "vslo128"}
        name = names.get(code4)
        if name is None:
            return f"vmx128-op5-code{code4} not implemented"
        if name == "vslo128":
            _vec_whole_shift(e, "vslo", vd, va, vb)
            return None
        if name in ("vaddfp128", "vsubfp128", "vmulfp128"):
            base = {"vaddfp128": 0x4E20D400, "vsubfp128": 0x4EA0D400,
                    "vmulfp128": 0x6E20DC00}[name]
            _vec_bin(e, base, vd, va, vb, flush=True)
        elif name in ("vmaddfp128", "vmaddcfp128", "vnmsubfp128"):
            # Dest doubles as addend: fmla/fmls vd, va, vb.
            e.load_vr(0, vd)
            e.load_vr(1, va)
            e.load_vr(2, vb)
            e.fz_on()
            base = 0x4EA0CC00 if name == "vnmsubfp128" else 0x4E20CC00
            e.emit(a64_fp3(base, 2, 1, 0))
            e.fz_off()
            e.store_vr(0, vd)
        elif name in ("vmsum3fp128", "vmsum4fp128"):
            n = 3 if name == "vmsum3fp128" else 4
            e.load_vr(1, va)
            e.load_vr(2, vb)
            e.fz_on()
            e.emit(a64_fp3(0x6E20DC00, 2, 1, 0))       # fmul products
            e.emit(a64_fp3(0x4EA01C00, 0, 0, 3))       # mov v3, v0
            for i in range(1, n):
                e.emit(a64_dup_elem(4, 3, "s", i))
                e.emit(a64_fp3(0x4E20D400, 4, 0, 0))   # fadd lane0 += p[i]
            e.emit(a64_dup_elem(0, 0, "s", 0))         # broadcast sum
            e.fz_off()
            e.store_vr(0, vd)
        elif name == "vsel128":
            # Dest doubles as select mask.
            e.load_vr(0, vb)
            e.load_vr(1, va)
            e.load_vr(3, vd)
            e.emit(a64_fp3(0x6EA01C00, 3, 1, 0))       # bit
            e.store_vr(0, vd)
        else:                                          # logic128
            logic = {"vand128": "vand", "vandc128": "vandc",
                     "vnor128": "vnor", "vor128": "vor",
                     "vxor128": "vxor"}[name]
            if name == "vnor128":
                e.load_vr(1, va)
                e.load_vr(2, vb)
                e.emit(a64_fp3(0x4EA01C00, 2, 1, 0))
                e.emit(a64_fp2(0x6E205800, 0, 0))      # mvn
                e.store_vr(0, vd)
            else:
                _vec_bin(e, _VEC_LOGIC[logic], vd, va, vb)
        return None
    if op == 5 and marker == 0:
        if not (word >> 9) & 1:                        # vperm128
            vc = (word >> 6) & 7
            e.load_vr(1, va)
            e.load_vr(2, vb)
            e.load_vr(3, vc)
            e.emit(a64_movz(8, 31))
            e.emit(a64_dup_gpr(4, 8, "b"))
            e.emit(a64_fp3(0x4E201C00, 4, 3, 3))
            e.emit(a64_tbl(0, 1, 3, two_regs=True))
            e.store_vr(0, vd)
            return None
        pack = {8: "vpkshss128", 9: "vpkshus128", 10: "vpkswss128",
                11: "vpkswus128", 12: "vpkuhum128", 13: "vpkuhus128",
                14: "vpkuwum128", 15: "vpkuwus128"}
        name = pack.get(code4)
        if name is None:
            return f"vmx128-op5-pack{code4} not implemented"
        _vec_pack(e, name, vd, va, vb)
        return None

    # --- op6 ---
    code7 = (word >> 4) & 0x7F
    unary = {0x6B: "vexptefp128", 0x6F: "vlogefp128", 0x63: "vrefp128",
             0x67: "vrsqrtefp128", 0x33: "vrfim128", 0x37: "vrfin128",
             0x3B: "vrfip128", 0x3F: "vrfiz128",
             0x38: "vupkhsb128", 0x3C: "vupklsb128"}
    if code7 in unary and ra == 0:
        name = unary[code7]
        if name in ("vexptefp128", "vlogefp128"):
            _vec_exp_log(e, name, vd, vb)
            return None
        if name in ("vupkhsb128", "vupklsb128"):
            e.load_vr(2, vb)
            base = 0x0F08A400 if name == "vupkhsb128" else 0x4F08A400
            e.emit(a64_fp2(base, 2, 0))                # sxtl/sxtl2 .8h
            e.store_vr(0, vd)
        else:
            _vec_unary_fp(e, name, vd, vb)
        return None
    conv = {0x23: "vcfpsxws128", 0x27: "vcfpuxws128",
            0x2B: "vcsxwfp128", 0x2F: "vcuxwfp128",
            0x77: "vspltisw128", 0x73: "vspltw128", 0x7F: "vupkd3d128"}
    if code7 in conv:
        name = conv[code7]
        if name == "vupkd3d128":
            if ra > 6:
                return f"vupkd3d128-type{ra} not implemented"
            _vec_upkd3d128(e, vd, vb, ra)
            return None
        if name == "vspltisw128":
            e.materialize(8, _sign(ra, 5))
            e.emit(a64_dup_gpr(0, 8, "s"))
            e.store_vr(0, vd)
        elif name == "vspltw128":
            e.load_vr(2, vb)
            e.emit(a64_dup_elem(0, 2, "s", ra & 3))
            e.store_vr(0, vd)
        else:
            _vec_convert(e, name, vd, vb, scale=ra)
        return None
    if code7 in (114, 122, 118, 126):
        # vrlimi128: guard before the marker0 compare/merge decode,
        # which would otherwise misdecode it as vmrghw128 etc.
        _vec_rlimi128(e, vd, vb, ra & 31, (code7 >> 3) & 1)
        return None
    if marker == 0:
        cmp_code = (word >> 7) & 7
        cmp_names = {0: "vcmpeqfp128", 1: "vcmpgefp128",
                     2: "vcmpgtfp128", 3: "vcmpbfp128",
                     4: "vcmpequw128"}
        if cmp_code in cmp_names:
            name = cmp_names[cmp_code]
            if name == "vcmpbfp128":
                _vec_cmpbfp(e, vd, va, vb,
                            dotted=bool((word >> 6) & 1))
                return None
            base = {"vcmpeqfp128": 0x4E20E400, "vcmpgefp128": 0x6E20E400,
                    "vcmpgtfp128": 0x6EA0E400,
                    "vcmpequw128": 0x6E208C00}[name]
            size = "w" if name == "vcmpequw128" else "s"
            _vec_compare(e, base, size, vd, va, vb,
                         dotted=bool((word >> 6) & 1))
            return None
        names0 = {10: "vmaxfp128", 11: "vminfp128",
                  12: "vmrghw128", 13: "vmrglw128"}
        name = names0.get(code4)
        if name in ("vmaxfp128", "vminfp128"):
            base = 0x4E20F400 if name == "vmaxfp128" else 0x4EA0F400
            _vec_bin(e, base, vd, va, vb, flush=True)
            return None
        if name in ("vmrghw128", "vmrglw128"):
            e.load_vr(1, va)
            e.load_vr(2, vb)
            base = 0x4E007800 if name == "vmrglw128" else 0x4E003800
            e.emit(a64_neon3(base, "w", 2, 1, 0))      # zip1/zip2 .4s
            e.store_vr(0, vd)
            return None
        return f"vmx128-op6-code{code7} not implemented"
    # op6 marker=1: vpermwi128 / vpkd3d128 / shifts
    if ((word >> 10) & 1) == 0 and (word >> 9) & 1 \
            and ((word >> 5) & 1) == 0:
        perm = (((word >> 6) & 7) << 5) | ra
        lanes = [(perm >> (2 * (3 - i))) & 3 for i in range(4)]
        e.load_vr(2, vb)
        e.emit(a64_movi_zero(0))
        for i in range(4):
            e.emit(a64_ins_elem(0, i, 2, lanes[i], "s"))
        e.store_vr(0, vd)
        return None
    if code4 in (12, 13) and ((word >> 5) & 1) == 0:
        # vpkd3d128: type = ra>>2, mask = ra&3, shift = code4&1.
        _vec_pkd3d128(e, vd, vb, ra >> 2, ra & 3, code4 & 1)
        return None
    shift_names = {3: "vslw128", 5: "vsraw128", 7: "vsrw128",
                   15: "vsro128", 14: "vrlw128"}
    name = shift_names.get(code4)
    if name == "vsro128":
        _vec_whole_shift(e, "vsro", vd, va, vb)
        return None
    if name == "vrlw128":
        _vec_rotate(e, vd, va, vb, "w")
        return None
    if name in ("vslw128", "vsrw128", "vsraw128"):
        _vec_elem_shift(e, name[:-3], vd, va, vb)      # vslw/vsrw/vsraw
        return None
    if code4 in (10, 11):
        # No op6 shift form with code4 10/11 (those are
        # vmaxfp128/vminfp128 in marker=0): embedded data word,
        # padding-counted, BRK if executed (Translator.swift;
        # Deadpool shift10:1 + shift11:1 = the vmx128:2 log line,
        # which Arm64Backend.swift names generically "vmx128").
        # Only this fallthrough is data: code4 10/11 words
        # matching vcsxwfp128/vcuxwfp128, vexptefp128/
        # vlogefp128 (ra == 0) or vpermwi128 were already
        # decoded above, exactly as in Translator's ordering.
        e.data_trap(pc, word)
        return "padding"
    return f"vmx128-op6-shift{code4} not implemented"


# --- rld* (op30) ----------------------------------------------------------------

def _compile_rld(e, word, pc, rt, ra, rb):
    """64-bit rotate-and-mask, Translator decodeRld mask formulas.
    Rc records CR0 from the full 64-bit result (not low32)."""
    rc = word & 1
    xo_md = (word >> 3) & 7
    xo_mds = (word >> 2) & 0xF
    if xo_md <= 3 and xo_mds not in (8, 9):
        sh = rb | (((word >> 1) & 1) << 5)
        mb = ((word >> 6) & 31) | (((word >> 2) & 1) << 5)
        if xo_md == 0:                                   # rldicl
            mask = (1 << (64 - mb)) - 1 if mb else (1 << 64) - 1
            name = "rldicl"
        elif xo_md == 1:                                 # rldicr (mb = me)
            mask = ((1 << (mb + 1)) - 1) << (63 - mb) if mb < 63 \
                else (1 << 64) - 1
            name = "rldicr"
        else:                                            # rldic / rldimi
            me = 63 - sh
            mask = ((1 << (me - mb + 1)) - 1) << (63 - me) \
                if me >= mb else 0
            name = "rldic" if xo_md == 2 else "rldimi"
        e.load_gpr(9, rt)
        e.emit(a64_ror_imm(8, 9, (64 - sh) % 64))
    elif xo_mds in (8, 9):
        mb = ((word >> 6) & 31) | (((word >> 1) & 1) << 5)
        name = "rldcl" if xo_mds == 8 else "rldcr"
        if xo_mds == 8:
            mask = (1 << (64 - mb)) - 1 if mb else (1 << 64) - 1
        else:
            mask = ((1 << (mb + 1)) - 1) << (63 - mb) if mb < 63 \
                else (1 << 64) - 1
        e.load_gpr(9, rt)
        e.load_gpr(10, rb)
        e.emit(a64_ubfx(10, 10, 0, 6))                   # count & 63
        e.emit(a64_reg(0xCB000000, 10, XZR, 10))         # neg: rotl via rorv
        e.emit(a64_reg(0x9AC02C00, 10, 9, 8))            # rorv x8, x9, x10
    else:
        # Invalid rld form (xo_md/xo_mds combo hardware does not
        # define): embedded data word, padding-counted, BRK if
        # executed (Translator.swift; Deadpool rld:10).
        e.data_trap(pc, word)
        return "padding"
    e.materialize(10, mask)
    e.emit(a64_reg(0x8A000000, 10, 8, 8))                # and x8, x8, x10
    if name == "rldimi":
        e.load_gpr(11, ra)
        e.emit(a64_reg(0x8A200000, 10, 11, 11))          # bic x11, x11, x10
        e.emit(a64_reg(0xAA000000, 8, 11, 8))            # orr x8, x11, x8
    e.store_gpr(8, ra)
    if rc:
        e.emit(a64_cmp_imm(8, 0))                        # 64-bit vs 0
        e.cr_from_flags(0, signed=True)
    return None


def _compile_word(e: _Emitter, word: int, pc: int, lookahead=()):
    """Translate one guest word. Returns None / 'padding' / reason.

    'padding' covers zero words (NOP) and embedded data words
    (nonzero op0, invalid rld, VMX128 op6 shift code4 10/11),
    which emit a BRK trap here/in the sub-decoder and are counted
    with padding, never unsupported -- Translator.swift's model.
    """
    op = word >> 26
    rt = (word >> 21) & 31
    ra = (word >> 16) & 31
    rb = (word >> 11) & 31
    si = _sign(word & 0xFFFF, 16)
    ui = word & 0xFFFF

    if word == 0:
        e.emit(A64_NOP)
        return "padding"
    # XEX import thunk: record 0x01, second data word, mtctr
    # r11, bctr. Route thunk address to HLE (Arm64Backend.swift).
    if (word >> 24 == 1 and len(lookahead) >= 3
            and lookahead[1] == 0x7D6903A6
            and lookahead[2] == 0x4E800420):
        e.materialize(2, pc & 0xFFFFFFFF)
        e.call_args()
        e.emit_all(EPILOGUE)
        e.b_reloc("_ppc_call_indirect")
        return None
    if op == 0:
        # Nonzero op0 is not an instruction: embedded data in
        # .pdata ranges, padding-counted, BRK if executed
        # (Translator.swift / Arm64Backend.swift).
        e.data_trap(pc, word)
        return "padding"
    if word == 0x60000000:                               # nop (ori 0,0,0)
        e.emit(A64_NOP)
        return None

    # --- immediate arithmetic / logic ---
    if op in (14, 15):                                   # addi / addis
        imm = si if op == 14 else si << 16
        if ra == 0:
            e.materialize(8, imm)
        elif 0 <= imm <= 0xFFF:
            e.load_gpr(9, ra)
            e.emit(a64_add_imm(8, 9, imm))
        elif -0xFFF <= imm < 0:
            e.load_gpr(9, ra)
            e.emit(a64_add_imm(8, 9, -imm, sub=True))
        else:
            e.load_gpr(9, ra)
            e.materialize(10, imm)
            e.emit(a64_reg(0x8B000000, 10, 9, 8))
        e.store_gpr(8, rt)
        return None
    if op in (12, 13, 8):                                # addic/addic./subfic
        e.load_gpr(9, ra)
        if op == 8:
            # subfic: ~rA + sext(SI) + 1; fold the +1 into the immediate
            # (carry-out of the total is unchanged).
            e.emit(a64_reg(0xAA200000, 9, XZR, 9))       # mvn x9, x9
            e.materialize(10, si + 1)
        else:
            e.materialize(10, si)
        e.emit(a64_reg(0xAB000000, 10, 9, 8))            # adds x8, x9, x10
        e.ca_from_flags()
        e.store_gpr(8, rt)
        if op == 13:
            e.cr0_from_x8()
        return None
    if op == 7:                                          # mulli
        e.load_gpr(9, ra)
        e.materialize(10, si)
        e.emit(a64_reg(0x9B007C00, 10, 9, 8))            # mul x8, x9, x10
        e.store_gpr(8, rt)
        return None
    if op in (24, 25, 26, 27, 28, 29):                   # ori..andis.
        imm = ui << 16 if op in (25, 27, 29) else ui
        base = {24: 0xAA000000, 25: 0xAA000000, 26: 0xCA000000,
                27: 0xCA000000, 28: 0x8A000000, 29: 0x8A000000}[op]
        e.load_gpr(9, rt)                                # source is rS (=rt)
        e.materialize(10, imm)
        e.emit(a64_reg(base, 10, 9, 8))
        e.store_gpr(8, ra)                               # dest is rA
        if op in (28, 29):                               # andi./andis. record
            e.cr0_from_x8()
        return None
    if op in (10, 11):                                   # cmpli / cmpi
        bf = (word >> 23) & 7
        is64 = (word >> 21) & 1
        e.load_gpr(9, ra)
        e.materialize(10, ui if op == 10 else si)
        e.emit(a64_cmp_reg(9, 10, sf=is64))
        e.cr_from_flags(bf, signed=(op == 11))
        return None

    # --- D-form loads/stores ---
    if op in _D_LOAD_STORE:
        size, is_load, update, sext = _D_LOAD_STORE[op]
        if update and ra == 0:
            return "update-form load/store with RA=0 is invalid"
        _ea_dform(e, ra, si)
        if is_load:
            _do_load(e, rt, size, sext, False, update, ra)
        else:
            _do_store(e, rt, size, False, update, ra)
        return None

    # --- DS-form ld/ldu/lwa, std/stdu ---
    if op in (58, 62):
        xo = word & 3
        disp = _sign(word & 0xFFFC, 16)
        table = {(58, 0): ("ld", 8, True, False, False),
                 (58, 1): ("ldu", 8, True, True, False),
                 (58, 2): ("lwa", 4, True, False, True),
                 (62, 0): ("std", 8, False, False, False),
                 (62, 1): ("stdu", 8, False, True, False)}
        entry = table.get((op, xo))
        if entry is None:
            return "DS-form variant not implemented"
        _name, size, is_load, update, sext = entry
        if update and ra == 0:
            return "update-form load/store with RA=0 is invalid"
        _ea_dform(e, ra, disp)
        if is_load:
            _do_load(e, rt, size, sext, False, update, ra)
        else:
            _do_store(e, rt, size, False, update, ra)
        return None

    # --- rotate ---
    if op in (20, 21, 23):                               # rlwimi/rlwinm/rlwnm
        mb = (word >> 6) & 31
        me = (word >> 1) & 31
        rc = word & 1
        if mb <= me:
            mask = (0xFFFFFFFF >> mb) & (0xFFFFFFFF << (31 - me)) & 0xFFFFFFFF
        else:
            mask = ((0xFFFFFFFF >> mb) | (0xFFFFFFFF << (31 - me))) & 0xFFFFFFFF
        e.load_gpr(9, rt)
        if op == 23:                                     # rlwnm: rotate by rB
            e.load_gpr(10, rb)
            e.emit(a64_ubfx(10, 10, 0, 5))               # count & 31
            e.emit(a64_reg(0xCB000000, 10, XZR, 10))     # neg: rotl via rorv
            e.emit(a64_reg(0x9AC02C00, 10, 9, 8, sf=0))  # rorv w8, w9, w10
        else:
            sh = rb
            e.emit(a64_ror_imm(8, 9, (32 - sh) % 32, sf=0))
        e.materialize(10, mask)
        if op == 20:                                     # rlwimi: insert
            e.load_gpr(11, ra)
            e.emit(a64_reg(0x8A200000, 10, 11, 11, sf=0))  # bic w11, w11, w10
            e.emit(a64_reg(0x8A000000, 10, 8, 8, sf=0))    # and w8, w8, w10
            e.emit(a64_reg(0xAA000000, 8, 11, 8, sf=0))    # orr w8, w11, w8
        else:
            e.emit(a64_reg(0x8A000000, 10, 8, 8, sf=0))    # and w8, w8, w10
        e.store_gpr(8, ra)
        if rc:
            e.cr0_from_x8()
        return None

    # --- branches ---
    if op == 18:                                         # b / bl (+aa)
        li = _sign(word & 0x03FFFFFC, 26)
        aa = (word >> 1) & 1
        lk = word & 1
        target = (li & 0xFFFFFFFF) if aa else (pc + li) & 0xFFFFFFFF
        intra = target in e.pc_map
        if lk:
            # Non-entry targets inside any emitted function resolve
            # to its global interior wrapper (write_macho_object).
            e.set_lr(pc)
            e.call_args()
            e.bl_reloc(f"_sub_{target:08x}", target)
        elif intra:
            e.branch_patch("b", target)
        else:                                            # tail call
            e.call_args()
            e.emit_all(EPILOGUE)
            e.b_reloc(f"_sub_{target:08x}", target)
        return None
    if op == 16:                                         # bc / bcl (+aa)
        bo, bi = rt, ra
        bd = _sign(word & 0xFFFC, 16)
        aa = (word >> 1) & 1
        lk = word & 1
        target = (bd & 0xFFFFFFFF) if aa else (pc + bd) & 0xFFFFFFFF
        intra = target in e.pc_map
        e.eval_bo(bo, bi)
        if lk:                                           # conditional call
            skip = e.skip_if_x8_zero()
            e.set_lr(pc)
            e.call_args()
            e.bl_reloc(f"_sub_{target:08x}", target)
            e.patch_skip(skip)
        elif intra:
            e.emit(a64_cmp_imm(8, 0))
            e.branch_patch(("cond", COND_NE), target)
        else:                                            # conditional tail
            skip = e.skip_if_x8_zero()
            e.call_args()
            e.emit_all(EPILOGUE)
            e.b_reloc(f"_sub_{target:08x}", target)
            e.patch_skip(skip)
        return None
    if op == 19:
        xo = (word >> 1) & 0x3FF
        bo, bi = rt, ra
        lk = word & 1
        if xo == 16:                                     # bclr / blr / blrl
            e.eval_bo(bo, bi)
            skip = e.skip_if_x8_zero()
            if lk:
                e.load_ctx64(2, CTX_LR)
                e.emit(a64_ubfx(2, 2, 0, 32))            # target = (u32)lr
                e.set_lr(pc)
                e.call_args()
                e.bl_reloc("_ppc_call_indirect")
            else:
                e.emit_all(EPILOGUE)
                e.emit(A64_RET)
            e.patch_skip(skip)
            return None
        if xo == 528:                                    # bcctr / bctr / bctrl
            e.eval_bo(bo, bi)
            skip = e.skip_if_x8_zero()
            e.load_ctx64(2, CTX_CTR)
            e.emit(a64_ubfx(2, 2, 0, 32))                # target = (u32)ctr
            if lk:
                e.set_lr(pc)
            e.call_args()
            e.bl_reloc("_ppc_call_indirect")
            if not lk:
                e.emit_all(EPILOGUE)
                e.emit(A64_RET)
            e.patch_skip(skip)
            return None
        if xo == 150:                                    # isync
            e.emit(A64_NOP)                              # host barrier nop
            return None
        cr_ops = {257: "crand", 129: "crandc", 289: "creqv",
                  225: "crnand", 33: "crnor", 449: "cror",
                  417: "crorc", 193: "crxor"}
        if xo in cr_ops:
            # bt = rt, a = CR bit 31-ra, b = CR bit 31-rb (Translator).
            name = cr_ops[xo]
            e.load_ctx32(9, CTX_CR)
            e.emit(a64_ubfx(10, 9, 31 - ra, 1))
            e.emit(a64_ubfx(11, 9, 31 - rb, 1))
            base = {"crand": 0x8A000000, "crandc": 0x8A200000,
                    "creqv": 0xCA000000, "crnand": 0x8A000000,
                    "crnor": 0xAA000000, "cror": 0xAA000000,
                    "crorc": 0xAA200000, "crxor": 0xCA000000}[name]
            e.emit(a64_reg(base, 11, 10, 12))
            if name in ("creqv", "crnand", "crnor"):
                e.emit(a64_reg(0xAA200000, 12, XZR, 12))  # mvn x12
            e.materialize(13, (~(1 << (31 - rt))) & 0xFFFFFFFF)
            e.emit(a64_reg(0x8A000000, 13, 9, 9, sf=0))   # clear bt
            e.emit(a64_ubfx(12, 12, 0, 1))
            if rt != 31:
                e.emit(a64_lsl_imm(12, 12, 31 - rt))
            e.emit(a64_reg(0xAA000000, 12, 9, 9, sf=0))   # set bt
            e.store_ctx32(9, CTX_CR)
            return None
        if xo == 0:                                      # mcrf
            bf = (word >> 23) & 7
            bfa = (word >> 18) & 7
            e.load_ctx32(11, CTX_CR)
            e.emit(a64_ubfx(11, 11, 28 - bfa * 4, 4))
            e.insert_cr_field(bf)                        # bits in x11
            return None
        return f"op19-xo{xo} not implemented"

    # --- traps: twi / tdi / sc (runtime _ppc_trap, log-and-continue) ---
    if op in (2, 3):
        # TO bits (Translator): 16 signed <, 8 signed >, 4 eq -- all
        # vs sign-extended SI, lhs int32 (twi) / int64 (tdi); 2/1
        # unsigned </> of the full 64-bit r[ra] vs zero-extended SI.
        to = rt
        if to == 0:
            e.emit(A64_NOP)                              # never traps
            return None
        e.emit(a64_movz(8, 0))                           # any fired?
        e.load_gpr(9, ra)
        conds = [(16, COND_LT, si, op == 3),
                 (8, COND_GT, si, op == 3),
                 (4, COND_EQ, si, op == 3),
                 (2, COND_CC, ui, False),
                 (1, COND_HI, ui, False)]
        for bit, cond, rhs, is32 in conds:
            if not to & bit:
                continue
            e.materialize(10, rhs)
            e.emit(a64_cmp_reg(9, 10, sf=0 if is32 else 1))
            e.emit(a64_cset(11, cond))
            e.emit(a64_reg(0xAA000000, 11, 8, 8))        # orr x8
        skip = e.skip_if_x8_zero()
        e.trap_call(pc, word)
        e.patch_skip(skip)
        return None
    if op == 17:                                         # sc
        e.trap_call(pc, word)
        return None

    # --- lmw / stmw: r[rt..31] BE32 at EA + offset, unrolled ---
    if op in (46, 47):
        # EA from ra+si with ra==0 meaning literal si (Translator
        # ea()); captured in x15, each access wraps at 32 bits.
        _ea_dform(e, ra, si)
        for reg in range(rt, 32):
            off = (reg - rt) * 4
            if off:
                e.emit(a64_add_imm(13, 15, off))
                e.emit(a64_ubfx(13, 13, 0, 32))
                e.emit(a64_reg(0x8B000000, 13, BASE_REG, 13))
            else:
                e.emit(a64_mov_reg(13, 14))              # host EA
            if op == 46:
                e.emit(a64_ldr_reg(8, 13, XZR, 4))
                e.emit(0x5AC00800 | 8 << 5 | 8)          # rev w8, w8
                e.store_gpr(8, reg)
            else:
                e.load_gpr(8, reg)
                e.emit(0x5AC00800 | 8 << 5 | 8)          # rev w8, w8
                e.emit(a64_str_reg(8, 13, XZR, 4))
        return None

    # --- FP loads/stores (D-form) ---
    if op in _FP_D_FORM:
        name = _FP_D_FORM[op]
        update = op in (49, 51, 53, 55)
        if update and ra == 0:
            return f"{name} with RA=0 is invalid"
        _ea_dform(e, ra, si)
        _fp_load_store(e, name, rt, update, ra)
        return None

    # --- scalar FPU arithmetic ---
    if op in (59, 63):
        return _compile_fp(e, word, op, rt, ra, rb)

    # --- VMX128 / AltiVec ---
    if op in (4, 5, 6):
        return _compile_vmx(e, word, pc, op, rt, ra, rb)

    # --- 64-bit rotate-and-mask ---
    if op == 30:
        return _compile_rld(e, word, pc, rt, ra, rb)

    if op == 31:
        return _compile_op31(e, word, pc, rt, ra, rb)

    # --- everything else is honestly unsupported ---
    return f"op{op} not implemented"


def _branch_target(word: int, pc: int):
    """(guest target, lk) of an op18/op16 direct branch, else None."""
    op = word >> 26
    if op == 18:
        li = _sign(word & 0x03FFFFFC, 26)
        target = (li & 0xFFFFFFFF) if (word >> 1) & 1 \
            else (pc + li) & 0xFFFFFFFF
    elif op == 16:
        bd = _sign(word & 0xFFFC, 16)
        target = (bd & 0xFFFFFFFF) if (word >> 1) & 1 \
            else (pc + bd) & 0xFFFFFFFF
    else:
        return None
    return target, bool(word & 1)


def _reloc_targets(functions: dict, known: set) -> set:
    """Unique direct-branch targets that become relocations.

    Mirrors branchAction semantics in the Swift backend: ``lk``
    branches always relocate; a non-``lk`` branch is a local label
    only when its target lies inside its own function range
    ``[address, end]`` and is not a known entry, otherwise it is a
    tail relocation.  Function starts / known entries are dropped
    here: they are already defined, so they need no wrapper.
    """
    targets = set()
    for pc in sorted(functions):
        words = functions[pc]
        end = pc + 4 * len(words)
        for i, word in enumerate(words):
            branch = _branch_target(word & 0xFFFFFFFF,
                                    (pc + 4 * i) & 0xFFFFFFFF)
            if branch is None:
                continue
            target, lk = branch
            if not lk and pc <= target <= end and target not in known:
                continue                    # local label, no reloc
            if target not in known:
                targets.add(target)
    return targets


def _global_interior_wrappers(functions: dict, known: set) -> dict:
    """Assign each interior reloc target to its containing function.

    Two-pass global assignment (the fix for cross-function interior
    targets staying undefined ``_sub_*``): pre-scan every function's
    direct-branch reloc targets (``_reloc_targets``), then claim each
    target that lies inside an emitted range ``[address, end]``
    (``target == end`` is the epilogue wrapper) for exactly one
    containing function, which gains the ``x2`` dispatch entry and
    the defined ``_sub_<target>`` wrapper.  Targets outside every
    range are unassigned and stay external (HLE thunks / unresolved
    stubs).  Overlapping containers: smallest range wins, then the
    lowest address -- deterministic regardless of dict order.  A
    container is only eligible when the target is instruction
    aligned inside it (``(target - address) % 4 == 0``), so the
    dispatch label always exists; in practice branch targets and
    function starts are both 4-aligned.

    Returns ``{guest_pc: [interior targets, sorted]}`` for every
    function.  Cost is O((functions + targets) log targets): ranges
    are visited smallest-first and each target is claimed once via a
    disjoint-set "next unclaimed" index per alignment class, so
    Deadpool scale (55k functions, ~430k branch sites) never does an
    O(n^2) containing-function search.
    """
    assigned = {pc: [] for pc in functions}
    targets = _reloc_targets(functions, known)
    if not targets or not functions:
        return assigned
    # Sorted candidate targets split by alignment class: a function
    # can only claim targets with target % 4 == address % 4.
    by_class = [[], [], [], []]
    for target in targets:
        by_class[target & 3].append(target)
    for candidates in by_class:
        candidates.sort()
    # parent[c][i] = next possibly-unclaimed index >= i in class c
    # (index len(candidates) is the exhausted sentinel).
    parent = [list(range(len(candidates) + 1))
              for candidates in by_class]

    def find(cls, idx):
        root = idx
        while parent[cls][root] != root:
            root = parent[cls][root]
        while parent[cls][idx] != root:     # path compression
            parent[cls][idx], idx = root, parent[cls][idx]
        return root

    ranges = sorted(
        ((4 * len(functions[pc]), pc) for pc in functions))
    for size, pc in ranges:                 # smallest, then lowest
        candidates = by_class[pc & 3]
        if not candidates:
            continue
        cls = pc & 3
        end = pc + size
        idx = find(cls, bisect.bisect_left(candidates, pc))
        while idx < len(candidates) and candidates[idx] <= end:
            assigned[pc].append(candidates[idx])
            parent[cls][idx] = idx + 1      # claimed; skip next time
            idx = find(cls, idx)
    for interior in assigned.values():
        interior.sort()
    return assigned


def compile_function(words, pc: int, known_entries=None,
                     interior_targets=None) -> CompileResult:
    """Translate one guest function to AArch64 machine code.

    ``words`` are big-endian-decoded PPC instruction words at guest
    address ``pc``.  ``known_entries`` is the set of guest addresses that
    exist as ``_sub_XXXXXXXX`` symbols elsewhere (e.g. self-recursion
    or another function's start inside this range); calls to any other
    address still emit a ``BL`` relocation against ``_sub_XXXXXXXX``
    for the linker/runtime to resolve.

    Interior targets get an entry wrapper: the body dispatches on
    ``x2`` right after the prologue (default fallthrough is the
    function start), and one wrapper per interior target is appended
    after the epilogue+ret -- ``mov x2, target`` then a ``B``
    relocation to ``_sub_<pc>`` -- defined as ``_sub_<target>`` in
    ``result.extra_symbols``.  No guest code is duplicated.

    ``interior_targets`` is the global assignment for this function
    from ``_global_interior_wrappers`` (targets inside
    ``[pc, pc + 4*len]``, not ``pc`` itself, not a known entry,
    possibly branched to only from other functions).  When omitted,
    only this function's own ``bl``/``bcl`` interior targets are
    wrapped (single-function use); ``write_macho_object`` always
    passes the global assignment.
    """
    words = [w & 0xFFFFFFFF for w in words]
    known = set(known_entries or ())
    end = (pc + 4 * len(words)) & 0xFFFFFFFF
    if interior_targets is None:
        interior = sorted({
            target for i, word in enumerate(words)
            if (branch := _branch_target(
                word, (pc + 4 * i) & 0xFFFFFFFF)) is not None
            for target, lk in (branch,)
            if lk and pc <= target <= end and target != pc
            and target not in known and (target - pc) % 4 == 0
        })
    else:
        interior = sorted({
            target for target in interior_targets
            if pc <= target <= pc + 4 * len(words) and target != pc
            and target not in known and (target - pc) % 4 == 0
        })
    # Pass 1: emit with placeholders.  Sequence lengths depend only on the
    # word itself, so guest-pc -> host-offset is exact after one pass;
    # pass 2 (Emitter.finish) patches intra-function branch offsets.
    # Pre-seed every guest pc so forward intra-function branches are
    # recognised as intra before their host offset is known.
    pc_map: dict[int, int] = {(pc + 4 * i) & 0xFFFFFFFF: None
                              for i in range(len(words) + 1)}
    emitter = _Emitter(pc_map, known)
    emitter.emit_all(PROLOGUE)
    # Interior-entry jump table (beta-99): x2 may be ANY aligned
    # pc in [pc, end] -- computed/runtime-built function pointers
    # (base+0x1c alternate entries) are invisible to static
    # candidate discovery, so dispatch must not depend on the
    # pre-registered interior set.  Out-of-range/unaligned x2
    # falls through to the function start (stale-x2 safety).
    # Table (after epilogue): one s32 host offset per guest
    # instruction, relative to the table base; the guest byte
    # offset x8 indexes it directly ((x8/4)*4 == x8).
    adr_index = None
    start_patches = []
    if words:
        emitter.materialize(8, pc)
        emitter.emit(a64_reg(0xCB000000, 8, 2, 8))      # sub x8, x2, x8
        emitter.materialize(9, 4 * len(words))
        emitter.emit(a64_cmp_reg(8, 9))                  # cmp x8, size
        start_patches.append(emitter.emit(A64_NOP))      # b.hi start
        emitter.emit(0xF240051F)                         # tst x8, #3
        start_patches.append(emitter.emit(A64_NOP))      # b.ne start
        adr_index = emitter.emit(A64_NOP)                # adr x9, table
        emitter.emit(0xB868692A)                         # ldr w10, [x9, x8]
        emitter.emit(0x8B2AC12A)                         # add x10, x9, w10, sxtw
        emitter.emit(0xD61F0140)                         # br x10
        for idx, cond in zip(start_patches, (COND_HI, COND_NE)):
            emitter.words[idx] = a64_b_cond(
                cond, emitter.offset - 4 * idx)
    result = CompileResult(code=b"", instructions=len(words), pc=pc)
    for i, word in enumerate(words):
        guest_pc = (pc + 4 * i) & 0xFFFFFFFF
        pc_map[guest_pc] = emitter.offset
        status = _compile_word(emitter, word, guest_pc,
                               words[i + 1:i + 4])
        if status is None:
            result.supported += 1
        elif status == "padding":
            result.padding += 1
        else:
            # Invariant: _compile_word decides unsupported before
            # emitting anything, so the BRK is the whole translation.
            result.unsupported.append((guest_pc, word, status))
            emitter.emit(a64_brk())
    pc_map[end] = emitter.offset
    emitter.emit_all(EPILOGUE)
    emitter.emit(A64_RET)
    if adr_index is not None:
        table_off = emitter.offset
        delta = table_off - 4 * adr_index
        emitter.words[adr_index] = (
            0x10000000 | (delta & 3) << 29
            | ((delta >> 2) & 0x7FFFF) << 5 | 9)         # adr x9, table
        for i in range(len(words) + 1):
            entry = pc_map[(pc + 4 * i) & 0xFFFFFFFF] - table_off
            emitter.emit(entry & 0xFFFFFFFF)
    # Body range for the linker's dispatch reserved field, so the
    # runtime can route an exact-match miss inside [pc, end] here
    # with x2 = target (see ax360rt_call_indirect).
    result.extra_symbols.append(
        (f"_subend_{pc:08x}_{end:08x}", 0))
    for target in interior:
        result.extra_symbols.append(
            (f"_sub_{target:08x}", emitter.offset))
        emitter.emit(a64_movz(2, target & 0xFFFF))
        if target >> 16:
            emitter.emit(a64_movk(2, target >> 16, hw=1))
        # No target arg: x2 already holds the interior entry, and
        # must not be overwritten with pc before dispatch.
        emitter.b_reloc(f"_sub_{pc:08x}")
    result.code = emitter.finish()
    result.relocations = list(emitter.relocations)
    return result


# --- Mach-O relocatable object writer -----------------------------------------
# MH_OBJECT, arm64.  Layout: header, load commands, __text, relocations,
# symbol table, string table.  All branch relocations are
# ARM64_RELOC_BRANCH26 (type 2), pcrel=1, length=2 (4 bytes), extern=1.

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_OBJECT = 1
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_BUILD_VERSION = 0x32
PLATFORM_IOS = 2
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400
ARM64_RELOC_BRANCH26 = 2
N_UNDF, N_SECT, N_EXT = 0x0, 0xE, 0x1


def _pad16(name: bytes) -> bytes:
    return name[:16].ljust(16, b"\x00")


def write_macho_object(functions: dict, known_entries=None):
    """Build a Mach-O object from ``{guest_pc: [words]}``.

    Returns ``(object_bytes, stats)``.  Each function becomes a defined
    external symbol ``_sub_XXXXXXXX``, as does each interior-entry
    wrapper (``CompileResult.extra_symbols``).  Wrappers are assigned
    globally (``_global_interior_wrappers``): a direct-branch reloc
    target inside any emitted function -- including a call or tail
    branch from a *different* function into this one's interior --
    resolves to a defined wrapper here instead of staying undefined.
    Relocation targets outside every emitted range (including
    ``_ppc_call_indirect`` and ``_ppc_trap``) become undefined
    external symbols for the guest runtime/HLE to provide.
    """
    known = set(known_entries or ()) | set(functions)
    interior = _global_interior_wrappers(functions, known)
    compiled = {}
    for guest_pc in sorted(functions):
        compiled[guest_pc] = compile_function(
            functions[guest_pc], guest_pc, known,
            interior_targets=interior[guest_pc])

    code = bytearray()
    offsets = {}
    for guest_pc in sorted(compiled):
        offsets[guest_pc] = len(code)
        code += compiled[guest_pc].code

    defined = [(f"_sub_{guest_pc:08x}", offsets[guest_pc])
               for guest_pc in sorted(compiled)]
    defined_names = {name for name, _ in defined}
    for guest_pc in sorted(compiled):
        for name, wrapper_off in compiled[guest_pc].extra_symbols:
            if name in defined_names:
                continue        # wrapper target is also a function
            defined.append((name, offsets[guest_pc] + wrapper_off))
            defined_names.add(name)
    reloc_syms = []
    for guest_pc in sorted(compiled):
        for _off, sym in compiled[guest_pc].relocations:
            if sym not in defined_names and sym not in reloc_syms:
                reloc_syms.append(sym)
    undefined = sorted(reloc_syms)
    symbols = ([(name, N_SECT | N_EXT, 1, value) for name, value in defined]
               + [(name, N_UNDF | N_EXT, 0, 0) for name in undefined])
    sym_index = {name: i for i, (name, *_rest) in enumerate(symbols)}

    relocations = []
    for guest_pc in sorted(compiled):
        for off, sym in compiled[guest_pc].relocations:
            r_address = offsets[guest_pc] + off
            r_info = (sym_index[sym]
                      | 1 << 24                       # r_pcrel
                      | 2 << 25                       # r_length (4 bytes)
                      | 1 << 27                       # r_extern
                      | ARM64_RELOC_BRANCH26 << 28)   # r_type
            relocations.append((r_address, r_info))

    # String table.
    strtab = bytearray(b"\x00")
    strx = {}
    for name, *_rest in symbols:
        strx[name] = len(strtab)
        strtab += name.encode() + b"\x00"

    ncmds = 4
    sizeofcmds = 152 + 24 + 24 + 80
    text_off = 32 + sizeofcmds
    reloc_off = text_off + len(code)
    sym_off = reloc_off + 8 * len(relocations)
    str_off = sym_off + 16 * len(symbols)

    out = bytearray()
    out += struct.pack("<IiiIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0,
                       MH_OBJECT, ncmds, sizeofcmds, 0, 0)
    # LC_SEGMENT_64 with one section (__TEXT,__text).  In MH_OBJECT the
    # segment name is empty and the section carries __TEXT (as clang emits).
    out += struct.pack("<II", LC_SEGMENT_64, 152)
    out += _pad16(b"")
    out += struct.pack("<QQQQIIII", 0, len(code), text_off, len(code),
                       7, 7, 1, 0)                    # maxprot/initprot rwx
    out += _pad16(b"__text") + _pad16(b"__TEXT")
    out += struct.pack("<QQIIIIIIII", 0, len(code), text_off, 2,
                       reloc_off if relocations else 0, len(relocations),
                       S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                       0, 0, 0)
    # LC_BUILD_VERSION: iOS 17.0
    out += struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_IOS,
                       17 << 16, 17 << 16, 0)
    # LC_SYMTAB
    out += struct.pack("<IIIIII", LC_SYMTAB, 24, sym_off, len(symbols),
                       str_off, len(strtab))
    # LC_DYSYMTAB
    out += struct.pack(
        "<II" + "I" * 18, LC_DYSYMTAB, 80,
        0, 0,                       # ilocalsym, nlocalsym
        0, len(defined),            # iextdefsym, nextdefsym
        len(defined), len(undefined),  # iundefsym, nundefsym
        0, 0, 0, 0, 0, 0,           # toc / module tab / extrefsym
        0, 0,                       # indirectsymoff, nindirectsyms
        0, 0, 0, 0)                 # extrel / locrel
    assert len(out) == text_off
    out += code
    for r_address, r_info in relocations:
        out += struct.pack("<iI", r_address, r_info)
    for name, n_type, n_sect, n_value in symbols:
        out += struct.pack("<IBBHQ", strx[name], n_type,
                           n_sect, 0, n_value)
    out += strtab

    # Link proof (docs/LINK.md): resolve every BRANCH26 against
    # the defined set, measure the worst internal branch delta
    # against the +/-128MiB BL/B range, and name what is still
    # external (runtime hooks + undefined _sub_* targets that
    # HLE thunks / unresolved stubs must provide). This is a
    # measurement gate for the GuestCode.dylib link, not a link.
    defined_offsets = dict(defined)
    resolved = 0
    max_delta = 0
    out_of_range = 0
    hook_relocs = 0
    for guest_pc in sorted(compiled):
        for off, sym in compiled[guest_pc].relocations:
            if sym in ("_ppc_call_indirect", "_ppc_trap"):
                hook_relocs += 1
            elif sym in defined_offsets:
                resolved += 1
                delta = defined_offsets[sym] - (offsets[guest_pc] + off)
                max_delta = max(max_delta, abs(delta))
                if not -(1 << 27) <= delta <= (1 << 27) - 4:
                    out_of_range += 1
    link_proof = {
        "relocations": len(relocations),
        "resolved_internal": resolved,
        "runtime_hook_relocations": hook_relocs,
        "external_sub_symbols": sum(
            1 for name in undefined if name.startswith("_sub_")),
        "undefined_symbols": undefined,
        "text_bytes": len(code),
        "max_branch_delta": max_delta,
        "branch_range_limit": 1 << 27,
        "out_of_range_relocations": out_of_range,
        "linked": False,
    }

    stats = {
        "link_proof": link_proof,
        "functions": len(compiled),
        "instructions": sum(r.instructions for r in compiled.values()),
        "supported": sum(r.supported for r in compiled.values()),
        "unsupported": sum(len(r.unsupported) for r in compiled.values()),
        "padding": sum(r.padding for r in compiled.values()),
        "relocations": len(relocations),
        "defined_symbols": [name for name, _ in defined],
        "undefined_symbols": undefined,
        "code_size": len(code),
        "object_size": len(out),
        "complete": all(r.complete for r in compiled.values()),
    }
    return bytes(out), stats
