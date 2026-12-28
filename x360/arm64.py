"""Direct PPC -> AArch64 machine-code backend (integer-core v1).

This is the no-clang path for AppleX360: instead of lifting PPC to C and
hoping a compiler exists on iOS, guest functions are translated straight
to AArch64 instruction words and wrapped in a Mach-O relocatable object
(``MH_OBJECT``, arm64) that a linker can combine with the guest runtime.

Honesty contract (same as the rest of AppleX360): only the integer core
listed in ``docs/ARM64-BACKEND.md`` is implemented.  Anything else --
FPU, VMX128, most SPRs, OE overflow recording, reservations, ... -- is
counted in ``unsupported`` and emitted as a ``BRK`` trap.  Nothing is
silently approximated into a fake "complete" build; the Compile stage
stays orange until a title reports zero unsupported instructions *and*
the runtime/HLE is linked into the guest.

ABI (identical to the C translator in ``x360/lift.py``)::

    void sub_XXXXXXXX(PPCContext *ctx /* x0 */, uint8_t *base /* x1 */)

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
CTX_SR = 2592        # sr[8] x uint64
CTX_MSR = 2656
CTX_RES_ADDR = 2664
CTX_RES_VAL = 2672
CTX_RES_VALID = 2680

XER_CA_BIT = 29
XER_SO_BIT = 31

BRK_IMM = 0x360      # trap marker for unsupported guest instructions

# Scratch / pinned registers.
CTX_REG = 19
BASE_REG = 20
XZR = 31

# AArch64 condition codes.
COND_EQ, COND_NE, COND_CS, COND_CC = 0, 1, 2, 3
COND_HI, COND_LS, COND_LT, COND_GT = 8, 9, 11, 12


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
    padding: int = 0           # zero words skipped as padding
    pc: int = 0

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

    # -- control flow helpers --
    def set_lr(self, pc):
        self.materialize(8, (pc + 4) & 0xFFFFFFFF)
        self.store_ctx64(8, CTX_LR)

    def call_args(self):
        self.emit(a64_mov_reg(0, CTX_REG))
        self.emit(a64_mov_reg(1, BASE_REG))

    def bl_reloc(self, symbol):
        idx = self.emit(0x94000000)                      # bl <reloc>
        self.relocations.append((4 * idx, symbol))

    def b_reloc(self, symbol):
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
# Each returns None when supported, "padding" for a zero word, or a reason
# string when unsupported (caller emits BRK and records it).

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

# op31 XO (10-bit, as in lift.py) -> mnemonic for the supported integer core.
_OP31 = {
    266: "add", 40: "subf", 28: "and", 444: "or", 316: "xor",
    476: "nand", 124: "nor", 284: "eqv", 412: "orc", 60: "andc",
    104: "neg", 24: "slw", 536: "srw", 792: "sraw", 824: "srawi",
    954: "extsb", 922: "extsh", 986: "extsw", 26: "cntlzw",
    235: "mullw", 75: "mulhw", 11: "mulhwu", 491: "divw", 459: "divwu",
    233: "mulld", 489: "divd", 457: "divdu",
    0: "cmp", 32: "cmpl",
    23: "lwzx", 87: "lbzx", 279: "lhzx", 343: "lhax",
    151: "stwx", 215: "stbx", 407: "sthx",
    534: "lwbrx", 790: "lhbrx", 662: "stwbrx", 918: "sthbrx",
    19: "mfcr", 339: "mfspr", 467: "mtspr",
}
# XO forms whose OE variant (xo + 512) records overflow: unsupported in v1.
_OE_FORMS = {"add", "subf", "neg", "mullw", "mulld",
             "divw", "divwu", "divd", "divdu"}
_RC_FORMS = {"add", "subf", "and", "or", "xor", "nand", "nor", "eqv",
             "orc", "andc", "neg", "slw", "srw", "sraw", "srawi",
             "extsb", "extsh", "extsw", "cntlzw",
             "mullw", "mulhw", "mulhwu", "divw", "divwu",
             "mulld", "divd", "divdu"}


def _compile_op31(e, word, pc, rt, ra, rb):
    xo = (word >> 1) & 0x3FF
    rc = word & 1
    name = _OP31.get(xo)
    if name is None:
        base = _OP31.get(xo - 512)
        if base in _OE_FORMS:
            return f"{base} with OE (overflow recording) not implemented"
        return f"op31 xo={xo} not in integer-core v1"
    if rc and name not in _RC_FORMS:
        return f"{name} with Rc/reserved bit set not implemented"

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
    elif name == "mfcr":
        e.load_ctx32(8, CTX_CR)
        e.store_gpr(8, rt)
    elif name in ("mfspr", "mtspr"):
        spr = (((word >> 11) & 31) << 5) | ((word >> 16) & 31)
        offset = {8: CTX_LR, 9: CTX_CTR}.get(spr)
        if offset is None:
            return f"{name} spr={spr} not in integer-core v1 (only lr/ctr)"
        if name == "mfspr":
            e.load_ctx64(8, offset)
            e.store_gpr(8, rt)
        else:
            e.load_gpr(8, rt)
            e.store_ctx64(8, offset)
    return None


def _compile_word(e: _Emitter, word: int, pc: int):
    """Translate one guest word. Returns None / 'padding' / reason."""
    op = word >> 26
    rt = (word >> 21) & 31
    ra = (word >> 16) & 31
    rb = (word >> 11) & 31
    si = _sign(word & 0xFFFF, 16)
    ui = word & 0xFFFF

    if word == 0:
        e.emit(A64_NOP)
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
            return "DS-form variant not in integer-core v1"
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
            if intra and target not in e.known_entries:
                return ("intra-function bl to non-entry target "
                        "not supported (no host frame to return to)")
            e.set_lr(pc)
            e.call_args()
            e.bl_reloc(f"_sub_{target:08x}")
        elif intra:
            e.branch_patch("b", target)
        else:                                            # tail call
            e.call_args()
            e.emit_all(EPILOGUE)
            e.b_reloc(f"_sub_{target:08x}")
        return None
    if op == 16:                                         # bc / bcl (+aa)
        bo, bi = rt, ra
        bd = _sign(word & 0xFFFC, 16)
        aa = (word >> 1) & 1
        lk = word & 1
        target = (bd & 0xFFFFFFFF) if aa else (pc + bd) & 0xFFFFFFFF
        intra = target in e.pc_map
        if lk and intra and target not in e.known_entries:
            return ("intra-function conditional call to non-entry target "
                    "not supported")
        e.eval_bo(bo, bi)
        if lk:                                           # conditional call
            skip = e.skip_if_x8_zero()
            e.set_lr(pc)
            e.call_args()
            e.bl_reloc(f"_sub_{target:08x}")
            e.patch_skip(skip)
        elif intra:
            e.emit(a64_cmp_imm(8, 0))
            e.branch_patch(("cond", COND_NE), target)
        else:                                            # conditional tail
            skip = e.skip_if_x8_zero()
            e.call_args()
            e.emit_all(EPILOGUE)
            e.b_reloc(f"_sub_{target:08x}")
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
        return f"op19 xo={xo} not in integer-core v1"

    if op == 31:
        return _compile_op31(e, word, pc, rt, ra, rb)

    # --- everything else is honestly unsupported in v1 ---
    if op in (48, 49, 50, 51, 52, 53, 54, 55, 59, 63):
        return "FPU instruction not implemented in integer-core v1"
    if op in (4, 5, 6):
        return "VMX128/AltiVec instruction not implemented in integer-core v1"
    if op == 17:
        return "sc (syscall) not implemented; HLE dispatch is runtime work"
    if op == 30:
        return "rld* (64-bit rotate) not in integer-core v1"
    return f"primary opcode {op} not in integer-core v1"


def compile_function(words, pc: int, known_entries=None) -> CompileResult:
    """Translate one guest function to AArch64 machine code.

    ``words`` are big-endian-decoded PPC instruction words at guest
    address ``pc``.  ``known_entries`` is the set of guest addresses that
    exist as ``_sub_XXXXXXXX`` symbols elsewhere (used to allow a call
    whose target lies inside this word range, e.g. self-recursion);
    calls to any other address still emit a ``BL`` relocation against
    ``_sub_XXXXXXXX`` for the linker/runtime to resolve.
    """
    words = [w & 0xFFFFFFFF for w in words]
    known = set(known_entries or ())
    # Pass 1: emit with placeholders.  Sequence lengths depend only on the
    # word itself, so guest-pc -> host-offset is exact after one pass;
    # pass 2 (Emitter.finish) patches intra-function branch offsets.
    # Pre-seed every guest pc so forward intra-function branches are
    # recognised as intra before their host offset is known.
    pc_map: dict[int, int] = {(pc + 4 * i) & 0xFFFFFFFF: None
                              for i in range(len(words) + 1)}
    emitter = _Emitter(pc_map, known)
    emitter.emit_all(PROLOGUE)
    result = CompileResult(code=b"", instructions=len(words), pc=pc)
    for i, word in enumerate(words):
        guest_pc = (pc + 4 * i) & 0xFFFFFFFF
        pc_map[guest_pc] = emitter.offset
        status = _compile_word(emitter, word, guest_pc)
        if status is None:
            result.supported += 1
        elif status == "padding":
            result.padding += 1
        else:
            # Invariant: _compile_word decides unsupported before
            # emitting anything, so the BRK is the whole translation.
            result.unsupported.append((guest_pc, word, status))
            emitter.emit(a64_brk())
    pc_map[(pc + 4 * len(words)) & 0xFFFFFFFF] = emitter.offset
    emitter.emit_all(EPILOGUE)
    emitter.emit(A64_RET)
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
    external symbol ``_sub_XXXXXXXX``; relocation targets that are not
    defined here (including ``_ppc_call_indirect``) become undefined
    external symbols for the guest runtime/HLE to provide.
    """
    known = set(known_entries or ()) | set(functions)
    compiled = {}
    for guest_pc in sorted(functions):
        compiled[guest_pc] = compile_function(
            functions[guest_pc], guest_pc, known)

    code = bytearray()
    offsets = {}
    for guest_pc in sorted(compiled):
        offsets[guest_pc] = len(code)
        code += compiled[guest_pc].code

    defined = [(f"_sub_{guest_pc:08x}", offsets[guest_pc])
               for guest_pc in sorted(compiled)]
    defined_names = {name for name, _ in defined}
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

    stats = {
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
