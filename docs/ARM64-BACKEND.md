# Direct PPC → AArch64 backend (`x360/arm64.py`)

## Why

The PPC→C translator (`x360/lift.py`) needs a C compiler to finish the
job, and iOS has no clang. That is why the Compile stage is orange.
This backend skips C entirely: guest PPC words are translated directly
to AArch64 machine code and wrapped in a Mach-O relocatable object
(`MH_OBJECT`, arm64) that can be linked with the guest runtime.

It is **integer-core v1 only**. It does not make any title playable by
itself, and it must never be reported as a complete compile. The
Compile stage stays orange until a title reports **zero unsupported
instructions** *and* the runtime/HLE is linked into the guest.

## API

```python
from x360.arm64 import compile_function, write_macho_object

result = compile_function(words, pc, known_entries={...})
# result.code          AArch64 machine code (bytes)
# result.relocations   [(byte_offset, symbol)]  BL/B sites to patch
# result.unsupported   [(pc, word, reason)]     counted, BRK-trapped
# result.instructions  total guest words
# result.supported     translated words
# result.padding       zero words skipped
# result.complete      True only if unsupported is empty

obj_bytes, stats = write_macho_object({guest_pc: words, ...})
```

`known_entries` lists guest addresses that exist as `_sub_XXXXXXXX`
symbols elsewhere. It only matters for a call whose target lies inside
the word range being compiled (e.g. self-recursion): without it that
call is unsupported, because there is no host frame at an intra-function
label to return to. Calls to any other address always emit a `BL`
relocation against `_sub_XXXXXXXX`. `write_macho_object` automatically
treats every function it is given as a known entry.

## ABI

Identical to the C translator:

```c
void sub_XXXXXXXX(PPCContext *ctx /* x0 */, uint8_t *base /* x1 */);
```

- Prologue: `stp x29,x30,[sp,#-32]!; mov x29,sp; stp x19,x20,[sp,#16];
  mov x19,x0; mov x20,x1`. Epilogue restores `x19/x20`, pops the frame,
  `ret`.
- `x19 = ctx`, `x20 = base` for the whole function (callee-saved, so
  they survive calls). `x8`–`x17` are scratch.
- Guest registers are **memory-resident** in `PPCContext`; every guest
  instruction loads operands from the context and stores results back.
  No register allocation, no optimisation — literal translation.
- `PPCContext` offsets (Swift preamble): `r[i]=i*8`, `f=256`, `vr=512`,
  `lr=2560`, `ctr=2568`, `cr=2576`, `xer=2580`, `fpscr=2584`,
  `vscr=2588`, `sr=2592`, `msr=2656`, `res_addr=2664`, `res_val=2672`,
  `res_valid=2680`.

## Semantics

Deliberately mirrors `x360/lift.py`, including its conventions:

- Rc recording compares the **low 32 bits** of the result, signed,
  against 0 into CR0. CR field writes copy SO from XER.
- `addic`/`addic.`/`subfic` set XER CA (bit 29) from the carry-out of
  the 64-bit add of the sign-extended immediate (`subfic` folds its
  `+1` into the immediate; carry-out of the total is unchanged).
- Effective addresses are truncated to 32 bits; guest memory is
  big-endian (`rev`/`rev16` on load/store), except the byte-reversed
  `lwbrx/lhbrx/stwbrx/sthbrx` forms which are little-endian.
- Update forms write the EA back after the access (EA wins if the
  load target is also RA).
- `bc` BO semantics: BO&16 ignores CR, BO&8 is the expected CR bit
  (bit `31-BI`), BO&4 skips the CTR decrement, BO&2 branches when CTR
  becomes 0 (otherwise when non-zero). The CTR decrement is
  unconditional when BO&4 is clear.
- Divide by zero yields 0 (AArch64 behaviour, matching lift.py's guard).

## Supported (v1)

- `nop`, zero-word padding (counted separately)
- `addi/addis`, `addic/addic./subfic`, `mulli`
- `ori/oris/xori/xoris/andi./andis.` (andi forms record CR0)
- `cmpi/cmpli` (L bit), `cmp/cmpl`
- `b/bl` (+AA), `bc/bcl` (+AA), `bclr/blr/blrl`, `bcctr/bctr/bctrl`
  - intra-function branches are patched directly
  - external `bl`/conditional call: guest LR = pc+4, `BL` relocation
  - external `b`/conditional branch: tail call (args, epilogue, `B`
    relocation)
  - indirect (`bctr/bctrl/blrl`): target in `x2`, `BL` relocation
    against `_ppc_call_indirect`
- op31: `add/subf/and/or/xor/nand/nor/eqv/andc/orc/neg`, `mr`/`not`
  aliases, `slw/srw/sraw/srawi`, `extsb/extsh/extsw`, `cntlzw`,
  `mullw/mulhw/mulhwu/divw/divwu/mulld/divd/divdu`, `mfcr`,
  `mflr/mtlr/mfctr/mtctr` — Rc recording where the form has it
- D-form `lwz/lwzu/lbz/lbzu/lhz/lhzu/lha/lhau/stw/stwu/stb/stbu/sth/sthu`
- DS-form `ld/ldu/lwa/std/stdu`
- Indexed `lwzx/lbzx/lhzx/lhax/stwx/stbx/sthx` and byte-reversed
  `lwbrx/lhbrx/stwbrx/sthbrx`
- `rlwinm/rlwimi/rlwnm`

## Unsupported — counted + `BRK #0x360` trap, never faked

- **FPU** (op 48–55, 59, 63) — no scalar FP, no FPSCR/CR1 recording
- **VMX128/AltiVec** (op 4, 5, 6) — the bulk of real Xenon code
- OE overflow-recording forms (`addo`, `mullwo`, …) — XER OV/SO not
  modelled
- Carry arithmetic (`addc/adde/subfc/subfe/addze/…`), 64-bit rotates
  (`rld*`), `sld/srd/srad/sradi`, `cntlzd`, `mulhd/mulhdu`
- Indexed update forms (`lwzux`, …), `ldx/stdx/lwax`, reservations
  (`lwarx/stwcx.` …), cache ops (`dcbz`, `sync`, …), CR logical ops,
  `mtcrf`, `isync`, `tw/twi`, `sc`
- SPRs other than LR/CTR (including XER, VRSAVE)
- Intra-function calls to non-entry targets (see `known_entries`)
- **HLE / runtime**: `_ppc_call_indirect`, import thunks, XAM/kernel
  services, GPU/D3D, audio — none of that is in this backend. The
  object only *references* `_ppc_call_indirect` and `_sub_*` symbols;
  something else must provide them.
- **Entry wrappers**: no `_main`/guest-shell entry, no context setup,
  no memory mapping. Linking this object into the guest app and
  calling the entry `sub_*` is separate work.

## Mach-O object

`write_macho_object` emits `MH_OBJECT` arm64 with:

- `LC_SEGMENT_64` with one section `__TEXT,__text`
  (`S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS`;
  segment name empty, as clang emits for objects)
- `LC_BUILD_VERSION` iOS 17.0
- `LC_SYMTAB` / `LC_DYSYMTAB`: defined external `_sub_XXXXXXXX`
  symbols first, then undefined relocation targets
- Relocations: `ARM64_RELOC_BRANCH26` (type 2), `pcrel=1`,
  `length=2`, `extern=1` for every `BL`/`B` site

Tests parse the object back and, when clang + lld are present, link it
with a stub runtime (`ppc_call_indirect` + `main` referencing a `sub_*`)
for `arm64-apple-ios17.0` as a link proof. There is no execution test:
the code only runs on Apple silicon.

## Next steps

1. Swift mirror of this backend in the app (separate work), so Compile
   can run on-device with no clang.
2. Coverage report per title (supported / unsupported by reason) so the
   orange Compile stage shows exactly what blocks it.
3. FPU (scalar double/single via AArch64 FP regs, FPSCR/CR1), then
   VMX128 (NEON) — in that order; VMX128 is the long pole.
4. Carry arithmetic + OE, reservations, `rld*`, indexed update forms.
5. Link the object into the guest shell with the HLE/runtime and an
   entry wrapper; only then can Compile go green, and only for titles
   with zero unsupported instructions.
