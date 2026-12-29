# Direct PPC → AArch64 backend (`x360/arm64.py`)

## Why

The PPC→C translator (`x360/lift.py`) needs a C compiler to finish the
job, and iOS has no clang. That is why the Compile stage is orange.
This backend skips C entirely: guest PPC words are translated directly
to AArch64 machine code and wrapped in a Mach-O relocatable object
(`MH_OBJECT`, arm64) that can be linked with the guest runtime.

It is **v3: integer core + scalar FPU + VMX128/AltiVec + the beta-77
top-unsupported categories + the beta-78 last-23 categories**
(Swift mirror in `Arm64Backend.swift`, same scope). It does not make any title playable by itself, and it
must never be reported as a complete compile. The Compile stage stays
orange (and packages stay `playable: false`) until a title reports
**zero unsupported instructions** *and* the runtime/HLE is linked
into the guest.

Deadpool beta-77 (v2) was 3,919,229/3,925,394 native (99%),
6,165 unsupported. The top categories — `bl-intra` 3436,
`op31-xo178` (mtsr) 585, `twi` 556, `stwcx` 278, `mfmsr` 259,
`lwarx` 239, `vcmpbfp128` 238, `vpkd3d128` 164, `vrlimi128` 124,
`vupkd3d128` 89, `tdi` 71, `op31-xo214` (stdcx) 47 — sum to 6,086
of the 6,165, and v3 implements every one of them. The exact v3
percentage is whatever the next on-device log reports — not claimed
here (the remaining 79 "other" plus any still-unsupported
sub-variants, e.g. `vupkd3d128` types above 6, will still count).

Deadpool beta-78 then reported the last 23 unsupported:
`rld` 10, `op31-xo827` 4, `vexptefp128` 4, `vlogefp128` 3,
`vmx128` 2. All five categories are now handled (below), so the
*expected* next on-device log is zero unsupported from these
categories — supported +11 (`vexptefp128`/`vlogefp128` 7 +
`sradi` xo827 4), padding +12 (invalid `rld` 10 + VMX128 shift
10/11 2), instruction total unchanged. That is an expectation
from the beta-78 counts, not a measured result: the exact
native % is whatever the next log reports.

Deadpool beta-79 then reported 3,925,382/3,925,382 native
(100%), 0 unsupported, `arm64.o` 121,894,686 bytes — but the link
proof exposed the next gap: 430,436 relocations, only 34,828
resolved internal, 82,025 external `_sub_*` symbols, 42,729
runtime-hook relocations, text 114,252,136 bytes, max branch
delta 114,051,080, 0 out of range. Root cause: interior-entry
wrappers were only generated for `lk` targets inside the *same*
function, while most direct branch targets are interior entry
points of *other* `.pdata` functions (55,584 functions, 88,773
entry points), so they stayed undefined. The global two-pass
wrapper assignment below is the fix: every direct-branch reloc
target inside any emitted function range gets a defined wrapper
in its containing function. Expected next log (not claimed —
exact Deadpool numbers only come from that log): resolved
internal up by the relocations to those targets plus one wrapper
relocation per new wrapper, external `_sub_*` down to
imports/unresolved stubs only (targets outside every emitted
range), relocations and text bytes up by the wrapper/dispatch
code, native % and unsupported unchanged. Compile stays orange
and the manifest stays `complete: false` / `playable: false`:
defined wrappers are not a linked, booting guest.

## API

```python
from x360.arm64 import compile_function, write_macho_object

result = compile_function(words, pc, known_entries={...})
# result.code          AArch64 machine code (bytes)
# result.relocations   [(byte_offset, symbol)]  BL/B sites to patch
# result.unsupported   [(pc, word, reason)]     counted, BRK-trapped
# result.instructions  total guest words
# result.supported     translated words
# result.padding       zero + embedded-data words (BRK-trapped)
# result.complete      True only if unsupported is empty
# result.extra_symbols [(symbol, byte_offset)]  interior-entry wrappers

obj_bytes, stats = write_macho_object({guest_pc: words, ...})
```

`known_entries` lists guest addresses that exist as `_sub_XXXXXXXX`
symbols elsewhere. A call to a known entry is a plain `BL`
relocation to that symbol and is never re-wrapped, even if it lies
inside an emitted function. `compile_function` alone wraps only its
own interior `bl`/`bcl` targets; `write_macho_object` automatically
treats every function it is given as a known entry and passes each
function its **global** wrapper assignment (below), so a call or
tail branch from one function into another function's interior
resolves to a defined wrapper in the containing function. Calls to
addresses outside every emitted range still emit a `BL` relocation
against an undefined `_sub_XXXXXXXX` for HLE thunks / unresolved
stubs to provide.

## ABI

Identical to the C translator, plus the entry selector in `x2`:

```c
void sub_XXXXXXXX(PPCContext *ctx /* x0 */, uint8_t *base /* x1 */,
                  uint32_t entry /* x2 */);
void ppc_call_indirect(PPCContext *ctx, uint8_t *base, uint32_t target);
void ppc_trap(PPCContext *ctx, uint8_t *base, uint32_t pc, uint32_t word);
```

- Prologue: `stp x29,x30,[sp,#-32]!; mov x29,sp; stp x19,x20,[sp,#16];
  mov x19,x0; mov x20,x1`. Epilogue restores `x19/x20`, pops the frame,
  `ret`.
- `x19 = ctx`, `x20 = base` for the whole function (callee-saved, so
  they survive calls). `x8`–`x17` are scratch.
- **Interior entries (global two-pass)**: pass 1 pre-scans *all*
  emitted functions' direct branches (op18/op16) and collects the
  unique targets that become relocations — `lk` always; non-`lk`
  unless the target is a local label inside its own function range
  `[address, end]` and not a known entry, in which case it stays a
  local jump with no relocation. Function starts / known entries
  need no wrapper (already defined). Pass 2 assigns each remaining
  target that lies inside some emitted range `[address, end]`
  (`target == end` = epilogue wrapper) to exactly one containing
  function: that body dispatches on `x2` right after the prologue
  (`cmp x2, target; b.eq label` per assigned target, sorted;
  default fallthrough is the function start), and one wrapper per
  target is appended after its epilogue+`ret`:
  `mov x2, target; b _sub_<containing pc>` (relocation), defined
  as `_sub_<target>`. No guest code is duplicated; a wrapper call
  returns straight to its caller. Overlapping containers resolve
  deterministically to the **smallest range, then the lowest
  address**; a container is only eligible when the target is
  instruction-aligned inside it (`(target - address) % 4 == 0`), so
  the dispatch label always exists. Targets outside every emitted
  range stay external — those are the imports/HLE thunks and
  unresolved stubs the linker must provide, and they are the only
  `_sub_*` symbols expected to remain undefined. Assignment is
  O((functions + targets) log targets) (ranges visited
  smallest-first, each target claimed once via a disjoint-set
  next-unclaimed index per alignment class), not an O(n²)
  containing-function search, so Deadpool scale (55k functions,
  ~430k branch sites) stays reasonable on-device. The Swift mirror
  (`Arm64Backend.swift` `globalInterior`) implements the identical
  assignment; result fields and log format are unchanged, only the
  link-proof numbers move.
- **Every direct call/tail site sets `x2 = target`** immediately
  before its `BL`/`B` relocation to `_sub_<target>`, so a stale `x2`
  left by a prior wrapper call can never false-match the callee's
  interior dispatch on a direct entry call. A runtime calling
  `sub_<pc>` directly should likewise pass `entry = pc`.
  `_ppc_call_indirect` already carries its target in `x2`;
  `_ppc_trap` takes `x2 = pc`, `x3 = word`.
- **Traps**: `twi`/`tdi` evaluate their TO conditions and call
  `_ppc_trap` only when one fires (TO=0 never); `tw` and `sc` call it
  unconditionally — all mirroring Translator.swift's `PPC_TRAP`
  log-and-continue. The guest trap handler is not modelled; the
  runtime hook must log and return.
- Guest registers are **memory-resident** in `PPCContext`; every guest
  instruction loads operands from the context and stores results back.
  No register allocation, no optimisation — literal translation.
- `PPCContext` offsets (Swift preamble): `r[i]=i*8`, `f=256`, `vr=512`,
  `lr=2560`, `ctr=2568`, `cr=2576`, `xer=2580`, `fpscr=2584`,
  `vscr=2588`, `sr=2592` (`uint32[16]`), `msr=2656` (`uint64`),
  `res_addr=2664`, `res_val=2672`, `res_valid=2680`.

## Semantics

Deliberately mirrors `x360/lift.py` / `Translator.swift`, including
their conventions and documented approximations:

- Rc recording compares the **low 32 bits** of the result, signed,
  against 0 into CR0. CR field writes copy SO from XER.
- `addic`/`addic.`/`subfic` set XER CA (bit 29) from the carry-out of
  the 64-bit add of the sign-extended immediate (`subfic` folds its
  `+1` into the immediate; carry-out of the total is unchanged).
- Effective addresses are truncated to 32 bits; guest memory is
  big-endian (`rev`/`rev16` on load/store), except the byte-reversed
  `lwbrx/lhbrx/stwbrx/sthbrx` forms which are little-endian.
  `lmw/stmw`/`lswi/stswi` wrap each access address at 32 bits.
- Update forms write the EA back after the access (EA wins if the
  load target is also RA).
- `bc` BO semantics: BO&16 ignores CR, BO&8 is the expected CR bit
  (bit `31-BI`), BO&4 skips the CTR decrement, BO&2 branches when CTR
  becomes 0 (otherwise when non-zero). The CTR decrement is
  unconditional when BO&4 is clear.
- Divide by zero yields 0 (AArch64 behaviour, matching lift.py's guard).
- Reservations are the single-thread Translator model:
  `lwarx/ldarx/lbarx/lharx` load BE, set `res_addr`/`res_val`/
  `res_valid=1`; `stwcx./stdcx./stbcx./sthcx.` store only if
  `res_valid && res_addr == EA`, always clear `res_valid`, and write
  CR0 = SO | (ok ? EQ : 0). No cross-thread atomicity is claimed.
- `mfmsr/mtmsr` move the context `msr`; `mfsr/mtsr` index `sr[ra>>1]`,
  `mfsrin/mtsrin` index `sr[(r[rb]>>28)&15]`.
- `mftb` reads host `cntvct_el0` (monotonic; different rate/origin
  from Translator's synthetic `PPC_TIMEBASE` counter).
- **Embedded data words** in `.pdata` ranges — nonzero op0,
  invalid `rld` forms (xoMd/xoMds combos hardware does not
  define), and the op6 VMX128 marker=1 shift fallthrough with
  code4 10/11 (Deadpool shift10:1 + shift11:1, previously logged
  under Swift's generic `vmx128` name) — are counted with
  `padding`, excluded from unsupported/coverage, and emitted as
  a `BRK` trap that aborts loudly if ever executed, exactly like
  Translator.swift's `PPC_UNIMPLEMENTED` data words. Detection
  is precise and ordered like Translator: code4 10/11 words
  matching `vcsxwfp128`/`vcuxwfp128`, `vexptefp128`/`vlogefp128`
  (ra == 0) or `vpermwi128` decode as those real instructions;
  only the shift fallthrough is data. Other invalid VMX128
  forms stay counted unsupported, named where known.
- **`op31-xo827` is not data**: `sradi` is XS-form (9-bit XO 413
  in bits 2–10, sh bit5 in bit1, Rc in bit0), so the 10-bit
  extraction `(word >> 1) & 0x3FF` yields 826 for sh < 32 and
  827 for sh >= 32. The Python backend already translated both;
  the Swift mirror only had 826, hence beta-78's `op31-xo827:4`.
  Both are now translated as `sradi` in both mirrors (a BRK
  padding trap would crash if those words are executed code).
  Note Translator.swift currently padding-classifies xo827 as
  data — that is a Translator bug to fix separately; the ARM64
  backend deliberately does not mirror it.
- D3D pack/unpack mirrors Translator's `PPC_HALF_TO_FLOAT` /
  `PPC_FLOAT_TO_HALF` / `PPC_PACK_D3D` exactly, including Xenos half
  exponent-31-as-normal, denormal flush to sign, pack mask/shift
  placement, and the mantissa-trick unpack types. The one divergence:
  pack lanes use ARM `fcvtzs` (saturates, NaN→0) where the C cast is
  UB for NaN/out-of-range — same documented divergence as `fctiw`.

## Supported (v3)

- Integer core v1 (immediate/logic/compare, D/DS/indexed loads-stores,
  rlw*, branches incl. CTR/CR, op31 integer, mfcr, mflr/mtlr/mfctr/mtctr)
- Scalar FPU: `lfs/lfd/stfs/stfd` (+update/indexed, `stfiwx`), op59/op63
  A-form (add/sub/mul/div/sqrt/sel/recip-estimate-as-exact/madd family,
  single via S regs, fused madd), X-form `fcmpu/fcmpo` (CR field
  LT/GT/EQ/FU, no SO), `frsp`, `fctiw(z)/fctid(z)/fcfid` (saturating
  `fcvtz`), `fneg/fmr/fnabs/fabs`, `mffs/mtfsb0/mtfsb1/mtfsfi`,
  `mtfsf` (FM-selected FPSCR fields from frb low32), `mcrfs`.
  Rc copies FPSCR top nibble to CR1 only; FPSCR arithmetic/exception
  bits are not modelled (same as `lift.py`). Scalar denormals kept.
- VMX128/AltiVec: op4 ld/st128 + standard op31 `lvx/stvx/lve*/lvsl/lvsr/
  lvlx/lvrx/stvlx/stvrx` (partial forms conditional per-byte),
  `vsldoi128`, FP add/sub/mul/max/min/madd/msum3/4, logic, int modulo
  add/sub, saturating add/sub (VSCR SAT via FPSR QC), max/min/avg,
  merge (zip), splat, converts (fbits scale), rounding, recip/rsqrt
  (exact), compares (dotted = CR6 all/none), `vsel/vperm/vsldoi`,
  packs/unpacks, `mfvscr/mtvscr`, rotates, element + whole-vector
  shifts, op5/op6 128 forms incl. `vperm128/vpermwi128`.
  VMX FP denormals flush via FPCR FZ set/restore around the op
  (inputs + result, `PPC_FLUSHF`); compares unflushed.
  `vexptefp`/`vlogefp` (+128) are the exception: NEON has no
  exp2/log2 instruction, so each lane widens to float64
  (`fcvtl`/`fcvtl2`), evaluates a polynomial, and narrows back
  (`fcvtn`/`fcvtn2`). exp2: `k = rint(clamp(x, -150, 128))`,
  `r = x - k`, `2^k * sum (ln2^i / i!) r^i` (i = 0..9, Horner
  FMLA, scaling by adding `k << 52` to the exponent bits);
  truncation < 7e-12 relative. log2: exponent-field extraction
  with `m` reduced to `[sqrt(1/2), sqrt(2))`, `s = (m-1)/(m+1)`,
  `e + s * sum ((2/ln2)/(2i+1)) s^(2i)` (i = 0..7, atanh
  series); truncation < 2e-14 absolute. Both are correctly
  rounded to float except rare double-rounding boundary cases:
  **≤ 1 ulp vs `exp2f`/`log2f`** (semantic model in
  `tests/test_arm64.py`, sampled + edges). Specials mirror
  Translator's `PPC_FLUSHF(exp2f(x))` / `PPC_FLUSHF(log2f(x))`
  exactly: NaN → quiet NaN (input payload | `0x400000`),
  exp2(+inf) = +inf, exp2(-inf) = +0, exp2 overflow (x ≥ 128)
  = +inf, exp2 result denormal (x < -126) flushed to +0,
  log2(±0) = -inf, log2(x < 0, incl. -inf) = canonical qNaN
  `0x7FC00000`, log2(+inf) = +inf. The result flush is explicit
  bit masking (exponent field 0 → sign bit only), *not*
  FPCR.FZ, so denormal inputs are not flushed — log2 of a
  denormal stays finite (≈ -149…-126), as in Translator.
  (Like the rest of the backend this assumes the caller's FPCR
  is round-to-nearest with FZ clear outside the FZ-wrapped ops;
  FPSCR exception bits are not modelled.)
- Carry arithmetic (`addc/adde/subfc/subfe/addze/subfze/addme/subfme`,
  non-OE), `rld*`, cache ops (host-coherent nops, `dcbz` zeroes),
  indexed-update loads/stores, `ldx/stdx/lwax/ldbrx/stdbrx`, `mtcrf`,
  `mulhd/mulhdu`, `sld/srd/srad/sradi`, `cntlzd`, XER/VRSAVE SPRs.
- v3 additions: global interior entry wrappers (direct call/tail
  reloc targets inside any emitted function) + `x2` dispatch
  (x2=target at every direct call/tail site), `mfmsr/mtmsr/mfsr/mtsr/
  mfsrin/mtsrin`, reservations (`lwarx/ldarx/lbarx/lharx`,
  `stwcx./stdcx./stbcx./sthcx.`), traps (`twi/tdi` TO-evaluated,
  `tw`/`sc` unconditional, via `_ppc_trap`), `vcmpbfp`/`vcmpbfp128`
  (dotted CR6 = all-in-bounds ? 2 : 0), `vrlimi128` (all code7
  variants), `vupkd3d128` types 0–6, `vpkd3d128` (all type/mask/shift
  combos), `vslo128`/`vsro128`, CR logical ops
  (`crand/crandc/creqv/crnand/crnor/cror/crorc/crxor`), `mcrf`,
  `isync` (nop), `lmw/stmw`, `lswi/stswi` (count 0 = 32, regs wrap),
  `mftb` (`cntvct_el0`).

## Unsupported — counted + `BRK #0x360` trap, never faked

- `vupkd3d128` types above 6
- OE overflow-recording forms — XER OV/SO not modelled
- `lswx/stswx`, privileged `rfi`/tlb/`eciwx`/`ecowx`/`slbie`/`mcrxr`,
  SPRs other than LR/CTR/XER/VRSAVE (all named where known)
- **HLE / runtime**: `_ppc_call_indirect`, `_ppc_trap`, import thunks,
  XAM/kernel services, GPU/D3D, audio — none of that is in this
  backend. The object only *references* `_ppc_call_indirect`,
  `_ppc_trap` and `_sub_*` symbols; something else must provide them.
- **Entry wrappers**: no `_main`/guest-shell entry, no context setup,
  no memory mapping. Linking this object into the guest app and
  calling the entry `sub_*` (with `x2 = entry`) is separate work.

## Mach-O object

`write_macho_object` emits `MH_OBJECT` arm64 with:

- `LC_SEGMENT_64` with one section `__TEXT,__text`
  (`S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS`;
  segment name empty, as clang emits for objects)
- `LC_BUILD_VERSION` iOS 17.0
- `LC_SYMTAB` / `LC_DYSYMTAB`: defined external `_sub_XXXXXXXX`
  symbols first (functions, then interior-entry wrappers), then
  undefined relocation targets
- Relocations: `ARM64_RELOC_BRANCH26` (type 2), `pcrel=1`,
  `length=2`, `extern=1` for every `BL`/`B` site

Tests parse the object back and, when clang + lld are present, link it
with a stub runtime (`ppc_call_indirect` / `ppc_trap` + `main`
referencing a `sub_*` and an interior wrapper) for
`arm64-apple-ios17.0` as a link proof. There is no execution test:
the code only runs on Apple silicon.

## Next steps

1. On-device log after the global-wrapper fix: exact link-proof
   numbers for Deadpool (beta-79 baseline above; expected
   external `_sub_*` = imports/unresolved stubs only, resolved
   internal up, max branch delta still in range — verify, don't
   assume). Native % was already 100% at beta-79.
2. Remaining named gaps (OE, `lswx/stswx`, privileged/SPRs) as
   counts demand. (Translator/lift `sradi` sh >= 32 xo827 decode
   fixed alongside the last-23 backend fix.)
3. Link per `docs/LINK.md`: link proof (landed — reloc resolution
   + max branch delta in the compile log/manifest), then generic
   runtime/HLE into the guest template, then the on-device
   `GuestCode.dylib` linker. Compile goes green only after a
   signed guest IPA boots to its first stub/crash-diag line.

## Gap leaf bodies (beta-90 stub fix)

Beta-90 (first build reading section bytes at the RVA, flat-image
fix) booted to the entry point and immediately loud-stubbed:
`external sub_82f892b0 is not in imports.bin`, nearest dispatch
`sub_82f89290+0x20`. Root cause: `.pdata` only lists functions
with unwind info; leaf functions in the gaps between `.pdata`
ranges were never compiled by the ARM64 backend (Translator
already lifted them as entry points for the C path), so direct
calls to leaves stayed external stubs. The pre-flat-fix garbage
`.pdata` ranges had masked this.

Fix (`Arm64Backend.gapDiscovery`, mirror `x360/pe.py`
`gap_entry_bodies`): candidates are direct branch targets from
`.pdata` bodies plus aligned BE32 data-section values pointing
into code (vtables/function pointers; false positives add a
never-called BRK-trapped tail). Interior candidates get wrappers;
gap candidates become leaf bodies — tail to next `.pdata` start /
section end, 8,192-byte cap, truncated after the first
unconditional terminator (`blr`/`bctr`/`b`), worklist-scanned for
further targets, overlapping tails clustered (64 KB span cap).
Unsupported words in gap tails are counted separately
(`gapUnsupported`, log + manifest) and BRK if executed; they do
not block linking, unlike `.pdata` unsupported. Compile stays
orange, `playable: false` until the signed guest boots past this
stub on-device.
