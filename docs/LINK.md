# Native link design (`arm64.o` → guest)

Status: **link proof landed, link itself not built.** Compile stays
orange and packages stay `playable: false` until a signed guest IPA
actually boots to its first stub/crash-diag line. Nothing here is a
playable claim.

## Where we are

The ARM64 backend emits `arm64.o`: one `__TEXT,__text` section, only
`ARM64_RELOC_BRANCH26` extern relocations, no data/GOT/literal
relocs. Defined: `_sub_XXXXXXXX` per function + interior-entry
wrappers. Undefined: `_ppc_call_indirect`, `_ppc_trap`, and external
`_sub_*` targets (HLE import thunks + unresolved stubs).

Deadpool beta-78 was 3,925,371/3,925,394 native, 23 unsupported
(`rld:10 op31-xo827:4 vexptefp128:4 vlogefp128:3 vmx128:2`). The
last-23 fix implements `vexptefp/vlogefp` (+128) and `sradi` sh>=32
(xo827 is real, not data), and padding-counts the invalid-`rld` /
op6-shift-10/11 data words exactly like the C translator. Expected
unsupported after it: 0 — the on-device log is the proof, not this
document.

## Link proof (landed)

Every compile now measures, in both mirrors
(`x360/arm64.py: write_macho_object` stats `link_proof`,
`Arm64Backend.swift` result + `arm64-manifest.json:linkProof`,
logged as `[link] proof: ...`):

- total BRANCH26 relocations, how many resolve to a defined
  `_sub_*` inside the object, how many hit the two runtime hooks,
  how many distinct external `_sub_*` symbols remain undefined;
- `textBytes`, worst internal branch delta, and how many internal
  relocations fall outside the BL/B range
  (`-128MiB .. +128MiB-4`).

That max-delta number decides the linker layout: Deadpool text is
~120 MB, close to the ±128 MiB branch range. If internal deltas fit,
a straight patch works; if not, the linker needs veneer islands at
function boundaries. Measure first, then build.

## The link (next, two builds)

**Build A — generic runtime/HLE into the guest template (CI).**
Move the per-title-independent C into `guest/`: PPCContext + BE
load/store macros, reserve/commit/load, crash diag,
`ppc_call_indirect` (must call `sub_` with `x2 = target`),
`ppc_trap` log-and-continue (no provider exists yet), and the HLE
core (already fenced by `APPLEX360_HLE_CORE_BEGIN/END` markers in
`Hle.swift`) behind a name→impl registry + descriptor-driven
dispatch. Guest exports `applex360_boot` (`-export_dynamic`);
`GuestBoot` surfaces `dlerror()` and distinguishes
bare-template / runtime-no-code / code-present. A drift test keeps
the guest copies equal to the generated-C source of truth.

**Build B — on-device `GuestCode.dylib` linker + package injection.**
Hand-write an `MH_DYLIB` with **zero undefined symbols**: patch every
BRANCH26 (internal targets directly; external `_sub_*` to generated
HLE-thunk/unresolved stubs; the two runtime hooks to veneers that
load a hook slot from `__DATA` and `br` to it, loud-trapping if the
slot is still null). Export only `applex360_title_info`,
`applex360_dispatch_table`, `applex360_set_runtime_hooks`. No
`LC_DYLD_INFO`, no chained fixups, no symtab. The guest `dlopen`s
`Frameworks/GuestCode.dylib` at boot and fills the hook slots — no
`LC_LOAD_DYLIB` editing of the template executable, so the template
stays title-agnostic and verifiable. Python mirror `x360/link.py`
+ parse-back tests keep the Swift linker honest.

Rejected: grafting code into the guest executable (header padding
not guaranteed, `__LINKEDIT`/fixups/signature rewrite, template
becomes per-title, zero benefit over the dylib).

## Risks / unknowns

1. External signer handling of a nested `Frameworks/*.dylib` — the
   #1 on-device unknown; standard location + `dlerror()` surfacing
   is the mitigation.
2. Branch range — measured by the link proof; veneer islands are
   the fallback.
3. HLE core C has never compiled inside the guest; Build A CI is its
   first real compile.
4. Device storage/memory: ~120 MB text + dylib + store-only-zip IPA
   means several hundred MB transient in Documents. Stream the link,
   preflight free space, delete `arm64.o` after a verified package.
5. Dyld rejecting a hand-crafted dylib — parse-back verification in
   the linker; final proof is `dlopen` on device.

## Compile green?

Not at 0 unsupported, and not merely when linked. Compile flips
green only after Lazura's signed guest IPA boots to the first loud
stub / crash-diag line. `playable` stays false until gameplay
evidence, much later.
