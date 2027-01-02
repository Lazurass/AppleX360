# AppleX360 ReXGlue graft — any-game generic builder

Locked 2027-01-02 by Lazura: use the best engine (ReXGlue codegen +
runtime, rexgpu-xenos-vulkan + MoltenVK driver), build ANY Xbox 360 game, Deadpool first
proof only. Own PPC->ARM64 engine frozen as backup; its Batch A fixes
are not needed on this path.

## Pipeline
1. Pick any dump (ISO/GOD/folder/default.xex) in the builder. No whitelist.
2. Inspect: title_id, media/version, default.xex sha256 = identity.
3. Profile lookup by sha256 in `rexglue/profiles/` (data). Known pin =
   fast path; else auto-manifest (`rexglue/tools/auto_manifest.py`:
   .pdata + branch/data-pointer discovery, setjmp/longjmp CRT pattern,
   ambiguity reported, never silently guessed).
4. Private CI (user's repo, macOS arm64): rexglue codegen -> generated
   C++ -> compile -O1 with pinned runtime (`rexglue/PINS.toml`) +
   rexgpu-xenos-vulkan + MoltenVK -> guest IPA (~41MB class). Only default.xex+manifest
   upload; generated C++ is a game derivative, private only.
5. Standalone signed guest imports dump/ISO at runtime, hash-checked
   before Play. Not a LiveContainer guest (entitlements trap).
6. Diagnostics feedback loop updates the per-hash profile (data only).

Stages, evidence-only: manifest-generated -> compiled -> booted ->
first-frame -> gameplay. `playable:false` until gameplay on device.

## Honest limits
Best-effort per title: manual functions, per-game fixes, exceptions,
jump tables, GPU quirks can block games. TU = new hash = new profile.
DLC/multi-xex = v2 (schema already list-shaped). Signing/entitlement
stripping on free accounts possible; detect + degrade.

## Milestones
M0 toolchain proof in public CI (this PR): pins, generator+tests,
profiles-as-data, generic shell IPA green. No game data.
M1 private-CI codegen: scaffolding + proof wiring landed. Verified
2027-01-02 from public sources: ReXGlue tag `v0.13.1`, CLI
`rexglue codegen <manifest.toml>`, tool build `cmake --preset
mac-arm64`, runtime built from source for iPhoneOS (released SDK libs
are macOS) with targets rexapp/rexxam/rexxbdm/rexfilesystem/rexapu/
rexhid/rexui/rexgpu-xenos-vulkan (+sdl3). Script builds tool, checks
version, runs codegen, builds runtime; Metal bridge glue (own rewrite,
unlicensed glue never copied) and guest app CMake remain loud-fail
stages. Runs in user's private repo with their dump — no private repo
created by AppleX360, no game file uploaded. M2 boot + ISO import.
M3 first present. M4 title screen + input. M5 gameplay/save/soak.
M6 second unknown game via auto-manifest only (proves generic).

Licenses: `rexglue/NOTICES.md`. Pins: `rexglue/PINS.toml`.
