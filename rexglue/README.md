# AppleX360 ReXGlue graft (M0)

Direction locked 2027-01-02: best engine = ReXGlue codegen+runtime +
rexgpu-xenos-vulkan + MoltenVK, generic any-Xbox-360-game builder, Deadpool first proof
only. Own engine is backup. Full design: `docs/REXGLUE-GRAFT.md`.

## Layout
- `PINS.toml` — pinned toolchain (ReXGlue 0.13.1, MoltenVK 1.4.2)
- `tools/auto_manifest.py` — any-game manifest generator (metadata only)
- `profiles/` — per-game pins as DATA keyed by xex sha256 (`schema.json`)
- `patches/` — runtime patches vs pinned upstream (see its README)
- `shell/` — our own generic guest shell (game-agnostic, no game code)
- `NOTICES.md` — license rules

## Hard rules
- No game code, generated C++, ISO, default.xex, keys, or shader stores
  in this public repo. Codegen+compile happens in the user's private CI.
- No title hardcode in code. Pins are data; generic path must work pin-free.
- `playable:false` until device evidence. Stages: manifest-generated ->
  compiled -> booted -> first-frame -> gameplay.
