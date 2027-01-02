# M1 private-CI codegen (public-safe scaffolding)

AppleX360 is public and builds any Xbox 360 game for anyone. The public
repo ships the builder, auto-manifest generator, pins, patches structure
and this template — never game code, never generated C++.

Each user builds their own game from their own dump:

1. In AppleX360, pick a dump (ISO/GOD/folder/default.xex). Inspect gives
   title_id + default.xex sha256; `rexglue/tools/auto_manifest.py`
   emits `manifest.toml`, `reference-addresses.toml`, `profile.json`
   (known pins are data fast-paths; unknown games auto-profile).
2. Create your own **private** repo. Add `game/default.xex` + the three
   manifest files, copy `rexglue/` + `tools/rexglue_codegen.sh` from
   AppleX360, and copy `template-workflow.yml` to
   `.github/workflows/build-guest.yml`.
3. Run the workflow (macOS arm64). It verifies the xex hash against the
   profile, fetches pinned ReXGlue 0.13.1 + XeniOS `0761cac` (see
   `rexglue/PINS.toml`; never float to latest), runs codegen, compiles
   runtime + XeniOS Metal at -O1, outputs `Guest-unsigned.ipa` as a
   private artifact.
4. Sign standalone (not a LiveContainer guest), import your dump/ISO at
   runtime (hash-checked), Play.

Honest status: M1 scaffolding only. `tools/rexglue_codegen.sh` fails
loudly until `REXGLUE_TOOL` (pinned codegen binary build) and
`GUEST_BUILD_CMD` (runtime+Metal compile) are wired and proven — that
wiring is the M1 proof, done in a private repo with a real dump.
`playable:false` until a guest boots on device (M2).

Licenses: `rexglue/NOTICES.md`. The GPL rexglue tool is build-only and
never shipped; BSD-3 runtime/XeniOS notices retained at vendoring.
