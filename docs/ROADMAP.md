# Roadmap

Static recompilation is per-title work. Each stage lands only when it does
the real thing — no fake stages, no "games run" claims before they do.

1. **Inspect** ✅ XEX2 / XGD-XDVDFS / ISO9660 / GOD identification, builder
   UI, resumable pipeline, exact-profile format, iOS guest shell.
2. **Extract** 🚧 XDVDFS directory walk + `default.xex` extraction done
   (Python + Swift, tested on synthetic image); full data extraction
   and GOD container unpack next.
3. **Decrypt** — XEX unpack (bring your own dump; no keys in-repo).
4. **Lift** — Xenon PPC64 BE + VMX128 → ARM64 AOT, function-boundary
   analysis driven by the exact profile.
5. **Runtime HLE** 🚧 XEX import parsing (0x103FF) + loud named
   ordinal stubs (`hle.c`) + guest shell template (`guest/`, with
   Extended Virtual Addressing + Increased Memory Limit entitlements)
   done; runtime.c crash diagnostics (fault vs guest base, nearest
   sub_, indirect-call trace), weak-symbol stubs with opt-in
   log+return-0 bring-up mode (default loud), profile
   furthest-stage + hints files (`profiles/*.hints.json`) done;
   real HLE core in generated `hle.c` (96 exports: pool/physical/
   virtual memory, ExCreateThread host threads, events/semaphores/
   mutants/critical sections/spinlocks, Nt file I/O mapped to
   `$APPLEX360_GAME_DIR`, time/TLS/strings/DbgPrint, local-profile
   XAM user/video; variable-import slots patched at boot, main
   stack/PCR set by `applex360_hle_init`) done — remaining imports
   stay loud stubs; XMA audio, D3D/shaders, content/input next.
   Translator: Deadpool's last 25 unimplemented closed (vslb/vslw/
   vcmpgtub/vupkhsh/vupklsh implemented; invalid rld/op31-xo827/
   vmx-xo1030/op6-shift10/11 data words padding-counted, loud if
   executed) — expect 0 unimplemented next on-device run.
6. **GPU** 🚧 Xenos command-processor skeleton in generated
   `hle.c`: Vd* HLE (engines/ring/rptr-writeback/irq callback/
   system command buffer/swap/video mode, ordinals per Xenia
   table), PM4 ring walk (type0/1/2 regs, indirect buffers,
   MEM_WRITE/EVENT fences, REG_RMW, COND_WRITE, WAIT_REG_MEM
   check-once, INTERRUPT, XE_SWAP present hook), CP + 60 Hz
   vblank threads, draw packets counted/logged NOT rendered,
   unknown opcodes stop the stream loudly. Guest shell has a
   real MTKView (clear-only, resolution/FPS settings applied;
   MSAA recorded). Shader stage 🚧: PM4 IM_LOAD (0x27) /
   IM_LOAD_IMMEDIATE (0x2B, size-checked) capture in generated
   `hle.c` (FNV hash, reachable-CF walk counting exec/ALU/fetch,
   weak `applex360_shader_loaded` hook, stats), Xenos microcode
   decoder + MSL translator skeleton (`x360/shader.py` tested
   with synthetic ucode; guest `ShaderTranslator.swift` mirror):
   48-bit CF pairs, 96-bit ALU vector+scalar + fetch, common ALU
   ops, export masks (const 0/1), predication, pc-switch control
   flow. Fetch helpers (`xenos_vfetch`/`xenos_tfetch`), raster/
   EDRAM, texture upload to Metal next — no fake frames.
7. **Compile + package** 🚧 chunks now 500 units (~122 × ~3 MB at
   Deadpool scale), `tools/compile_lifted.sh` parallel/resumable
   Mac/CI compile + failure report, `docs/COMPILE-TEST.md`
   checklist, instruction reference tests
   (`tests/test_instruction_reference.py`: rlwinm/addic./carry/
   cmp/VMX/bctr vs PPC values, compile-and-run). First real
   Deadpool compile/boot still pending export to Mac/CI —
   coverage ≠ correctness until then. Package stage 🚧: BUILD
   writes a compile-export bundle (hardlinked chunks, SHA-256
   per file, BUILD-README) to Files; `tools/package_guest_ipa.sh`
   validates it, compiles `--ios`, builds the guest shell with
   objects `-all_load`, injects GameData/basefile.pe +
   BUILD-MANIFEST (playable:false) + entitlements, strips any
   signature, zips + verifies the unsigned IPA (refuses in-repo
   output). Guest shell resolves `applex360_boot` via dlsym
   (absent = honest STOP). Python pipeline compile/package
   complete only on object/.app evidence. On-device package 🚧
   (iBuilder strategies, docs/IBUILDER-NOTES.md): exported-player
   IPA from embedded GuestTemplate.app + GameData + manifest,
   atomic staging + verify, adhoc-export stamp, playable:false;
   stops loudly until CI embeds the template. Direct ARM64
   backend (no clang) is the Compile unlock, not built. Sign externally,
   keep entitlements, iOS 17+. See docs/PACKAGE.md.

First target profile gets picked only after stages 2–3 work on a real dump.

Guest app (the IPA AppleX360 produces) must ship with:
- Touch controls overlay (customizable layout/opacity, Xbox 360 layout)
- Graphics settings (resolution scale, FPS cap, MSAA, texture filtering)
- Controller support (MFi/Xbox/PlayStation pads)
- Per-game settings saved in the guest app
