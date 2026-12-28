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
   MSAA recorded). Shader translation, raster/EDRAM, texture
   upload to Metal next — no fake frames.
7. **Compile + package** — unsigned guest IPA + data folder out, sign
   externally, iOS 17+.

First target profile gets picked only after stages 2–3 work on a real dump.

Guest app (the IPA AppleX360 produces) must ship with:
- Touch controls overlay (customizable layout/opacity, Xbox 360 layout)
- Graphics settings (resolution scale, FPS cap, MSAA, texture filtering)
- Controller support (MFi/Xbox/PlayStation pads)
- Per-game settings saved in the guest app
