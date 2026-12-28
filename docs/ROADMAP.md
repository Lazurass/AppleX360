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
   real HLE core in generated `hle.c` (357 named exports: pool/
   physical/virtual memory, ExCreateThread host threads, events/
   semaphores/mutants/critical sections/spinlocks/RW locks, timers,
   object manager (duplicate/reference/directory/symbolic links/
   IO completion), Nt file I/O mapped to `$APPLEX360_GAME_DIR`
   (scatter/gather, directory query, share access), time/TLS/
   strings/DbgPrint, XeCrypt SHA1/MD5/HMAC/RC4/random, Rtl string/
   time/case helpers, XConfig + title-global storage, local-profile
   XAM user/video/input(not-connected)/content(empty local store,
   enumerators end ERROR_NO_MORE_FILES)/notify/loader launch-data/
   Show*UI (ERROR_CANCELLED, no guide UI), NetDll/XNet documented
   offline errors (no Live, never fake sockets); variable-import
   slots patched at boot, main stack/PCR set by
   `applex360_hle_init`) done — remaining imports stay loud stubs
   (IRP pair IoBuildSynchronousFsdRequest/IoCompleteRequest named
   only); XMA audio, D3D, real content/input next. Deadpool count
   was 93/259 before this expansion; new on-device count pending
   next log (only the imported subset counts).
   Translator: Deadpool's last 25 unimplemented closed (vslb/vslw/
   vcmpgtub/vupkhsh/vupklsh implemented; invalid rld/op31-xo827/
   vmx-xo1030/op6-shift10/11 data words padding-counted, loud if
   executed) — expect 0 unimplemented next on-device run.
6. **GPU** 🚧 Xenos command processor in generated `hle.c`: Vd*
   HLE (engines/ring/rptr-writeback/irq callback/system command
   buffer/swap/video mode, ordinals per Xenia table), PM4 ring
   walk (type0/1/2 regs, indirect buffers, MEM_WRITE/EVENT
   fences, REG_RMW, COND_WRITE, WAIT_REG_MEM check-once,
   INTERRUPT, XE_SWAP present hook), CP + 60 Hz vblank threads,
   unknown opcodes stop the stream loudly. Shader stage 🚧: PM4
   IM_LOAD (0x27) / IM_LOAD_IMMEDIATE (0x2B, size-checked) capture
   (FNV hash, reachable-CF walk, weak `applex360_shader_loaded`
   hook, stats), Xenos microcode decoder + MSL translator
   (`x360/shader.py` tested; guest `ShaderTranslator.swift`
   mirror, identical MSL header): 48-bit CF pairs, 96-bit ALU +
   fetch, export masks, predication, pc-switch control flow,
   VS/PS varying interface. Raster/fetch stage 🚧: SET_CONSTANT
   (0x2D) into ALU/fetch/bool/loop windows, DRAW_INDX/_2/_BIN
   parsing (prim/count/src_sel/index base+size+endian, index
   bounds scan, malformed counted) + weak `applex360_gpu_draw`
   hook + stats, vertex/texture fetch-constant decode exports;
   MSL vfetch reads guest memory via fetch constants (float/half
   exact, packed unsigned-normalized approx counted — signed/
   normalized flags not decoded), tfetch 2D samples bound texture
   array + swizzle/exp-adjust (1D/3D/cube counted); `x360/fetch.py`
   tested mirror (fetch constants, vertex formats, linear+tiled
   texture decode incl. DXT1/3/5/DXN/DXT5A, index decode,
   draw/SET_CONSTANT parse). Texture/EDRAM stage 🚧: tiled untile
   (XGAddress2DTiledOffset, bijection-tested), texture upload
   from draw fetch-constant snapshot (GuestTexture.swift mirror,
   content-hash cache, base level only — mip chain counted),
   EDRAM resolve detection in hle.c (draw with RB_MODECONTROL
   copy mode; RB_COPY_* decode, stats, weak resolve hook, never
   queued as draw) + software resolve model in fetch.py (clear /
   copy / MSAA box downsample into tiled 8_8_8_8 dest, depth +
   other dest formats loud) + guest execution (clear fills tiled
   dest, copy reads frontbuffer texture — no EDRAM render target
   yet, unsupported counted skipped), tiled frontbuffer untile
   present. Guest shell: GuestRaster hooks cache MSL by hash,
   queue draws/resolves, Metal view compiles pipelines, encodes
   draws when pipeline + guest-memory buffer succeed (skips
   counted). Uniforms upload 🚧: draw hook carries a 2088-dword
   constant snapshot (VS ALU 0x4000 / PS ALU 0x4400 / bools
   0x4900 / loops 0x4908), Metal view uploads per-draw per-stage
   XenosUniforms (VS window to vertex, PS window to fragment,
   bool/loop/fetch shared; `x360/fetch.py pack_uniforms` tested
   mirror) — no more zeroed uniforms. Next: EDRAM render
   target/blend/depth state, mip-chain upload — no fake frames.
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
