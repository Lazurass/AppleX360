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
   real HLE core in generated `hle.c` — **2315 named exports**
   implemented of the 2620-function Xenia table universe (full
   xboxkrnl 922 + xam 1735 ordinal tables bundled compactly; 12
   wrong ordinals in the old subset fixed, e.g.
   XamUserIsParentalControlled 572->598): pool/physical/virtual
   memory, host threads, events/semaphores/mutants/critical
   sections/spinlocks/RW locks, timers, object manager, Nt file
   I/O to `$APPLEX360_GAME_DIR`, Ke queues + synchronous DPC/APC,
   Io IRP objects (IoCallDriver completes invalid-device, no
   drivers), content saves REAL on disk (XamContentCreate/Ex/
   Close/Delete/GetDeviceData, root mount via symbolic links,
   enumerator lists header sidecars), xam Win32 layer (CreateFile/
   Read/Write/Find/CreateThread/events/heap/strings/time),
   guest printf family + CRC32, XeCrypt SHA1/MD5/HMAC/RC4 +
   AES-128 (ECB/CBC/CTR/CBC-MAC/DM-MAC) + SHA-224/256/384/512
   (own code, vector-tested), XMA/XAudio silent pipeline (real
   bookkeeping, frames dropped, no fake decode), local-profile
   XAM, and documented-error families where the subsystem does
   not exist in the guest (NetDll/XNet offline WSAENETDOWN,
   XamShow*UI ERROR_CANCELLED, party/voice/avatar/Kinect/
   fitness/network-storage/background-download/XeKeys
   ERROR_NOT_SUPPORTED or not-connected — never fake success).
   Still LOUD on purpose (305 of 2620): D3DDevice_*/XG* (D3D not
   built; Deadpool D3D is static PM4), Xui* guide UI, RSA/DH/
   DES/ECC/GCM crypto. Log + manifest now name every remaining
   loud stub exactly (`loudStubs`). Deadpool beta-63 on-device:
   164/259 real + 95 loud; new count pending next log — do not
   claim 259/259 until it proves it.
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
   normalized flags not decoded), tfetch 1D/2D/cube samples bound texture
   arrays + swizzle/exp-adjust (3D counted); `x360/fetch.py`
   tested mirror (fetch constants, vertex formats, linear+tiled
   texture decode incl. DXT1/3/5/DXN/DXT5A, index decode,
   draw/SET_CONSTANT parse). Texture/EDRAM stage 🚧: tiled untile
   (XGAddress2DTiledOffset, bijection-tested), texture upload
   from draw fetch-constant snapshot (GuestTexture.swift mirror,
   content-hash cache over all faces/levels, authored mip
   chains incl. packed mip tails + cube faces; 3D/stacked/
   mip_min>0 loud counted),
   EDRAM resolve detection in hle.c (draw with RB_MODECONTROL
   copy mode; RB_COPY_* decode, stats, weak resolve hook, never
   queued as draw) + software resolve model in fetch.py (clear /
   copy / MSAA box downsample into tiled 8_8_8_8 dest, depth +
   other dest formats loud) + guest execution (clear fills tiled
   dest, copy reads the EDRAM target — see below, unsupported
   counted skipped), tiled frontbuffer untile present. Guest shell: GuestRaster hooks cache MSL by hash,
   queue draws/resolves, Metal view compiles pipelines, encodes
   draws when pipeline + guest-memory buffer succeed (skips
   counted). Uniforms upload 🚧: draw hook carries a 2088-dword
   constant snapshot (VS ALU 0x4000 / PS ALU 0x4400 / bools
   0x4900 / loops 0x4908), Metal view uploads per-draw per-stage
   XenosUniforms (VS window to vertex, PS window to fragment,
   bool/loop/fetch shared; `x360/fetch.py pack_uniforms` tested
   mirror) — no more zeroed uniforms. EDRAM RT/blend/depth 🚧:
   31-dword render-state snapshot per draw (surface/color0-3/
   depth info, RB_DEPTHCONTROL, RB_BLENDCONTROL0-3,
   RB_COLOR_MASK nibble per RT, blend factor, RB_STENCILREFMASK,
   mode/color control, PA_CL_VTE_CNTL +
   PA_CL_VPORT_XSCALE..ZOFFSET, PA_SU_SC_MODE_CNTL,
   PA_SC_WINDOW_OFFSET + window scissor TL/BR, RB_ALPHA_REF;
   stats for blend/depth/stencil/depth-only/viewport/scissor/
   MRT/cull/alpha-test draws), guest viewport + window scissor
   applied (inexpressible viewport / empty scissor
   skipped+counted, unset registers full-target counted),
   guest cached MRT color+depth targets keyed (base tiles,
   base format, pitch, MSAA) per active RT (nonzero mask
   nibble; MRT shader variants write exactly those
   [[color(n)]]), per-RT pipeline blend equations + write
   masks (depth-only attaches RT0 mask 0), cull mode/front
   facing (cull-both polygonal skipped+counted), alpha test
   discard (func + RB_ALPHA_REF in uniforms), per-fetch
   sampler array (clamp/filters/aniso/LOD clamps/border;
   halfway + mirror-border clamp and LOD bias counted
   approximations, tfetch filter overrides not decoded),
   depth-stencil state incl stencil
   faces, ordered draw/resolve queue (resolve copies the target
   resolved texture, then post-resolve color/depth clears with
   D24FS8 20e4 / D24S8 clear decode), `x360/fetch.py`
   decode_render_state + software blend/depth model tested.
   Honest limits: RT height from max(present, scissor bottom,
   viewport bottom) else 720, screen scissor not captured,
   tile aliasing across pitch/MSAA views not modelled,
   depth-source resolve skipped. Next: compile test — no fake
   frames.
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
   stops loudly until CI embeds the template — embed now
   scripted (`tools/embed_guest_template.sh`, taint-guarded,
   provenance-stamped; exact workflow snippet in
   docs/PACKAGE.md, workflow edit still owed). Compile-test
   prep scripted: `x360/compile_prep.py` (hash/chunk/MZ/boot-
   symbol gate + sample syntax compile) and host `--link`
   gains `tools/headless_main.c` so link+headless-boot can
   actually run (synthetic-tested; Deadpool compile still
   pending export to Mac/CI). Direct ARM64
   backend v3 🚧 (docs/ARM64-BACKEND.md): on-device PPC ->
   AArch64 machine code (integer+FPU+VMX128, interior entry
   wrappers, traps/reservations/MSR-SR, D3D pack/unpack) ->
   Mach-O arm64.o + arm64-manifest.json, unsupported counted
   + BRK; Python mirror link-tested for arm64-apple-ios.
   Deadpool beta-77 (v2) was 99% native, 6,165 unsupported;
   v3 implements its top categories, exact % from next log.
   Compile stays
   orange until unsupported=0 for a title AND runtime/HLE
   are native-linked into the guest. Sign externally,
   keep entitlements, iOS 17+. See docs/PACKAGE.md.

First target profile gets picked only after stages 2–3 work on a real dump.

Guest app (the IPA AppleX360 produces) must ship with:
- Touch controls overlay (customizable layout/opacity, Xbox 360 layout)
- Graphics settings (resolution scale, FPS cap, MSAA, texture filtering)
- Controller support (MFi/Xbox/PlayStation pads)
- Per-game settings saved in the guest app

<!-- rebuild -->
