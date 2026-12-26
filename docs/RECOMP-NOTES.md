# Recomp notes — lessons from GitHub projects

Studied 2026-12-26. Their ways, applied to AppleX360. We write our own
code; these are architecture lessons, not copied implementations.

## hedge-dev/XenonRecomp (Xbox 360 → C++)
- Literal instruction-by-instruction translation, no decompiler prettiness.
  Every PPC function takes a CPU-state context + a base pointer for the
  32-bit guest address space. AppleX360 lifter should do the same.
- Big-endian guest on little-endian host: swap on every load/store, mark
  accesses volatile so the compiler can't reorder them.
- VMX128 vectors: reverse the whole 16-byte vector instead of swapping
  elements; instructions must use reversed component order (WZY).
- FPU keeps denormals, VMX flushes them — track FP state in the context
  and toggle flushing per instruction class.
- ARM64 SIMD via SIMDe-style intrinsics mapping, not hand-written NEON
  for every VMX op.
- Missing instruction cases emit a warning / debug break in generated
  code — fail loudly, never silently miscompile. Same rule as our
  pipeline stages.
- Indirect/virtual calls: runtime perfect-hash table mapping guest
  address → recompiled function (an 8 GB VA reservation was too much
  memory pressure). On iOS this matters even more.
- Jump tables: detectable statically from predictable compiler patterns
  (their XenonAnalyse step) — analysis pass before lifting, like our
  exact profiles carrying per-build metadata.
- MMIO (e.g. XMA audio decode) is the hard unsolved part — plan a
  dedicated stage, don't pretend it's free.
- The recompiler ships NO runtime. Runtime (kernel/XAM HLE) is a
  separate project-sized piece. Keep AppleX360 split the same way:
  lifter ≠ runtime ≠ GPU.

## N64Recomp/N64Recomp (the original model)
- Input = binary + symbols/metadata; split into functions first, then
  emit one C function per guest function, literal translation.
- Runtime is separate (N64ModernRuntime); recompiled output links
  against it. Patches/hooks replace individual functions — our exact
  profiles should grow a patch list per build.

## zer0ducksgiven/ReGPU (Xenos GPU for recomp ports)
- GPU is its own library: the game writes command packets to a ring
  buffer and calls kernel Vd* video functions; the GPU layer runs the
  command processor. AppleX360: same split, Xenos → Metal.
- Shader microcode translated to host shading language (HLSL there,
  MSL for us), with pipeline/shader caches on disk.
- EDRAM, resolves, MSAA and texture formats are the bulk of the work.
- Per-game workaround hooks on top of console-accurate behavior —
  fits exact profiles: profile carries GPU quirks too.

## xenios-jp/XeniOS (Xenia on iOS/macOS)
- Apple-platform packaging, release flow and a public compatibility
  tracker are product work, not afterthoughts. AppleX360 should track
  per-profile status publicly once a profile exists.
- It's an emulator (JIT) — we are not; but its iOS constraints
  (signing, sideloading, memory limits) apply to us too.

## What this changes in our roadmap
1. Extract stage next (XDVDFS walk, GOD unpack) — unchanged.
2. Analysis step inside verify: function boundaries, jump tables,
   indirect-call targets, stored in the exact profile.
3. Lifter emits literal C-like code with PPCContext + base pointer,
   endian-swapping volatile accesses, reversed vectors, loud
   debug-breaks for unimplemented instructions.
4. Runtime (kernel/XAM HLE) and GPU (Xenos → Metal, ring buffer +
   Vd* surface) as separate modules with per-profile hooks.
5. MMIO/XMA called out as its own hard stage.
