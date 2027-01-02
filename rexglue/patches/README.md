# Runtime patches

Patches against pinned ReXGlue 0.13.1 runtime (BSD-3) live here as
`NNNN-short-name.patch`, applied in numeric order by the private-CI
build script (M1). Each patch header must state: upstream base commit,
why it exists, and retain upstream copyright/license notice.

M0: structure only, no patches vendored yet. The proven recipe uses
~17 shared iOS patches; they will be re-derived/verified against the
pinned runtime in M1, not copied from unlicensed ports.

## Own equivalents status (2027-01-02)
Proven recipe patch categories (names from research only; no patch code
copied): darwin-vm-region, ios-runtime-build, ios-metal-presentation,
ios-guest-memory, stream-large-disc-images, ios-gpu-timing,
sdl-display-pixel-density, integer-resolve-destinations,
readback-size-limit, idle-yield-sleep, guest-memory-uploads,
pause-gpu-while-inactive, resolve-to-texture, no-placeholder-pipelines,
reset-gpu-ring, memexport-readback, stream-large-packages.
Ours so far: 0001-ios-platform (ios-runtime-build subset, regenerated
against v0.13.1 0834472, git apply --check verified 2027-01-02);
0002-ios-moltenvk-static (static libMoltenVK.a via
REXGLUE_IOS_MOLTENVK_LIBRARY, no macOS Vulkan SDK dylib; run #26
configure failure, apply-verified after 0001 on pristine v0.13.1);
0003-ios-mach-vm-region (REX_PLATFORM_IOS + vm_region_64; run #27
mach_vm.h/mach_vm_region macOS-only, apply-verified after 0001+0002).
Rest: re-derive one by one in private CI as build errors surface;
0004-ios-vulkan-moltenvk-loader (first iOS loader candidate =
Frameworks/libMoltenVK.dylib dynamic MoltenVK; Claude pivot
2027-01-02 rexgpu-xenos-vulkan+MoltenVK, XeniOS/metal-glue removed,
apply-verified after 0001+0002+0003). playable:false.
