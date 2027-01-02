# ReXGlue 0.13.1 iOS build recipe — verified research 2027-01-02

Facts from public sources; no ibuhs/PortLibrary glue or patch code copied
(unlicensed). Docs site is newer than 0.13.1 — newer-only keys marked.
Sources: docs.rexglue.com/reference/{manifest,cmake}, github.com/ibuhs/
SleepingDogsiOS (+manifest/CMakeLists), KhronosGroup/MoltenVK v1.4.2,
mattedwards78/NBAJamiOS (XeniOS steps), portlibrary.com/port/deadpool-ios,
BanhMi93P/deadpool-nx, hedge-dev/XenonRecomp.

## Manifest schema (correction)
`[project]` name/sdk_version/game_root; `[entrypoint]` file_path,
out_directory_path, `setjmp_address`/`longjmp_address` inside entrypoint.
Manual functions = keyed table, codegen finds ends:
`[entrypoint.functions]` / `0x82001234 = {}` (or size/end/name/parent).
There is NO `[[functions]]` array (that's XenonRecomp) and no
reference-addresses.toml format in ReXGlue. auto_manifest fixed to emit
the verified schema. Optional: [[modules]], includes, [shim], [addresses],
[[switch_tables]], [[midasm_hook]], bool flags (skip_lr etc.).

## Runtime iPhoneOS
Released libs are macOS. Clone `--branch v0.13.1 --recurse-submodules`,
apply runtime patches, Ninja configure (no iOS preset/toolchain file):
CMAKE_SYSTEM_NAME=iOS, iphoneos, arm64, deployment 18.0, Release,
TRY_COMPILE STATIC_LIBRARY, MACOSX_BUNDLE=OFF, REXGLUE_BUILD_TESTS=OFF,
REXGLUE_ENABLE_TRACY=OFF, Iconv_IS_BUILT_IN=OFF +
Iconv_LIBRARY=$SDK/usr/lib/libiconv.tbd,
REXGLUE_IOS_MOLTENVK_LIBRARY=<static libMoltenVK.a> (var presumably from
patch 0002, unverified upstream). Targets: rexapp rexxam rexxbdm
rexfilesystem rexapu rexhid rexui rexgpu-xenos-vulkan + rexapu/rexhid/
rexui-sdl3 (SDL3 = thirdparty submodule). Output .dylib modules in
out/ios-arm64. Recipe applies 17 runtime patches (0001 darwin-vm-region
… 0017 stream-large-packages; several Vulkan-fallback-only). Patches
retain upstream BSD-3 notice per ibuhs README, but no standalone license
found — AppleX360 does not vendor them; private CI applies only patches
present in rexglue/patches/ (own/BSD-noticed). Minimal Metal-only subset
unverified. This is the biggest remaining M1 unknown.

## MoltenVK 1.4.2
Release tarball MoltenVK-ios.tar; static slice
static/MoltenVK.xcframework/ios-arm64/libMoltenVK.a linked directly
(not xcframework embedding). Vulkan headers via rexglue thirdparty.
Script auto-downloads if MOLTENVK_IOS unset. Min iOS 15; we deploy 18.

## XeniOS Metal driver @0761cac
No cmake target in ports: build-ios.sh compiles XeniOS graphics sources
against shim headers -> librexgpu-xenos-metal.dylib; driver needs iOS 26,
Vulkan/MoltenVK fallback below. XeniOS itself: slang+fetchdata, host
xenia-shader-cc build first, then iOS Ninja deploy 26.0 with
XENIA_IOS_HOST_SHADER_COMPILER; targets xenia-gpu-metal xenia-ui-metal
xenia-ui xenia-base glslang-spirv fmt snappy xxhash zlib-ng.
Our metal-glue is original; driver build script remains ours to write
(private CI), LOCAL_TITLE_METAL_DRIVER/XENIOS_BUILD accepted meanwhile.

## Guest app CMake
Codegen emits sources.cmake, <proj>_init.cpp (kPPCImageConfig),
<proj>_register.cpp, <proj>_recomp.N.cpp. Generated C++ = OBJECT lib,
C++23, REX_PHYSICAL_OFFSET_IN_CODE=1, -fno-char8_t -fno-strict-aliasing,
-O1 (REXGLUE_RECOMP_OPTIMIZATION=O1). App MACOSX_BUNDLE links runtime
dylibs (rexbase rexppc rexapp rexkernel rexxam rexxbdm SDL3.0
rexgpu-xenos-vulkan in ports) + frameworks; runtime modules + Metal
driver copied to Frameworks/, rpath @executable_path/Frameworks.
guest-app/CMakeLists.txt updated accordingly. Entitlement: increased
memory limit only (verified); extended VA unverified in ports.
ISO import: verified full ISO copied to app Documents, Play after check.

## deadpool-nx
BanhMi93P/deadpool-nx (GPL-3.0) is PortLibrary's cited function-data
source for Deadpool-iOS; panalexeu/deadpool-nx older (rexglue v0.10).
Exact file/count unverified publicly. GPL-3: do not copy tables into
AppleX360 without license decision. Our auto-manifest + per-hash profile
feedback loop is the generic path; Deadpool pin stays data-only.

## Still unverified / next
Runtime patch set (own/BSD-noticed equivalents), REXGLUE_IOS_MOLTENVK_
LIBRARY origin, thirdparty versions at v0.13.1, build-ios.sh internals,
GitHub Actions macOS adaptation, iPhone performance. playable:false.
