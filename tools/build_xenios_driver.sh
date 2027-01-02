#!/bin/sh
# Build XeniOS Metal driver (librexgpu-xenos-metal.dylib) from pinned
# BSD-3 XeniOS 0761cac. Original script; ibuhs/PortLibrary build-ios.sh
# internals unlicensed/unverified, not copied. Runs in private CI macOS.
# Output path printed on stdout last line. Loud failure, no fake driver.
# Invoke: sh tools/build_xenios_driver.sh [xeniOS-src-dir]
set -eu
cd "$(dirname "$0")/.."
fail() { echo "::error::build_xenios_driver: $1" >&2; exit 1; }
PIN=0761cac73829cbb7dc2b85ba4060fe01e6d4bb27
SRC="${1:-build/toolchain/XeniOS}"
command -v git >/dev/null || fail "git required"
command -v cmake >/dev/null || fail "cmake required"
command -v ninja >/dev/null || fail "ninja required"
command -v xcrun >/dev/null || fail "Xcode required (macOS runner)"
if [ ! -d "$SRC/.git" ]; then
  git clone https://github.com/xenios-jp/XeniOS "$SRC" || fail "cannot fetch XeniOS"
fi
git -C "$SRC" checkout "$PIN" || fail "cannot checkout pinned XeniOS $PIN"
[ "$(git -C "$SRC" rev-parse HEAD)" = "$PIN" ] || fail "XeniOS checkout != pin; refusing floating driver"
git -C "$SRC" submodule update --init --recursive || fail "XeniOS submodules failed"

# Verified recipe shape (docs/REXGLUE-BUILD-RESEARCH.md): host shader
# compiler first, then iOS Ninja deploy 26.0 (Metal driver needs iOS 26;
# Vulkan/MoltenVK fallback below), XENIA_IOS_HOST_SHADER_COMPILER set.
echo "== XeniOS host shader compiler ==" >&2
cmake -S "$SRC" -B "$SRC/build-host" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  || fail "XeniOS host configure failed"
cmake --build "$SRC/build-host" --parallel 3 --target xenia-shader-cc \
  || fail "xenia-shader-cc build failed (target name unverified at pin)"
SHADER_CC=$(find "$SRC/build-host" -name 'xenia-shader-cc' -type f | head -1)
[ -n "$SHADER_CC" ] || fail "xenia-shader-cc not produced"

echo "== XeniOS iOS Metal targets ==" >&2
cmake -S "$SRC" -B "$SRC/build-ios" -G Ninja \
  -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphoneos \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=26.0 \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
  -DXENIA_IOS_HOST_SHADER_COMPILER="$PWD/$SHADER_CC" \
  || fail "XeniOS iOS configure failed"
cmake --build "$SRC/build-ios" --parallel 3 \
  --target xenia-gpu-metal xenia-ui-metal xenia-ui xenia-base \
           glslang-spirv fmt snappy xxhash zlib-ng \
  || fail "XeniOS iOS Metal build failed"

DRIVER=$(find "$SRC" -name 'librexgpu-xenos-metal.dylib' | head -1)
if [ -z "$DRIVER" ]; then
  # Driver dylib link step is ours to prove in private CI; do not fake it.
  fail "Metal targets built but librexgpu-xenos-metal.dylib not produced; driver link step unproven at pin (see docs/REXGLUE-BUILD-RESEARCH.md)"
fi
echo "$DRIVER"
