#!/bin/sh
# AppleX360 M1 codegen pipeline — runs ONLY in the user's PRIVATE repo.
#
# Inputs (private repo checkout):
#   game/default.xex          user's own dump executable (never public)
#   game/manifest.toml        from rexglue/tools/auto_manifest.py
#   game/reference-addresses.toml
#   game/profile.json
#   rexglue/PINS.toml         pinned toolchain (public, copied in)
# Output: build/Guest-unsigned.ipa (private artifact; generated C++ is a
# game derivative and must never be committed or published).
#
# Every unproven stage fails loudly. playable:false until M2 device boot.
# Invoke as: sh tools/rexglue_codegen.sh
set -eu
cd "$(dirname "$0")/.."

fail() { echo "::error::rexglue_codegen: $1"; exit 1; }

XEX="${XEX:-game/default.xex}"
PROFILE="${PROFILE:-game/profile.json}"
MANIFEST="${MANIFEST:-game/manifest.toml}"
[ -f "$XEX" ] || fail "missing $XEX (user supplies own dump in private repo)"
[ -f "$PROFILE" ] || fail "missing $PROFILE (run auto_manifest first)"
[ -f "$MANIFEST" ] || fail "missing $MANIFEST (run auto_manifest first)"
[ -f rexglue/PINS.toml ] || fail "missing rexglue/PINS.toml"

echo "== verify inputs =="
python3 rexglue/tools/verify_inputs.py --xex "$XEX" --profile "$PROFILE"

echo "== pinned toolchain =="
# Pins are data; script refuses to float to latest (0.16.1 breaks recipe).
grep -q 'sdk_version = "0.13.1"' rexglue/PINS.toml || fail "ReXGlue pin != 0.13.1; re-prove recipe before bumping"
command -v git >/dev/null || fail "git required"
command -v cmake >/dev/null || fail "cmake required (macOS runner)"
command -v xcrun >/dev/null || fail "Xcode required (macOS runner)"

mkdir -p build/toolchain
if [ ! -d build/toolchain/rexglue-sdk ]; then
  git clone --depth 1 --branch v0.13.1 https://github.com/rexglue/rexglue-sdk build/toolchain/rexglue-sdk \
    || git clone --depth 1 --branch 0.13.1 https://github.com/rexglue/rexglue-sdk build/toolchain/rexglue-sdk \
    || fail "cannot fetch pinned ReXGlue 0.13.1 (tag name unverified; fix pin fetch, do not float to latest)"
fi
if [ ! -d build/toolchain/XeniOS ]; then
  git clone https://github.com/xenios-jp/XeniOS build/toolchain/XeniOS \
    || fail "cannot fetch XeniOS"
  (cd build/toolchain/XeniOS && git checkout 0761cac73829cbb7dc2b85ba4060fe01e6d4bb27) \
    || fail "cannot checkout pinned XeniOS commit"
fi

echo "== codegen =="
# rexglue tool is GPL-2.0+ build tool only: built/used here, never
# vendored into AppleX360 or shipped in the guest IPA.
if [ -z "${REXGLUE_TOOL:-}" ]; then
  fail "REXGLUE_TOOL unset: M1 proof must wire the pinned rexglue codegen binary build; refusing to guess its build system"
fi
[ -x "$REXGLUE_TOOL" ] || fail "REXGLUE_TOOL not executable: $REXGLUE_TOOL"
mkdir -p build/generated
"$REXGLUE_TOOL" --manifest "$MANIFEST" --xex "$XEX" --out build/generated \
  || fail "rexglue codegen failed (see log; manual functions may be needed for this title)"

echo "== compile guest =="
if [ -z "${GUEST_BUILD_CMD:-}" ]; then
  fail "GUEST_BUILD_CMD unset: M1 proof must wire runtime+XeniOS Metal compile (-O1, iPhoneOS arm64); refusing to fake a guest IPA"
fi
sh -c "$GUEST_BUILD_CMD" || fail "guest compile failed"
[ -f build/Guest-unsigned.ipa ] || fail "guest compile produced no build/Guest-unsigned.ipa"
ls -l build/Guest-unsigned.ipa
echo "M1 guest IPA built (private, unsigned, playable:false until device boot)"
