#!/bin/sh
# Package the unsigned guest IPA on Mac/CI.
#
# Flow: validate compile-export bundle -> compile lifted C for iOS
# (tools/compile_lifted.sh --ios) -> build guest shell with the
# objects linked (XcodeGen + xcodebuild, unsigned) -> inject
# GameData/basefile.pe + BUILD-MANIFEST.json + entitlements ->
# zip Payload/*.app into an unsigned IPA and verify its structure.
#
# Honest scope: packaging != playable. Raster/fetch and remaining
# HLE are not built; loud stubs abort at boot by design. The IPA
# contains the user's game code/data — never commit it, and refuse
# to write it inside this repo unless --allow-in-repo is given.
# Signing is external; the signer MUST keep both entitlements.
#
# Usage:
#   tools/package_guest_ipa.sh --export DIR --out Guest-unsigned.ipa
#     [--title NAME] [--bundle-id ID] [--game-data DIR]
#     [--jobs N] [--opt 0|1|2] [--weak-stubs] [--skip-compile]
#     [--app PREBUILT.app] [--dry-run] [--force] [--allow-in-repo]
# --app packages a prebuilt guest .app (skips compile+xcodebuild;
# works on Linux too, used by tests). Exit: 0 packaged, 2 stop.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
EXPORT=""; OUT=""; TITLE=""; BUNDLE_ID=""; GAME_DATA=""
JOBS=8; OPT=1; WEAK=0; SKIP_COMPILE=0; APP=""; DRY=0; FORCE=0
ALLOW_IN_REPO=0
while [ $# -gt 0 ]; do
  case "$1" in
    --export) EXPORT=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --title) TITLE=$2; shift 2 ;;
    --bundle-id) BUNDLE_ID=$2; shift 2 ;;
    --game-data) GAME_DATA=$2; shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    --opt) OPT=$2; shift 2 ;;
    --weak-stubs) WEAK=1; shift ;;
    --skip-compile) SKIP_COMPILE=1; shift ;;
    --app) APP=$2; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    --force) FORCE=1; shift ;;
    --allow-in-repo) ALLOW_IN_REPO=1; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ -n "$EXPORT" ] || { echo "STOP: --export DIR required" >&2; exit 2; }
[ -n "$OUT" ] || [ "$DRY" = 1 ] || { echo "STOP: --out IPA required" >&2; exit 2; }

# Validate the bundle first (catches partial copies before CI burns).
PYTHONPATH="$ROOT" python3 -m x360.package --export "$EXPORT" --dry-run \
  >/dev/null || exit 2
echo "export bundle ok: $EXPORT"

if [ "$DRY" = 1 ]; then
  echo "dry-run plan: compile --ios -> guest shell + objects -> $OUT"
  echo "nothing written"
  exit 0
fi

# Taint guard: the IPA contains game code/data; keep it out of git.
case "$(CDPATH= cd -- "$(dirname -- "$OUT")" 2>/dev/null && pwd)/$(basename -- "$OUT")" in
  "$ROOT"/*)
    if [ "$ALLOW_IN_REPO" != 1 ]; then
      echo "STOP: --out is inside the repo; guest IPA contains game" >&2
      echo "code/data and must never be committed (--allow-in-repo" >&2
      echo "only if you know exactly why)" >&2
      exit 2
    fi ;;
esac

COMPILED=0
if [ -n "$APP" ]; then
  [ "$SKIP_COMPILE" = 1 ] && COMPILED=1
  echo "packaging prebuilt app: $APP (compiled=$COMPILED)"
else
  [ "$(uname -s)" = "Darwin" ] || {
    echo "STOP: building the guest .app needs a Mac/CI (iphoneos" >&2
    echo "SDK + xcodebuild). Export is valid; run this there, or" >&2
    echo "pass --app PREBUILT.app. No fake IPA." >&2
    exit 2
  }
  command -v xcodegen >/dev/null 2>&1 || {
    echo "STOP: xcodegen not found (brew install xcodegen)" >&2; exit 2; }
  if [ "$SKIP_COMPILE" != 1 ]; then
    WEAKFLAG=""; [ "$WEAK" = 1 ] && WEAKFLAG="--weak-stubs"
    # shellcheck disable=SC2086
    sh "$ROOT/tools/compile_lifted.sh" --dir "$EXPORT" --ios \
      --jobs "$JOBS" --opt "$OPT" $WEAKFLAG || exit 2
  fi
  ls "$EXPORT"/obj/*.o >/dev/null 2>&1 || {
    echo "STOP: no objects in $EXPORT/obj (compile first)" >&2; exit 2; }
  COMPILED=1

  STAGE=$(mktemp -d /tmp/applex360-guest-XXXXXX)
  trap 'rm -rf "$STAGE"' EXIT INT TERM
  cp -R "$ROOT/guest" "$STAGE/guest"
  # Stamp title / bundle id into the staged shell only.
  if [ -n "$TITLE" ]; then
    sed -i '' "s/static let gameTitle = \".*\"/static let gameTitle = \"$TITLE\"/" \
      "$STAGE/guest/Sources/Guest/GuestApp.swift"
  fi
  if [ -n "$BUNDLE_ID" ]; then
    sed -i '' "s/PRODUCT_BUNDLE_IDENTIFIER: .*/PRODUCT_BUNDLE_IDENTIFIER: $BUNDLE_ID/" \
      "$STAGE/guest/project.yml"
  fi
  # Link every lifted/runtime/hle object explicitly (no glob in
  # Xcode build settings). -all_load keeps dispatch-referenced
  # sub_ symbols from being dead-stripped; -Wl,-export_dynamic
  # keeps applex360_boot visible to GuestBoot dlsym in Release.
  OBJECTS=$(ls "$EXPORT"/obj/*.o | tr '\n' ' ')
  cat >> "$STAGE/guest/project.yml" <<EOF
        OTHER_LDFLAGS: "\$(inherited) -all_load -Wl,-export_dynamic $OBJECTS -lm -lc++"
EOF
  (cd "$STAGE/guest" && xcodegen generate >/dev/null) || exit 2
  xcodebuild -project "$STAGE/guest/Guest.xcodeproj" -scheme Guest \
    -sdk iphoneos -configuration Release \
    -derivedDataPath "$STAGE/derived" \
    CODE_SIGNING_ALLOWED=NO build >"$STAGE/xcodebuild.log" 2>&1 || {
      echo "STOP: guest shell build failed; log tail:" >&2
      tail -40 "$STAGE/xcodebuild.log" >&2; exit 2; }
  APP=$(find "$STAGE/derived" -name 'Guest.app' -maxdepth 6 | head -1)
  [ -n "$APP" ] || { echo "STOP: Guest.app not produced" >&2; exit 2; }
  echo "guest shell built: $APP"
fi

set -- --export "$EXPORT" --app "$APP" --out "$OUT"
[ -n "$TITLE" ] && set -- "$@" --title "$TITLE"
[ -n "$BUNDLE_ID" ] && set -- "$@" --bundle-id "$BUNDLE_ID"
[ -n "$GAME_DATA" ] && set -- "$@" --game-data "$GAME_DATA"
[ "$COMPILED" = 1 ] && set -- "$@" --compiled
[ "$FORCE" = 1 ] && set -- "$@" --force
PYTHONPATH="$ROOT" python3 -m x360.package "$@"
