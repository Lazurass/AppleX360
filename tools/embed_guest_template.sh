#!/bin/sh
# Embed the guest player shell into the builder app as
# GuestTemplate.app — the CI step that lights up on-device
# packaging (OnDevicePackage.swift looks for
# Bundle.main/GuestTemplate.app, else Documents/GuestTemplate.app).
#
# Plan (docs/PACKAGE.md has the exact workflow snippet):
#   1. Build guest/ unsigned (XcodeGen + xcodebuild, iphoneos),
#      or take --guest-app PREBUILT.app.
#   2. Verify the template: Info.plist parses, executable present
#      + exec bit, guest bundle id, and NO game code/data inside
#      (no GameData/, basefile.pe, lifted-*.c, default.xex) —
#      the template ships in every builder IPA.
#   3. Strip _CodeSignature / embedded.mobileprovision (builder
#      is unsigned; the install-time signer re-signs nested too,
#      and MUST keep both entitlements — see Guest.entitlements).
#   4. Stamp AX360Template.json (provenance: commit, playable
#      false, compiled guest code false) inside the template.
#   5. Copy atomically into <Builder.app>/GuestTemplate.app
#      (staging dir + verify + move; a failed embed never leaves
#      a half template), then verify the embedded copy.
#
# Honest scope: the template is the bare Metal shell. It contains
# no compiled guest code (applex360_boot absent = honest STOP in
# GuestBoot.swift), so on-device packaged IPAs stay stamped
# playable:false until Compile lands (Mac/CI clang or ARM64
# backend). Embedding only removes the "no guest template" STOP.
#
# Usage:
#   tools/embed_guest_template.sh --builder-app AppleX360.app
#       [--guest-app Guest.app]   prebuilt shell (Linux-testable)
#       [--verify-only]           check embedded template, no write
#       [--dry-run]               print plan, write nothing
#       [--force]                 replace an existing template
# Exit: 0 embedded/verified, 2 stop (reason printed).
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILDER=""; GUEST=""; VERIFY_ONLY=0; DRY=0; FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --builder-app) BUILDER=$2; shift 2 ;;
    --guest-app) GUEST=$2; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) sed -n '2,35p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ -n "$BUILDER" ] || { echo "STOP: --builder-app APP required" >&2; exit 2; }
[ -d "$BUILDER" ] || { echo "STOP: no such builder app: $BUILDER" >&2; exit 2; }
case "$BUILDER" in
  *.app) ;;
  *) echo "STOP: --builder-app must be a .app bundle" >&2; exit 2 ;;
esac
[ -f "$BUILDER/Info.plist" ] || {
  echo "STOP: $BUILDER has no Info.plist (not a built app?)" >&2; exit 2; }
DEST="$BUILDER/GuestTemplate.app"

# verify_template DIR: plist parses, executable + exec bit,
# guest bundle id, no game code/data, no signature. Python for
# plist parsing (binary plists included); no heredoc-in-$() so
# macOS bash 3.2 stays happy.
verify_template() {
  python3 - "$1" <<'PYEOF'
import os, plistlib, sys
app = sys.argv[1]
def stop(msg):
    print("STOP: template verify: " + msg, file=sys.stderr)
    sys.exit(2)
if not os.path.isdir(app):
    stop("not a directory: " + app)
plist = os.path.join(app, "Info.plist")
if not os.path.isfile(plist):
    stop("no Info.plist in " + app)
try:
    with open(plist, "rb") as f:
        info = plistlib.load(f)
except Exception as exc:
    stop("Info.plist unreadable: %s" % exc)
exe = info.get("CFBundleExecutable")
if not exe or not os.path.isfile(os.path.join(app, exe)):
    stop("CFBundleExecutable %r missing" % (exe,))
if not os.access(os.path.join(app, exe), os.X_OK):
    stop("executable %r lost its exec bit" % (exe,))
bundle = info.get("CFBundleIdentifier") or ""
if not bundle.startswith("com.lazura.applex360.guest"):
    stop("bundle id %r is not the guest shell "
         "(com.lazura.applex360.guest*)" % (bundle,))
for junk in ("_CodeSignature", "embedded.mobileprovision"):
    if os.path.exists(os.path.join(app, junk)):
        stop("still carries " + junk +
             "; unsigned template must not pretend signed")
# Taint guard: template ships in every builder IPA.
for root, dirs, files in os.walk(app):
    for name in dirs + files:
        if name in ("GameData", "basefile.pe", "default.xex",
                     "GuestCode.dylib", "imports.bin") or \
                (name.startswith("lifted-") and name.endswith(".c")):
            stop("game code/data inside template: " +
                 os.path.join(root, name))
total = sum(os.path.getsize(os.path.join(r, f))
            for r, _, fs in os.walk(app) for f in fs)
print("template ok: %s bundle=%s exe=%s bytes=%d"
      % (app, bundle, exe, total))
PYEOF
}

if [ "$VERIFY_ONLY" = 1 ]; then
  [ -d "$DEST" ] || {
    echo "STOP: no GuestTemplate.app embedded in $BUILDER" >&2
    echo "CI must run tools/embed_guest_template.sh before zipping" >&2
    echo "the builder IPA (docs/PACKAGE.md). Package stays orange." >&2
    exit 2; }
  verify_template "$DEST" || exit 2
  echo "embedded template verified (bare shell, playable:false)"
  exit 0
fi

if [ "$DRY" = 1 ]; then
  if [ -n "$GUEST" ]; then
    echo "dry-run plan: verify $GUEST -> strip signature -> stamp"
  else
    echo "dry-run plan: xcodegen+xcodebuild guest/ (Mac only) ->"
    echo "  verify -> strip signature -> stamp"
  fi
  echo "  -> atomic copy to $DEST -> verify embedded copy"
  echo "nothing written"
  exit 0
fi

if [ -e "$DEST" ] && [ "$FORCE" != 1 ]; then
  echo "STOP: $DEST already exists (use --force to replace)" >&2
  exit 2
fi

STAGE=$(mktemp -d /tmp/applex360-template-XXXXXX) || exit 2
trap 'rm -rf "$STAGE"' EXIT INT TERM

if [ -z "$GUEST" ]; then
  [ "$(uname -s)" = "Darwin" ] || {
    echo "STOP: building guest/ needs a Mac/CI (iphoneos SDK +" >&2
    echo "xcodebuild). Pass --guest-app PREBUILT.app elsewhere." >&2
    echo "No fake template." >&2
    exit 2; }
  command -v xcodegen >/dev/null 2>&1 || {
    echo "STOP: xcodegen not found (brew install xcodegen)" >&2; exit 2; }
  cp -R "$ROOT/guest" "$STAGE/guest"
  (cd "$STAGE/guest" && xcodegen generate >/dev/null) || exit 2
  xcodebuild -project "$STAGE/guest/Guest.xcodeproj" -scheme Guest \
    -sdk iphoneos -configuration Release \
    -derivedDataPath "$STAGE/derived" \
    CODE_SIGNING_ALLOWED=NO build >"$STAGE/xcodebuild.log" 2>&1 || {
      echo "STOP: guest shell build failed; log tail:" >&2
      grep -E "error:|warning: .*error" "$STAGE/xcodebuild.log" \
        | head -20 | while IFS= read -r line; do
          echo "::error::$line" >&2; done
      tail -40 "$STAGE/xcodebuild.log" >&2; exit 2; }
  GUEST=$(find "$STAGE/derived" -name 'Guest.app' -maxdepth 6 | head -1)
  [ -n "$GUEST" ] || { echo "STOP: Guest.app not produced" >&2; exit 2; }
  echo "guest shell built: $GUEST"
fi

[ -d "$GUEST" ] || { echo "STOP: no such guest app: $GUEST" >&2; exit 2; }
# Refuse embedding the builder into itself / a template into itself.
case "$(CDPATH= cd -- "$GUEST" && pwd)" in
  "$(CDPATH= cd -- "$BUILDER" && pwd)"|"$DEST")
    echo "STOP: guest app is the builder/template itself" >&2; exit 2 ;;
esac

# Stage a copy; never mutate the source guest app.
cp -R "$GUEST" "$STAGE/GuestTemplate.app" || exit 2
rm -rf "$STAGE/GuestTemplate.app/_CodeSignature" \
       "$STAGE/GuestTemplate.app/embedded.mobileprovision"
verify_template "$STAGE/GuestTemplate.app" || exit 2

# Provenance stamp: travels with the template into packaged
# guest IPAs (harmless extra file, honest status).
COMMIT=${GITHUB_SHA:-}
[ -n "$COMMIT" ] || COMMIT=$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)
python3 - "$STAGE/GuestTemplate.app/AX360Template.json" "$COMMIT" <<'PYEOF'
import json, sys
stamp = {
    "format": 1,
    "template": "GuestTemplate.app (bare guest shell)",
    "commit": sys.argv[2],
    "playable": False,
    "compiled_guest_code": False,
    "note": "No applex360_boot linked; on-device packaged IPAs "
            "are export-only until Compile lands on Mac/CI or "
            "the ARM64 backend exists.",
    "signer_must_keep": [
        "com.apple.developer.kernel.extended-virtual-addressing",
        "com.apple.developer.kernel.increased-memory-limit",
    ],
}
with open(sys.argv[1], "w") as f:
    json.dump(stamp, f, indent=2, sort_keys=True)
PYEOF

# Atomic-ish install: stage inside the builder bundle, verify,
# then move into place. Previous template survives any failure
# before the final move (with --force it is swapped last).
rm -rf "$BUILDER/.GuestTemplate.staging"
cp -R "$STAGE/GuestTemplate.app" "$BUILDER/.GuestTemplate.staging" || exit 2
verify_template "$BUILDER/.GuestTemplate.staging" || {
  rm -rf "$BUILDER/.GuestTemplate.staging"; exit 2; }
rm -rf "$DEST"
mv "$BUILDER/.GuestTemplate.staging" "$DEST" || exit 2
verify_template "$DEST" || exit 2
echo "embedded: $DEST"
echo "on-device Package can now produce the unsigned guest IPA"
echo "(adhoc-export, playable:false; Compile still Mac/CI)."
exit 0
