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
#   4. Stamp AX360Template.json format 2 (provenance: commit,
#      builder/template commit, runtime_build_id = sha256 of
#      the guest executable, dispatch_format_version 2, playable
#      false, compiled guest code false) inside the template.
#      OnDevicePackage + GuestBoot validate/read this stamp;
#      a stale or unstamped template must never package/boot
#      silently (beta99-102 version-skew crash).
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

# verify_template DIR [require-stamp]: plist parses, executable
# + exec bit, guest bundle id, no game code/data, no signature,
# and stamp provenance. A present AX360Template.json must always
# be a valid format-2 stamp; an absent stamp is allowed only in
# the pre-stamp stage (no second arg). Post-stamp and
# --verify-only paths pass require-stamp, so the embedded copy
# can never be unstamped/stale. Python for plist parsing
# (binary plists included); no heredoc-in-$() so macOS bash 3.2
# stays happy.
verify_template() {
  python3 - "$1" "${2:-}" <<'PYEOF'
import json, os, plistlib, re, sys
app = sys.argv[1]
require_stamp = len(sys.argv) > 2 and sys.argv[2] == "require-stamp"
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
# Stamp provenance: present stamp must be format 2 with a
# known commit, dispatch_format_version 2 and a sha256
# runtime_build_id; absent stamp only pre-stamp.
stamp_path = os.path.join(app, "AX360Template.json")
stamp_info = "stamp=absent(pre-stamp)"
if os.path.isfile(stamp_path):
    try:
        with open(stamp_path) as f:
            stamp = json.load(f)
    except Exception as exc:
        stop("AX360Template.json unreadable: %s" % exc)
    if not isinstance(stamp, dict):
        stop("AX360Template.json is not a JSON object")
    if stamp.get("format") != 2:
        stop("stale template stamp: format %r != 2; rebuild "
             "the guest template with the current builder"
             % (stamp.get("format"),))
    if stamp.get("dispatch_format_version") != 2:
        stop("stale template stamp: dispatch_format_version "
             "%r != 2" % (stamp.get("dispatch_format_version"),))
    commit = stamp.get("commit")
    if not isinstance(commit, str) or not commit \
            or commit == "unknown":
        stop("template stamp commit %r is missing/unknown; "
             "provenance must name the CI checkout" % (commit,))
    runtime_id = stamp.get("runtime_build_id")
    if not isinstance(runtime_id, str) \
            or not re.fullmatch(r"[0-9a-fA-F]{64}", runtime_id):
        stop("template stamp runtime_build_id %r is not a "
             "sha256 hex digest" % (runtime_id,))
    stamp_info = "stamp=format2 commit=%s runtime=%s" \
        % (commit[:12], runtime_id[:12])
elif require_stamp:
    stop("AX360Template.json missing; embedded template must "
         "carry a format-2 provenance stamp")
total = sum(os.path.getsize(os.path.join(r, f))
            for r, _, fs in os.walk(app) for f in fs)
print("template ok: %s bundle=%s exe=%s bytes=%d %s"
      % (app, bundle, exe, total, stamp_info))
PYEOF
}

if [ "$VERIFY_ONLY" = 1 ]; then
  [ -d "$DEST" ] || {
    echo "STOP: no GuestTemplate.app embedded in $BUILDER" >&2
    echo "CI must run tools/embed_guest_template.sh before zipping" >&2
    echo "the builder IPA (docs/PACKAGE.md). Package stays orange." >&2
    exit 2; }
  verify_template "$DEST" require-stamp || exit 2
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
# Pre-stamp verify: absent stamp allowed here only; a present
# stamp must already be valid format 2.
verify_template "$STAGE/GuestTemplate.app" || exit 2

# Provenance stamp format 2: travels with the template into
# packaged guest IPAs. Builder and template come from the same
# CI checkout, so builder_commit == template_commit == commit;
# runtime_build_id pins the exact guest executable bytes.
# OnDevicePackage refuses a template whose stamp is not this.
COMMIT=${GITHUB_SHA:-}
[ -n "$COMMIT" ] || COMMIT=$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)
case "$COMMIT" in
  ""|unknown)
    echo "STOP: cannot determine checkout commit for template" >&2
    echo "stamp (GITHUB_SHA unset, git rev-parse failed);" >&2
    echo "refusing to embed an unprovenanced template" >&2
    exit 2 ;;
esac
python3 - "$STAGE/GuestTemplate.app" "$COMMIT" <<'PYEOF' || exit 2
import hashlib, json, os, plistlib, sys
app, commit = sys.argv[1], sys.argv[2]
with open(os.path.join(app, "Info.plist"), "rb") as f:
    exe = plistlib.load(f)["CFBundleExecutable"]
hasher = hashlib.sha256()
with open(os.path.join(app, exe), "rb") as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        hasher.update(chunk)
stamp = {
    "format": 2,
    "dispatch_format_version": 2,
    "template": "GuestTemplate.app (bare guest shell)",
    "commit": commit,
    "template_commit": commit,
    "builder_commit": commit,
    "runtime_build_id": hasher.hexdigest(),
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
with open(os.path.join(app, "AX360Template.json"), "w") as f:
    json.dump(stamp, f, indent=2, sort_keys=True)
print("stamped: commit=%s runtime_build_id=%s"
      % (commit[:12], stamp["runtime_build_id"][:12]))
PYEOF

# Atomic-ish install: stage inside the builder bundle, verify,
# then move into place. Previous template survives any failure
# before the final move (with --force it is swapped last).
rm -rf "$BUILDER/.GuestTemplate.staging"
cp -R "$STAGE/GuestTemplate.app" "$BUILDER/.GuestTemplate.staging" || exit 2
verify_template "$BUILDER/.GuestTemplate.staging" require-stamp || {
  rm -rf "$BUILDER/.GuestTemplate.staging"; exit 2; }
rm -rf "$DEST"
mv "$BUILDER/.GuestTemplate.staging" "$DEST" || exit 2
verify_template "$DEST" require-stamp || exit 2
echo "embedded: $DEST"
echo "on-device Package can now produce the unsigned guest IPA"
echo "(adhoc-export, playable:false; Compile still Mac/CI)."
exit 0
