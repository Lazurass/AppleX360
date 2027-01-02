#!/bin/sh
# Private guest build entry (workflow_dispatch). Game files live in game/
# (default.xex or b64 chunks), private only. Template: copy into your
# own private repo with rexglue/ + tools/rexglue_codegen.sh.
# Invoke as: sh rexglue/private-ci/build-guest.sh [game] [config]
set -eu
cd "$(dirname "$0")/../.."
echo "build-guest game=${1:-deadpool} config=${2:-Release}"
# Reassemble chunked xex if needed (connector uploads are size-capped).
if [ ! -f game/default.xex ] && ls game/default.xex.b64.part* >/dev/null 2>&1; then
  cat game/default.xex.b64.part* | base64 -d > game/default.xex
  echo "reassembled game/default.xex: $(wc -c < game/default.xex) bytes"
  shasum -a 256 game/default.xex || sha256sum game/default.xex
fi
[ -f game/default.xex ] || { echo "::error::build-guest: missing game/default.xex"; exit 1; }
# ALWAYS regenerate manifest/profile, overwriting any committed copies.
# A stale committed manifest must never shadow generator fixes
# (private run #22: old hyphenated [project].name survived the
# auto_manifest fix because generation was generate-if-missing).
python3 - <<'PY'
import json, hashlib, pathlib
sha = hashlib.sha256(pathlib.Path("game/default.xex").read_bytes()).hexdigest()
pin = None
for f in pathlib.Path("rexglue/profiles").glob("*.json"):
    if f.name == "schema.json": continue
    d = json.loads(f.read_text())
    if d.get("xex_sha256", "").lower() == sha: pin = d
if not pin: raise SystemExit(f"no profile pin for xex sha256 {sha}")
pathlib.Path("/tmp/info.json").write_text(json.dumps(
    {"title_id": pin["title_id"], "xex_sha256": sha}))
print("pin matched", pin["title_id"], sha)
PY
python3 rexglue/tools/auto_manifest.py /tmp/info.json \
  --profiles rexglue/profiles --out game
# Loud guard: [project].name must be a valid identifier.
grep -Eq '^name = "[A-Za-z_][A-Za-z0-9_]*"$' game/manifest.toml || {
  echo "::error::build-guest: manifest [project].name is not a valid identifier:"
  grep '^name =' game/manifest.toml || true
  exit 1
}
grep '^name =' game/manifest.toml
ls -l game/
sh tools/rexglue_codegen.sh
mkdir -p out/guest
cp build/Guest-unsigned.ipa out/guest/
ls -l out/guest/
