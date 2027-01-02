#!/usr/bin/env python3
"""M1 input verification for the private-CI codegen pipeline.

Runs in the USER'S private repo before codegen. Verifies the supplied
default.xex identity (sha256) against the auto-manifest profile and
refuses mismatches loudly. Emits no game code; addresses/hashes only.
playable:false until a guest boots on device (M2+).
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def verify(xex: Path, profile: dict, iso: Path | None = None) -> list[str]:
    errors = []
    if not xex.is_file():
        return [f"default.xex not found: {xex}"]
    data_head = xex.read_bytes()[:4]
    if data_head != b"XEX2":
        errors.append(f"not an XEX2 executable (magic {data_head!r})")
    want = str(profile.get("xex_sha256", "")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        errors.append("profile xex_sha256 missing/invalid")
    else:
        got = sha256_file(xex)
        if got != want:
            errors.append(f"xex sha256 mismatch: got {got} want {want} "
                          "(wrong game/revision/TU; regenerate manifest)")
    # ISO identity: streaming sha256 (1 MiB chunks, never whole image
    # in memory). Checked only when profile carries iso_sha256.
    want_iso = str(profile.get("iso_sha256", "")).lower()
    if want_iso:
        if iso is None or not iso.is_file():
            errors.append("profile iso_sha256 present but --iso missing/not a file")
        elif sha256_file(iso) != want_iso:
            errors.append("iso sha256 mismatch (wrong dump/revision)")
    title = str(profile.get("title_id", ""))
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", title):
        errors.append("profile title_id missing/invalid")
    return errors

def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--xex", required=True)
    ap.add_argument("--profile", required=True, help="profile.json from auto_manifest")
    ap.add_argument("--iso", help="optional original ISO, streaming-hashed")
    a = ap.parse_args(argv)
    profile = json.loads(Path(a.profile).read_text())
    errors = verify(Path(a.xex), profile, Path(a.iso) if a.iso else None)
    if errors:
        for e in errors:
            print(f"::error::verify_inputs: {e}")
        return 1
    print(f"inputs OK title={profile['title_id']} sha256={profile['xex_sha256'][:12]}... playable:false")
    return 0

if __name__ == "__main__":
    sys.exit(main())
