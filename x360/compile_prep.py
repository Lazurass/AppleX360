"""Compile-test prep: prove an export bundle is ready to compile.

The first real Deadpool compile happens on Mac/CI and will burn
tens of minutes on ~122 chunks / ~407 MB of lifted C. This prep
pass runs first (seconds, plus optional sample syntax compiles)
and catches everything cheap before that burn:

- export completeness (x360.package.validate_export)
- export-manifest.json SHA-256 + size per file (partial/corrupt
  copy out of Files is caught here, not mid-compile)
- compile-manifest.json chunk list == disk, contiguous
  lifted-0.c..lifted-(N-1).c, per-chunk bytes match
- basefile.pe is MZ, runtime.c defines applex360_boot,
  hle.c defines applex360_hle_init (when HLE imports exist)
- host facts: OS, cc, xcodegen/xcrun (iOS compile possible?)
- exact next commands (host compile+link+headless boot, then
  --ios compile, then package)

Honest scope: prep passing means "ready to attempt the compile
test". It does NOT mean the lifted C compiles, links, boots, or
that any game is playable. Coverage != correctness.

Usage:
    python3 -m x360.compile_prep --export DIR
        [--sample N]      syntax-only compile N spread chunks
                          + runtime.c + hle.c first
        [--skip-hashes]   skip SHA-256 verification (faster,
                          weaker; partial copies may slip)
        [--json-out FILE] also write the report as JSON
Exit: 0 ready, 2 stop (reasons printed, never faked green).
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys

from .package import PackageError, sha256_file, validate_export

CHUNK_RE = re.compile(r"^lifted-(\d+)\.c$")


class PrepError(RuntimeError):
    pass


def _read_json(path: str) -> dict:
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise PrepError(f"{os.path.basename(path)} unreadable: {exc}")
    if not isinstance(data, dict):
        raise PrepError(f"{os.path.basename(path)} is not a JSON object")
    return data


def _contains(path: str, needle: bytes) -> bool:
    # runtime.c/hle.c are <1 MB; a plain read is fine and honest.
    try:
        with open(path, "rb") as f:
            return needle in f.read()
    except OSError:
        return False


def verify_export_manifest(export_dir: str, *,
                           verify_hashes: bool = True) -> dict:
    """Check export-manifest.json against disk. Returns facts;
    raises PrepError listing every mismatch found."""
    path = os.path.join(export_dir, "export-manifest.json")
    if not os.path.isfile(path):
        return {"present": False,
                "note": "no export-manifest.json (older export?); "
                        "hash verification skipped, completeness "
                        "still checked via compile-manifest"}
    manifest = _read_json(path)
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise PrepError("export-manifest.json has no files list")
    problems = []
    for entry in entries:
        if not isinstance(entry, dict):
            problems.append(f"bad files entry: {entry!r}")
            continue
        name = entry.get("file")
        if not name or os.path.basename(name) != name:
            problems.append(f"bad file name in manifest: {name!r}")
            continue
        full = os.path.join(export_dir, name)
        if not os.path.isfile(full):
            problems.append(f"manifest file missing on disk: {name}")
            continue
        size = os.path.getsize(full)
        if entry.get("bytes") != size:
            problems.append(
                f"{name}: manifest {entry.get('bytes')} bytes, "
                f"disk {size} bytes (partial copy?)")
            continue
        if verify_hashes:
            digest = sha256_file(full)
            if entry.get("sha256") != digest:
                problems.append(
                    f"{name}: SHA-256 mismatch (corrupt copy?)")
    if problems:
        shown = problems[:10]
        extra = (f" (+{len(problems) - 10} more)"
                 if len(problems) > 10 else "")
        raise PrepError("export manifest mismatch: "
                        + "; ".join(shown) + extra)
    return {
        "present": True,
        "files": len(entries),
        "hashes_verified": verify_hashes,
        "title": manifest.get("title"),
        "region": manifest.get("region"),
        "title_id": manifest.get("titleID"),
        "playable": manifest.get("playable"),
        "functions": manifest.get("functions"),
        "unimplemented": manifest.get("unimplemented"),
    }


def check_chunks(export_dir: str, manifest: dict,
                 chunks: list[str]) -> dict:
    """Chunk set on disk must equal the compile manifest exactly,
    contiguous from 0, with matching byte counts."""
    problems = []
    indices = []
    for name in chunks:
        match = CHUNK_RE.match(name)
        if not match:
            problems.append(f"unexpected chunk name: {name}")
        else:
            indices.append(int(match.group(1)))
    indices.sort()
    if indices != list(range(len(indices))):
        missing = sorted(set(range(max(indices) + 1)) - set(indices)) \
            if indices else []
        problems.append(
            f"chunk indices not contiguous from 0; missing "
            f"{missing[:10]}")
    entries = manifest.get("chunks")
    if isinstance(entries, list) and entries:
        listed = [e.get("file") for e in entries
                  if isinstance(e, dict)]
        if sorted(listed) != sorted(chunks):
            problems.append(
                f"compile-manifest lists {len(listed)} chunks, "
                f"disk has {len(chunks)} (partial or stale copy)")
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = entry.get("file")
            full = os.path.join(export_dir, name or "")
            if name and os.path.isfile(full) \
                    and entry.get("bytes") not in (None, 0) \
                    and entry["bytes"] != os.path.getsize(full):
                problems.append(
                    f"{name}: manifest {entry['bytes']} bytes, "
                    f"disk {os.path.getsize(full)} bytes")
                break
    sources = manifest.get("sources")
    if isinstance(sources, list):
        absent = [s for s in sources
                  if not os.path.isfile(os.path.join(export_dir, s))]
        if absent:
            problems.append(
                f"compile-manifest sources absent: {absent[:5]}")
    if problems:
        raise PrepError("; ".join(problems))
    sizes = [(name, os.path.getsize(os.path.join(export_dir, name)))
             for name in chunks]
    largest = max(sizes, key=lambda item: item[1])
    return {
        "chunks": len(chunks),
        "chunk_bytes": sum(size for _, size in sizes),
        "largest_chunk": largest[0],
        "largest_chunk_bytes": largest[1],
    }


def host_facts() -> dict:
    cc = shutil.which("clang") or shutil.which("cc")
    cc_version = None
    if cc:
        try:
            out = subprocess.run([cc, "--version"], capture_output=True,
                                 text=True, timeout=10)
            cc_version = (out.stdout or out.stderr).splitlines()[0] \
                if (out.stdout or out.stderr) else None
        except (OSError, subprocess.TimeoutExpired):
            cc_version = None
    darwin = platform.system() == "Darwin"
    return {
        "os": platform.system(),
        "machine": platform.machine(),
        "cc": cc,
        "cc_version": cc_version,
        "xcodegen": shutil.which("xcodegen"),
        "xcrun": shutil.which("xcrun"),
        # --ios compile + guest .app build need the iphoneos SDK.
        "ios_compile_possible": bool(darwin and shutil.which("xcrun")),
        "cpus": os.cpu_count(),
    }


def sample_compile(export_dir: str, chunks: list[str],
                   sample: int) -> dict:
    """Syntax-only compile a spread of chunks + runtime/hle.

    Catches header/syntax breakage in seconds instead of after
    100 chunks. Syntax-only still parses the whole file; it does
    not codegen, link, or prove semantics.
    """
    cc = shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise PrepError("no clang/cc on PATH for sample compile")
    picks: list[str] = []
    if sample > 0 and chunks:
        if sample == 1:
            picks = [chunks[0]]
        else:
            step = (len(chunks) - 1) / (sample - 1)
            picks = [chunks[round(i * step)] for i in range(sample)]
            picks = list(dict.fromkeys(picks))  # dedupe, keep order
    targets = picks + [name for name in ("runtime.c", "hle.c")
                       if os.path.isfile(
                           os.path.join(export_dir, name))]
    results = []
    for name in targets:
        proc = subprocess.run(
            [cc, "-std=c11", "-O0", "-fsyntax-only",
             "-Wno-unused-parameter", "-Wno-unused-variable",
             "-Wno-unused-but-set-variable",
             "-I", export_dir, os.path.join(export_dir, name)],
            capture_output=True, text=True)
        results.append({"file": name, "ok": proc.returncode == 0,
                        "log_head": "\n".join(
                            (proc.stderr or "").splitlines()[:15])})
        if proc.returncode != 0:
            break
    failed = [r for r in results if not r["ok"]]
    if failed:
        raise PrepError(
            f"sample syntax compile failed: {failed[0]['file']}\n"
            + failed[0]["log_head"])
    return {"compiled": [r["file"] for r in results],
            "syntax_only": True}


def prep(export_dir: str, *, verify_hashes: bool = True,
         sample: int = 0) -> dict:
    """Full prep report. Raises PrepError/PackageError on stop."""
    export_dir = os.path.abspath(export_dir)
    try:
        facts = validate_export(export_dir)
    except PackageError as exc:
        raise PrepError(str(exc)) from exc
    manifest = facts["manifest"]
    warnings = []

    export_manifest = verify_export_manifest(
        export_dir, verify_hashes=verify_hashes)
    if not export_manifest["present"]:
        warnings.append(export_manifest["note"])
    if not verify_hashes:
        warnings.append("SHA-256 verification skipped by request; "
                        "a corrupt copy may only fail mid-compile")

    chunk_facts = check_chunks(export_dir, manifest, facts["chunks"])

    basefile = os.path.join(export_dir, "basefile.pe")
    with open(basefile, "rb") as f:
        magic = f.read(2)
    if magic != b"MZ":
        raise PrepError(
            f"basefile.pe magic is {magic!r}, not MZ — wrong or "
            "corrupt boot image, re-run BUILD in the app")

    if not _contains(os.path.join(export_dir, "runtime.c"),
                     b"applex360_boot"):
        raise PrepError("runtime.c does not define applex360_boot; "
                        "stale export, re-run BUILD in the app")
    hle = manifest.get("hle") or {}
    hle_imports = hle.get("functionImports") or hle.get("imports")
    if os.path.isfile(os.path.join(export_dir, "hle.c")):
        if not _contains(os.path.join(export_dir, "hle.c"),
                         b"applex360_hle_init"):
            warnings.append("hle.c has no applex360_hle_init; "
                            "boot will skip HLE init (weak symbol)")
    elif hle_imports:
        raise PrepError("compile-manifest lists HLE imports but "
                        "hle.c is absent")

    unimplemented = manifest.get("unimplemented")
    if unimplemented:
        warnings.append(
            f"{unimplemented} unimplemented instructions: compile "
            "may pass, boot will loud-abort if one executes")
    if facts["weak_stubs"]:
        warnings.append("weak stubs ON in this export: boot logs "
                        "and returns 0 at stubs — bring-up only, "
                        "never a playable claim")
    loud = hle.get("loudStubs") if isinstance(hle, dict) else None
    if loud:
        warnings.append(f"HLE loud stubs remain: {loud}")

    total_source = chunk_facts["chunk_bytes"] + sum(
        os.path.getsize(os.path.join(export_dir, name))
        for name in ("lifted.h", "runtime.c", "hle.c")
        if os.path.isfile(os.path.join(export_dir, name)))
    free = shutil.disk_usage(export_dir).free
    if free < total_source * 2:
        warnings.append(
            f"only {free} bytes free; objects + logs for "
            f"{total_source} bytes of C may not fit")

    host = host_facts()
    if not host["cc"]:
        warnings.append("no clang/cc on this host; compile test "
                        "needs Mac/CI (or a Linux box for the "
                        "host-only compile+link+headless boot)")
    if not host["ios_compile_possible"]:
        warnings.append("iOS (--ios) compile/package needs a Mac "
                        "with Xcode; this host can only do the "
                        "host compile test")

    sample_result = None
    if sample > 0:
        sample_result = sample_compile(export_dir, facts["chunks"],
                                       sample)

    jobs = min(8, host["cpus"] or 4)
    commands = [
        f"sh tools/compile_lifted.sh --dir {export_dir} "
        f"--jobs {jobs} --opt 1 --link {export_dir}/guest-headless",
        f"APPLEX360_GAME_DIR={export_dir} "
        f"{export_dir}/guest-headless {export_dir}/basefile.pe",
        f"sh tools/compile_lifted.sh --dir {export_dir} --ios "
        f"--jobs {jobs} --opt 1   # Mac only",
        f"sh tools/package_guest_ipa.sh --export {export_dir} "
        "--out ~/Guest-unsigned.ipa   # Mac only",
    ]
    return {
        "ready": True,
        "verdict": "READY FOR COMPILE TEST (not compiled, not "
                   "booted, not playable)",
        "export_dir": export_dir,
        "title": export_manifest.get("title"),
        "title_id": export_manifest.get("title_id"),
        "functions": manifest.get("functions"),
        "instructions": manifest.get("instructions"),
        "unimplemented": unimplemented,
        "entry": manifest.get("entry"),
        "image_base": manifest.get("imageBase"),
        "weak_stubs": facts["weak_stubs"],
        "export_manifest": export_manifest,
        "chunks": chunk_facts,
        "total_source_bytes": total_source,
        "basefile_bytes": os.path.getsize(basefile),
        "host": host,
        "sample": sample_result,
        "warnings": warnings,
        "next_commands": commands,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="x360.compile_prep")
    parser.add_argument("--export", required=True,
                        help="compile-export bundle dir")
    parser.add_argument("--sample", type=int, default=0,
                        help="syntax-only compile N spread chunks "
                             "+ runtime.c + hle.c first")
    parser.add_argument("--skip-hashes", action="store_true")
    parser.add_argument("--json-out",
                        help="also write the report JSON here")
    args = parser.parse_args(argv)
    try:
        report = prep(args.export,
                      verify_hashes=not args.skip_hashes,
                      sample=args.sample)
    except (PrepError, PackageError) as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        print("Not ready. No compile test started, nothing faked.",
              file=sys.stderr)
        return 2
    chunks = report["chunks"]
    print(f"export: {report['export_dir']}")
    print(f"title: {report['title']} ({report['title_id']}) "
          f"functions={report['functions']} "
          f"unimplemented={report['unimplemented']} "
          f"weak_stubs={report['weak_stubs']}")
    print(f"chunks: {chunks['chunks']} "
          f"({chunks['chunk_bytes']} bytes, largest "
          f"{chunks['largest_chunk']} "
          f"{chunks['largest_chunk_bytes']} bytes)")
    em = report["export_manifest"]
    if em["present"]:
        print(f"export-manifest: {em['files']} files, "
              f"hashes_verified={em['hashes_verified']}")
    if report["sample"]:
        print("sample syntax compile ok: "
              + ", ".join(report["sample"]["compiled"]))
    for warning in report["warnings"]:
        print(f"warning: {warning}")
    print(report["verdict"])
    print("next:")
    for command in report["next_commands"]:
        print(f"  {command}")
    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(report, f, indent=2, sort_keys=True)
        print(f"report written: {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
