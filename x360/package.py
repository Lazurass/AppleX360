"""Compile-export validation + unsigned guest IPA packaging.

Honest scope: this packages what exists. It does NOT compile lifted
C (tools/compile_lifted.sh on Mac/CI does), does NOT sign (external
signer, must keep the entitlements), and a packaged IPA is NOT a
playable-game claim — raster/fetch/HLE gaps stay loud at boot.

Export bundle (written by the iOS app, ExportBundle.swift):
    <Title>-<Region>-compile-export/
        lifted.h, lifted-*.c, runtime.c, hle.c, basefile.pe,
        default.xex, compile-manifest.json, export-manifest.json,
        Guest.entitlements, BUILD-README.md
Lifted C + basefile.pe + game data are the user's game code/data:
never commit an export bundle or a packaged guest IPA to the repo.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import sys
import tempfile
import zipfile

ENTITLEMENTS = (
    "com.apple.developer.kernel.extended-virtual-addressing",
    "com.apple.developer.kernel.increased-memory-limit",
)

REQUIRED_EXPORT = ("lifted.h", "runtime.c", "hle.c",
                   "compile-manifest.json", "basefile.pe")


class PackageError(RuntimeError):
    pass


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_export(export_dir: str) -> dict:
    """Check a compile-export bundle is complete; return facts.

    Raises PackageError naming every missing piece — packaging a
    partial export would produce a guest that cannot boot and
    pretend otherwise.
    """
    if not os.path.isdir(export_dir):
        raise PackageError(f"no such export dir: {export_dir}")
    missing = [name for name in REQUIRED_EXPORT
               if not os.path.isfile(os.path.join(export_dir, name))]
    for name in REQUIRED_EXPORT:
        path = os.path.join(export_dir, name)
        if os.path.isfile(path) and os.path.getsize(path) == 0:
            raise PackageError(f"export file empty: {name}")
    basefile = os.path.join(export_dir, "basefile.pe")
    if os.path.isfile(basefile):
        with open(basefile, "rb") as f:
            if f.read(2) != b"MZ":
                raise PackageError("basefile.pe does not start with MZ")
    chunks = sorted(name for name in os.listdir(export_dir)
                    if name.startswith("lifted-") and name.endswith(".c")
                    and os.path.isfile(os.path.join(export_dir, name)))
    if not chunks:
        missing.append("lifted-*.c (no chunks)")
    if missing:
        raise PackageError(
            "export bundle incomplete, missing: " + ", ".join(missing)
            + " — re-run BUILD in the app and export the whole folder")
    manifest_path = os.path.join(export_dir, "compile-manifest.json")
    try:
        with open(manifest_path) as f:
            manifest = json.load(f)
    except (OSError, ValueError) as exc:
        raise PackageError(f"compile-manifest.json unreadable: {exc}")
    if not isinstance(manifest, dict) or not isinstance(
            manifest.get("chunks"), list) or not manifest["chunks"]:
        raise PackageError("compile-manifest.json has no chunk list")
    expected = []
    for entry in manifest["chunks"]:
        if not isinstance(entry, dict):
            raise PackageError("compile-manifest chunk entry is not an object")
        name = entry.get("file")
        if (not isinstance(name, str) or os.path.basename(name) != name
                or not name.startswith("lifted-")
                or not name.endswith(".c")):
            raise PackageError(f"compile-manifest chunk name invalid: {name!r}")
        expected.append(name)
        path = os.path.join(export_dir, name)
        if os.path.isfile(path):
            declared = entry.get("bytes")
            if declared is not None and declared != os.path.getsize(path):
                raise PackageError(
                    f"{name} size {os.path.getsize(path)} != manifest {declared}")
            digest = entry.get("sha256")
            if digest is not None and not isinstance(digest, str):
                raise PackageError(f"{name} sha256 is not a string")
            if digest and digest.lower() != sha256_file(path):
                raise PackageError(f"{name} sha256 mismatch vs compile-manifest")
    if len(set(expected)) != len(expected):
        raise PackageError("compile-manifest lists duplicate chunks")
    absent = [name for name in expected if name not in chunks]
    extra = [name for name in chunks if name not in expected]
    if absent or extra:
        raise PackageError(
            f"manifest/disk chunk mismatch: absent={absent[:3]} "
            f"extra={extra[:3]} — partial or stale export; export again")
    # export-manifest.json (written by app) hashes every file; verify
    # it when present so a partial/corrupt copy cannot pass.
    export_manifest = os.path.join(export_dir, "export-manifest.json")
    if os.path.isfile(export_manifest):
        try:
            with open(export_manifest) as f:
                em = json.load(f)
        except (OSError, ValueError) as exc:
            raise PackageError(f"export-manifest.json unreadable: {exc}")
        files = em.get("files") if isinstance(em, dict) else None
        if not isinstance(files, list) or not files:
            raise PackageError("export-manifest.json has no file list")
        for entry in files:
            if not isinstance(entry, dict):
                raise PackageError("export-manifest entry is not an object")
            name = entry.get("file")
            if (not isinstance(name, str)
                    or os.path.basename(name) != name):
                raise PackageError(f"export-manifest file invalid: {name!r}")
            path = os.path.join(export_dir, name)
            if not os.path.isfile(path):
                raise PackageError(f"export-manifest file missing: {name}")
            if entry.get("bytes") is not None and \
                    entry["bytes"] != os.path.getsize(path):
                raise PackageError(f"{name} size mismatch vs export-manifest")
            digest = entry.get("sha256")
            if not isinstance(digest, str) or \
                    digest.lower() != sha256_file(path):
                raise PackageError(f"{name} sha256 mismatch vs export-manifest")
    indices = []
    for name in chunks:
        stem = name[len("lifted-"):-len(".c")]
        if not stem.isdigit():
            raise PackageError(f"chunk name not lifted-<n>.c: {name}")
        indices.append(int(stem))
    if sorted(indices) != list(range(len(indices))):
        raise PackageError(
            f"chunk indices not contiguous 0..{len(indices)-1}: "
            f"{sorted(indices)[:5]}…")
    for name in chunks:
        if os.path.getsize(os.path.join(export_dir, name)) == 0:
            raise PackageError(f"chunk empty: {name}")
    total = sum(os.path.getsize(os.path.join(export_dir, name))
                for name in chunks)
    # Linked guest code (beta-100): an export claiming linked
    # must carry a valid GuestCode.dylib + imports.bin, and
    # packaging must inject them -- never silently drop them.
    linked_claim = False
    if os.path.isfile(export_manifest):
        with open(export_manifest) as f:
            linked_claim = bool(json.load(f).get("linked"))
    dylib_path = os.path.join(export_dir, "GuestCode.dylib")
    imports_path = os.path.join(export_dir, "imports.bin")
    linked = linked_claim or os.path.isfile(dylib_path)
    guest_code_bytes = 0
    if linked:
        if not os.path.isfile(dylib_path):
            raise PackageError(
                "export claims linked but GuestCode.dylib missing")
        if not os.path.isfile(imports_path) or \
                os.path.getsize(imports_path) == 0:
            raise PackageError(
                "export claims linked but imports.bin missing/empty")
        with open(dylib_path, "rb") as f:
            header = f.read(16)
        if len(header) != 16 or header[:4] != b"\xcf\xfa\xed\xfe" \
                or header[4:8] != b"\x0c\x00\x00\x01" \
                or header[12:16] != b"\x06\x00\x00\x00":
            raise PackageError(
                "GuestCode.dylib is not an arm64 MH_DYLIB")
        with open(imports_path, "rb") as f:
            if f.read(4) != b"AXIM":
                raise PackageError("imports.bin bad AXIM magic")
        guest_code_bytes = os.path.getsize(dylib_path)
    return {
        "dir": export_dir,
        "chunks": chunks,
        "chunk_bytes": total,
        "manifest": manifest,
        "functions": manifest.get("functions"),
        "unimplemented": manifest.get("unimplemented"),
        "weak_stubs": bool(manifest.get("weakStubs")),
        "linked": linked,
        "guest_code_bytes": guest_code_bytes,
    }


def _copy_tree_no_symlink_escape(src: str, dst: str) -> int:
    """Copy a game-data tree; refuse symlinks (path escape / loops)."""
    count = 0
    for root, dirs, files in os.walk(src):
        for name in dirs + files:
            if os.path.islink(os.path.join(root, name)):
                raise PackageError(
                    f"game data contains a symlink: "
                    f"{os.path.join(root, name)} — refusing to package")
        rel = os.path.relpath(root, src)
        target = dst if rel == "." else os.path.join(dst, rel)
        os.makedirs(target, exist_ok=True)
        for name in files:
            shutil.copy2(os.path.join(root, name),
                         os.path.join(target, name))
            count += 1
    return count


def package_ipa(app_dir: str, out_path: str, *,
                export_dir: str | None = None,
                game_data: str | None = None,
                title: str | None = None,
                bundle_id: str | None = None,
                compiled: bool = False,
                force: bool = False) -> dict:
    """Zip a prebuilt guest .app into an unsigned IPA.

    Injects GameData/basefile.pe (+ optional game-data tree),
    BUILD-MANIFEST.json (honest status) and AppleX360.entitlements
    into the .app, strips any existing signature/provisioning (an
    unsigned IPA carrying someone else's signature is a lie), and
    verifies the resulting zip structure before returning.
    """
    if not os.path.isdir(app_dir) or not app_dir.endswith(".app"):
        raise PackageError(f"not a .app bundle: {app_dir}")
    plist_path = os.path.join(app_dir, "Info.plist")
    if not os.path.isfile(plist_path):
        raise PackageError(f"{app_dir} has no Info.plist")
    try:
        with open(plist_path, "rb") as f:
            info = plistlib.load(f)
    except Exception as exc:
        raise PackageError(f"Info.plist unreadable: {exc}")
    if not isinstance(info, dict):
        raise PackageError("Info.plist is not a dict")
    executable = info.get("CFBundleExecutable")
    if (not isinstance(executable, str) or "/" in executable
            or not os.path.isfile(os.path.join(app_dir, executable))):
        raise PackageError(
            f"CFBundleExecutable {executable!r} missing from {app_dir}")
    if os.path.exists(out_path) and not force:
        raise PackageError(f"{out_path} exists (use --force to replace)")

    if compiled and not export_dir:
        raise PackageError(
            "compiled=True with no export bundle is a fake claim")
    export = validate_export(export_dir) if export_dir else None

    app_name = os.path.basename(app_dir)
    with tempfile.TemporaryDirectory(prefix="applex360-package-") as tmp:
        staged = os.path.join(tmp, "Payload", app_name)
        shutil.copytree(app_dir, staged, symlinks=False)
        stripped = []
        for root, dirs, files in os.walk(staged):
            for junk in ("_CodeSignature", "embedded.mobileprovision"):
                path = os.path.join(root, junk)
                if os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path)
                    stripped.append(os.path.relpath(path, staged))
                    if junk in dirs:
                        dirs.remove(junk)
                elif os.path.lexists(path):
                    os.remove(path)
                    stripped.append(os.path.relpath(path, staged))

        if title:
            info["CFBundleDisplayName"] = title
            info["CFBundleName"] = title
        if bundle_id:
            info["CFBundleIdentifier"] = bundle_id
        with open(os.path.join(staged, "Info.plist"), "wb") as f:
            plistlib.dump(info, f)

        data_files = 0
        if game_data:
            if os.path.islink(game_data) or not os.path.isdir(game_data):
                raise PackageError(f"no such game-data dir: {game_data}")
            data_files += _copy_tree_no_symlink_escape(
                game_data, os.path.join(staged, "GameData"))
        if export_dir:
            # Validated basefile LAST: game-data must never swap it.
            data_dir = os.path.join(staged, "GameData")
            os.makedirs(data_dir, exist_ok=True)
            shutil.copy2(os.path.join(export_dir, "basefile.pe"),
                         os.path.join(data_dir, "basefile.pe"))
            data_files += 1
            # Template must never ship stale guest code.
            stale = os.path.join(staged, "Frameworks",
                                 "GuestCode.dylib")
            if os.path.lexists(stale):
                os.remove(stale)
            if export and export.get("linked"):
                frameworks = os.path.join(staged, "Frameworks")
                os.makedirs(frameworks, exist_ok=True)
                dest = os.path.join(frameworks, "GuestCode.dylib")
                shutil.copy2(os.path.join(export_dir,
                                          "GuestCode.dylib"), dest)
                os.chmod(dest, 0o755)
                shutil.copy2(os.path.join(export_dir, "imports.bin"),
                             os.path.join(data_dir, "imports.bin"))
                data_files += 2

        entitlements = {key: True for key in ENTITLEMENTS}
        with open(os.path.join(staged, "AppleX360.entitlements"),
                  "wb") as f:
            plistlib.dump(entitlements, f)

        build_manifest = {
            "format": 1,
            "status": "unsigned guest IPA; sign externally and keep "
                      "AppleX360.entitlements or the 4 GiB guest "
                      "reservation breaks silently",
            "playable": False,
            "note": "Packaged != playable. Raster/fetch and remaining "
                    "HLE are not built; loud stubs abort at boot by "
                    "design. Weak-stub boots are bring-up only.",
            "compiled_lifted_code": compiled,
            "linked": bool(export and export.get("linked")),
            "guest_code": ("Frameworks/GuestCode.dylib"
                           if export and export.get("linked")
                           else "none"),
            "guest_code_bytes": (export.get("guest_code_bytes", 0)
                                 if export else 0),
            "weak_stubs": export["weak_stubs"] if export else None,
            "functions": export["functions"] if export else None,
            "unimplemented": export["unimplemented"] if export else None,
            "chunks": len(export["chunks"]) if export else None,
            "game_data_files": data_files,
            "bundle_id": info.get("CFBundleIdentifier"),
            "title": info.get("CFBundleDisplayName"),
            "entitlements_required": list(ENTITLEMENTS),
            "stripped_from_app": stripped,
        }
        with open(os.path.join(staged, "BUILD-MANIFEST.json"), "w") as f:
            json.dump(build_manifest, f, indent=2, sort_keys=True)

        os.makedirs(os.path.dirname(os.path.abspath(out_path)),
                    exist_ok=True)
        tmp_ipa = out_path + ".tmp"
        try:
            with zipfile.ZipFile(tmp_ipa, "w",
                                 zipfile.ZIP_DEFLATED) as zf:
                for root, dirs, files in os.walk(
                        os.path.join(tmp, "Payload")):
                    for name in sorted(dirs):
                        arc = os.path.relpath(
                            os.path.join(root, name), tmp) + "/"
                        zf.writestr(arc, "")
                    for name in sorted(files):
                        full = os.path.join(root, name)
                        arc = os.path.relpath(full, tmp)
                        entry = zipfile.ZipInfo(arc)
                        mode = os.stat(full).st_mode
                        entry.external_attr = (mode & 0xFFFF) << 16
                        entry.compress_type = zipfile.ZIP_DEFLATED
                        # Stream: game data can be multi-GB.
                        with open(full, "rb") as fh, \
                                zf.open(entry, "w") as dst:
                            shutil.copyfileobj(fh, dst, 1024 * 1024)
            verify_ipa(tmp_ipa, expect_linked=bool(
                export and export.get("linked")))
            os.replace(tmp_ipa, out_path)
        finally:
            if os.path.exists(tmp_ipa):
                os.remove(tmp_ipa)

    facts = verify_ipa(out_path, expect_linked=bool(
        export and export.get("linked")))
    facts.update({
        "out": out_path,
        "bytes": os.path.getsize(out_path),
        "sha256": sha256_file(out_path),
        "stripped": stripped,
        "game_data_files": data_files,
        "compiled": compiled,
    })
    return facts


def verify_ipa(path: str, expect_linked: bool = False) -> dict:
    """Structural check: one Payload/*.app, plist parses, executable
    present with exec bit, manifest + entitlements inside, no
    signature pretending this is signed."""
    try:
        zf = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise PackageError(f"not a readable IPA zip: {exc}")
    names = zf.namelist()
    if len(set(names)) != len(names):
        raise PackageError("IPA has duplicate entries")
    for name in names:
        parts = name.split("/")
        if (name.startswith("/") or ".." in parts
                or not name.startswith("Payload/")
                or "embedded.mobileprovision" in parts):
            raise PackageError(f"IPA entry outside Payload app: {name}")
    apps = sorted({name.split("/")[1] for name in names
                   if name.startswith("Payload/")
                   and len(name.split("/")) > 2
                   and name.split("/")[1].endswith(".app")})
    if len(apps) != 1:
        raise PackageError(
            f"IPA must contain exactly one Payload/*.app, found {apps}")
    app = f"Payload/{apps[0]}"
    for required in ("Info.plist", "BUILD-MANIFEST.json",
                     "AppleX360.entitlements"):
        if f"{app}/{required}" not in names:
            raise PackageError(f"IPA missing {app}/{required}")
    if any("_CodeSignature" in name for name in names):
        raise PackageError("IPA still carries _CodeSignature; "
                           "unsigned package must not pretend signed")
    info = plistlib.loads(zf.read(f"{app}/Info.plist"))
    executable = info.get("CFBundleExecutable")
    entry = next((i for i in zf.infolist()
                  if i.filename == f"{app}/{executable}"), None)
    if entry is None:
        raise PackageError(f"executable {executable!r} not in IPA")
    if not (entry.external_attr >> 16) & 0o100:
        raise PackageError(f"executable {executable!r} lost its exec bit")
    manifest = json.loads(zf.read(f"{app}/BUILD-MANIFEST.json"))
    if not isinstance(manifest, dict) or manifest.get("playable") is not False:
        raise PackageError("BUILD-MANIFEST playable must be false")
    if expect_linked or manifest.get("linked"):
        dylib_name = f"{app}/Frameworks/GuestCode.dylib"
        imports_name = f"{app}/GameData/imports.bin"
        for required in (dylib_name, imports_name):
            if required not in names:
                raise PackageError(
                    f"linked IPA missing {required} -- signer/"
                    "package must not strip guest code")
        dylib_entry = next(i for i in zf.infolist()
                           if i.filename == dylib_name)
        if not (dylib_entry.external_attr >> 16) & 0o100:
            raise PackageError("GuestCode.dylib lost its exec bit")
        if manifest.get("guest_code_bytes") not in (
                None, 0, dylib_entry.file_size):
            raise PackageError(
                "BUILD-MANIFEST guest_code_bytes mismatch vs IPA")
        with zf.open(dylib_name) as f:
            header = f.read(16)
        if len(header) != 16 or header[:4] != b"\xcf\xfa\xed\xfe" \
                or header[12:16] != b"\x06\x00\x00\x00":
            raise PackageError(
                "IPA GuestCode.dylib is not an arm64 MH_DYLIB")
    try:
        ent = plistlib.loads(zf.read(f"{app}/AppleX360.entitlements"))
    except Exception as exc:
        raise PackageError(f"entitlements unreadable: {exc}")
    if not isinstance(ent, dict) or not all(
            ent.get(k) is True for k in ENTITLEMENTS):
        raise PackageError("entitlements missing required keys")
    return {"app": apps[0], "bundle_id": info.get("CFBundleIdentifier"),
            "title": info.get("CFBundleDisplayName"),
            "files": len(names), "manifest": manifest}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="x360.package")
    parser.add_argument("--export", help="compile-export bundle dir")
    parser.add_argument("--app", help="prebuilt guest .app to package")
    parser.add_argument("--out", help="output .ipa path")
    parser.add_argument("--game-data", help="extra game files dir")
    parser.add_argument("--title")
    parser.add_argument("--bundle-id")
    parser.add_argument("--compiled", action="store_true",
                        help="lifted objects are linked into --app")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate export/app, print plan, write nothing")
    args = parser.parse_args(argv)
    try:
        if args.export:
            facts = validate_export(args.export)
            print(f"export ok: {len(facts['chunks'])} chunks, "
                  f"{facts['chunk_bytes']} bytes, "
                  f"functions={facts['functions']} "
                  f"unimplemented={facts['unimplemented']} "
                  f"weak_stubs={facts['weak_stubs']}")
        if args.dry_run:
            print("dry-run: nothing written. Next on Mac/CI: "
                  "sh tools/package_guest_ipa.sh --export <dir> "
                  "--out Guest-unsigned.ipa")
            return 0
        if not args.app or not args.out:
            print("need --app and --out (or --dry-run); building the "
                  "guest .app needs Mac/CI — see "
                  "tools/package_guest_ipa.sh", file=sys.stderr)
            return 2
        result = package_ipa(args.app, args.out,
                             export_dir=args.export,
                             game_data=args.game_data,
                             title=args.title, bundle_id=args.bundle_id,
                             compiled=args.compiled, force=args.force)
        print(f"packaged {result['out']}: {result['bytes']} bytes "
              f"sha256={result['sha256']}")
        print("unsigned — sign externally, keep entitlements. "
              "Packaged != playable.")
        return 0
    except PackageError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
