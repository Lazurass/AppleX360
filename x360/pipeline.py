"""Resumable build pipeline: inspect → extract → verify → decrypt → lift
→ compile → package.

Implemented stages do real work. Unimplemented stages raise StageNotBuilt —
the pipeline never fakes a build.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys

from .extract import Xdvdfs, XdvdfsError
from .inspect import inspect, sha256
from .lift import C_PREAMBLE, decode, lift_function
from .package import PackageError, package_ipa, validate_export
from .pe import PeError, load_pe

STAGES = ("inspect", "extract", "verify", "decrypt", "lift", "compile", "package")

# Profile furthest-stage ladder (evidence-based, mirrors profiles/README):
# a profile that lifts 99.9% but never boots is still "lift".
PROFILE_STAGES = ("inspect", "extract", "verify", "decrypt", "lift",
                  "compile", "boot", "graphics", "playable")
HINT_KINDS = ("entry_points", "jump_tables", "hooks", "unresolved_harvested")


def load_profile(profile_path: str) -> dict:
    """Load + validate an exact profile and its hints file.

    Validates furthest_stage against the ladder and, when hints_file
    is set, that the file exists, hint kinds are lists, and the total
    hand-hint count is within the divergence cap. Raises StageNotBuilt
    loudly on any mismatch — profiles are never guessed at.
    Returns the profile dict with "_hints" (parsed hints or None) and
    "_hint_count" attached.
    """
    with open(profile_path) as f:
        profile = json.load(f)
    if not isinstance(profile, dict):
        raise StageNotBuilt("profile JSON is not an object")
    stage = profile.get("furthest_stage", "inspect")
    if stage not in PROFILE_STAGES:
        raise StageNotBuilt(
            f"profile furthest_stage {stage!r} not in {PROFILE_STAGES}")
    profile["_hints"] = None
    profile["_hint_count"] = 0
    hints_file = profile.get("hints_file")
    if hints_file:
        candidates = [hints_file,
                      os.path.join(os.path.dirname(
                          os.path.abspath(profile_path)),
                          os.path.basename(hints_file))]
        path = next((c for c in candidates if os.path.isfile(c)), None)
        if path is None:
            raise StageNotBuilt(f"profile hints_file not found: {hints_file}")
        with open(path) as f:
            hints = json.load(f)
        count = 0
        for kind in HINT_KINDS:
            entries = hints.get(kind, [])
            if not isinstance(entries, list):
                raise StageNotBuilt(f"hints {kind} must be a list")
            count += len(entries)
        if not isinstance(hints, dict):
            raise StageNotBuilt("hints JSON is not an object")
        caps = hints.get("caps", {})
        cap = caps.get("max_hints", 512) if isinstance(caps, dict) else 512
        if count > cap:
            raise StageNotBuilt(
                f"{count} hand hints exceeds cap {cap}: divergence is a "
                "boundary-analysis bug, not more hints")
        profile["_hints"] = hints
        profile["_hint_count"] = count
    return profile


class StageNotBuilt(RuntimeError):
    pass


class Pipeline:
    def __init__(self, dump: str, profile_path: str | None, workdir: str):
        self.dump = dump
        self.profile_path = profile_path
        self.workdir = workdir
        os.makedirs(workdir, exist_ok=True)
        self.state_path = os.path.join(workdir, "pipeline-state.json")
        self.identity = self._identity()
        self.state = self._load_state()

    def _identity(self) -> dict:
        def sig(path):
            if not path or not os.path.isfile(path):
                return {"path": os.path.abspath(path) if path else None,
                        "missing": True}
            st = os.stat(path)
            return {"path": os.path.abspath(path), "size": st.st_size,
                    "mtime_ns": st.st_mtime_ns}
        return {"dump": sig(self.dump), "profile": sig(self.profile_path)}

    def _load_state(self) -> dict:
        if os.path.exists(self.state_path):
            try:
                with open(self.state_path) as f:
                    state = json.load(f)
            except (OSError, ValueError):
                state = None
            # Resume only for the exact same dump+profile inputs;
            # otherwise old stage results would describe another game.
            if (isinstance(state, dict)
                    and state.get("identity") == self.identity
                    and isinstance(state.get("done"), list)
                    and isinstance(state.get("facts"), dict)):
                return state
        return {"dump": self.dump, "identity": self.identity,
                "done": [], "facts": {}}

    def _save_state(self) -> None:
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.state, f, indent=2)
        os.replace(tmp, self.state_path)

    def log(self, message: str) -> None:
        print(message, flush=True)

    def _artifact_ok(self, stage: str) -> bool:
        """A done stage whose artifact was deleted is not done."""
        w = self.workdir
        if stage == "extract":
            kind = self.state["facts"].get("dump", {}).get("kind")
            return kind == "xex2" or os.path.isfile(
                os.path.join(w, "extracted", "default.xex"))
        if stage == "lift":
            return (os.path.isfile(os.path.join(w, "lifted.c"))
                    and os.path.isfile(
                        os.path.join(w, "lift-coverage.json")))
        if stage == "package":
            ipa = os.path.join(w, "Guest-unsigned.ipa")
            if not os.path.isfile(ipa):
                return False
            try:
                from .package import verify_ipa
                verify_ipa(ipa)
                return True
            except Exception:
                return False
        return True

    def run(self) -> int:
        for stage in STAGES:
            if stage in self.state["done"]:
                if self._artifact_ok(stage):
                    self.log(f"[{stage}] already done, skipping (resumable)")
                    continue
                self.log(f"[{stage}] artifact missing — redoing "
                         "this and downstream stages")
                idx = STAGES.index(stage)
                self.state["done"] = [
                    d for d in self.state["done"]
                    if STAGES.index(d) < idx]
            self.log(f"[{stage}] …")
            try:
                getattr(self, f"stage_{stage}")()
            except (StageNotBuilt, XdvdfsError, OSError,
                    ValueError) as exc:
                self.log(f"[{stage}] STOP: {exc}")
                self._save_state()
                return 2
            self.state["done"].append(stage)
            self._save_state()
            self.log(f"[{stage}] ok")
        self.log("Build complete.")
        return 0

    # --- implemented stages -------------------------------------------------
    def stage_inspect(self) -> None:
        info = inspect(self.dump)
        self.state["facts"]["dump"] = info.to_dict()
        self.log(f"  kind={info.kind} size={info.size} details={info.details}")
        if info.kind == "unknown":
            raise StageNotBuilt(
                "unrecognized dump (not XEX2, XGD/XDVDFS, ISO9660, or GOD)"
            )

    def stage_extract(self) -> None:
        kind = self.state["facts"]["dump"]["kind"]
        if kind == "xex2":
            self.log("  bare XEX: nothing to extract")
            return
        if kind == "xgd-image":
            outdir = os.path.join(self.workdir, "extracted")
            # Never let a previous game's files survive into verify.
            shutil.rmtree(outdir, ignore_errors=True)
            with Xdvdfs(self.dump) as fs:
                entries = fs.entries()
                written = fs.extract_all(outdir)
            self.state["facts"]["extracted_files"] = len(written)
            self.log(f"  {len(entries)} entries, extracted {len(written)} files to {outdir}")
            return
        raise StageNotBuilt(
            f"extraction from {kind} is not built yet (GOD unpack is next)"
        )

    def stage_verify(self) -> None:
        if not self.profile_path:
            raise StageNotBuilt(
                "no exact profile given (--profile profiles/<game>.json); "
                "unknown builds are never guessed"
            )
        profile = load_profile(self.profile_path)
        # xex_sha256 is the executable hash, NOT the whole disc image.
        kind = self.state["facts"].get("dump", {}).get("kind")
        if kind == "xex2":
            xex_path = self.dump
        else:
            extracted = os.path.join(self.workdir, "extracted")
            xex_path = None
            if os.path.isdir(extracted):
                for name in sorted(os.listdir(extracted)):
                    if name.lower() == "default.xex":
                        xex_path = os.path.join(extracted, name)
                        break
            if xex_path is None:
                raise StageNotBuilt(
                    "no extracted default.xex to verify against profile "
                    "(run extract first); refusing to hash the whole disc")
        digest = sha256(xex_path)
        self.state["facts"]["sha256"] = digest
        self.state["facts"]["xex_path"] = xex_path
        expected = profile.get("xex_sha256", "")
        if expected and expected.lower() != digest.lower():
            raise StageNotBuilt(
                f"hash mismatch: profile expects {expected}, "
                f"default.xex is {digest}"
            )
        if not expected:
            self.log("  UNVERIFIED profile: xex_sha256 empty — "
                     "executable identity not proven")
        self.state["facts"]["profile"] = {
            "verified": bool(expected),
            "title": profile.get("title"),
            "furthest_stage": profile.get("furthest_stage", "inspect"),
            "hints_file": profile.get("hints_file"),
            "hint_count": profile["_hint_count"],
        }
        self.log(f"  profile={profile.get('title', '?')} sha256={digest}")
        self.log(f"  furthest-stage={profile.get('furthest_stage', 'inspect')} "
                 f"hints={profile.get('hints_file') or 'none'} "
                 f"({profile['_hint_count']} hand hints)")

    # --- not built yet (fail loudly, never fake) ----------------------------
    def stage_decrypt(self) -> None:
        # Python XEX decrypt is not built; the iOS app produces
        # basefile.pe. If a parseable basefile.pe is present that
        # is real evidence decrypt happened — proceed, don't
        # dead-end the whole pipeline forever.
        basefile = self._find_basefile()
        if basefile is not None:
            try:
                image = load_pe(basefile)
            except PeError as exc:
                raise StageNotBuilt(
                    f"basefile.pe present but unusable: {exc}")
            self.state["facts"]["decrypt"] = {
                "basefile": basefile,
                "entry": f"0x{image.entry_va:08x}",
                "source": "existing basefile.pe (iOS app decrypt)"}
            self.log(f"  basefile.pe present + parses: {basefile}")
            return
        raise StageNotBuilt(
            "XEX unpack/decrypt not built in Python and no "
            "basefile.pe found; run BUILD in the iOS app first")

    def _find_basefile(self) -> str | None:
        candidates = [
            os.path.join(self.workdir, "basefile.pe"),
            os.path.join(self.workdir, "extracted", "basefile.pe"),
            os.path.join(os.path.dirname(os.path.abspath(self.dump)),
                         "basefile.pe"),
        ]
        return next((c for c in candidates if os.path.isfile(c)), None)

    def stage_lift(self) -> None:
        """Lift every .pdata function in basefile.pe to literal C.

        Writes lifted.c + lift-coverage.json into the workdir.
        Unimplemented instructions stay in the C as PPC_UNIMPLEMENTED
        (loud abort) and are counted in the coverage report — the
        stage completing does NOT mean every instruction translated.
        """
        basefile = self._find_basefile()
        if basefile is None:
            raise StageNotBuilt(
                "no basefile.pe found (looked in workdir, "
                "workdir/extracted, next to dump); run decrypt first — "
                "Python decrypt is not built yet, the iOS app produces "
                "basefile.pe on-device"
            )
        try:
            image = load_pe(basefile)
        except PeError as exc:
            raise StageNotBuilt(f"basefile.pe unusable: {exc}") from exc
        functions, skipped = image.discover_functions()
        if not functions:
            raise StageNotBuilt(
                f"no usable .pdata functions in {basefile} "
                f"({len(skipped)} entries skipped); boundaries are "
                "never guessed"
            )
        missing_bl = image.bl_targets_missing_from_pdata(functions)

        c_path = os.path.join(self.workdir, "lifted.c")
        report_path = os.path.join(self.workdir, "lift-coverage.json")
        by_mnemonic: dict[str, int] = {}
        unimpl_by_mnemonic: dict[str, int] = {}
        unimpl_examples: list[dict] = []
        total = implemented = 0

        with open(c_path, "w") as out:
            out.write(C_PREAMBLE)
            out.write(f"\n/* {len(functions)} functions from .pdata; "
                      f"image base 0x{image.image_base:08x}, "
                      f"entry 0x{image.entry_va:08x}. */\n")
            for fn in functions:
                out.write(f"void sub_{fn.address:08x}"
                          "(PPCContext *ctx, uint8_t *base);\n")
            out.write("\n")
            for fn in functions:
                words = image.words_at_va(fn.address, fn.word_count)
                if words is None:  # validated in discovery; defensive
                    raise StageNotBuilt(
                        f"function 0x{fn.address:08x} bytes unreadable")
                for i, word in enumerate(words):
                    d = decode(word, fn.address + 4 * i)
                    total += 1
                    by_mnemonic[d.mnemonic] = \
                        by_mnemonic.get(d.mnemonic, 0) + 1
                    if d.implemented:
                        implemented += 1
                    else:
                        unimpl_by_mnemonic[d.mnemonic] = \
                            unimpl_by_mnemonic.get(d.mnemonic, 0) + 1
                        if len(unimpl_examples) < 50:
                            unimpl_examples.append({
                                "pc": f"0x{d.pc:08x}",
                                "word": f"0x{word:08x}",
                                "mnemonic": d.mnemonic,
                                "text": d.text,
                            })
                out.write(lift_function(words, fn.address))
                out.write("\n")

        unimplemented = total - implemented
        report = {
            "basefile": basefile,
            "machine": f"0x{image.machine:04x}",
            "image_base": f"0x{image.image_base:08x}",
            "entry": f"0x{image.entry_va:08x}",
            "sections": [
                {"name": s.name, "rva": f"0x{s.virtual_address:x}",
                 "virtual_size": s.virtual_size,
                 "raw_size": s.raw_size, "code": s.is_code}
                for s in image.sections
            ],
            "functions_discovered": len(functions),
            "pdata_entries_skipped": len(skipped),
            "pdata_skipped": [
                {"begin": f"0x{e['begin']:08x}",
                 "packed": f"0x{e['packed']:08x}",
                 "reason": e["reason"]} for e in skipped[:100]
            ],
            "bl_targets_missing_from_pdata": len(missing_bl),
            "bl_targets_missing_examples":
                [f"0x{a:08x}" for a in missing_bl[:50]],
            "instructions": total,
            "implemented": implemented,
            "unimplemented": unimplemented,
            "implemented_percent":
                round(100.0 * implemented / total, 2) if total else 0.0,
            "unimplemented_by_mnemonic": dict(sorted(
                unimpl_by_mnemonic.items(), key=lambda kv: -kv[1])),
            "unimplemented_examples": unimpl_examples,
            "by_mnemonic": dict(sorted(
                by_mnemonic.items(), key=lambda kv: -kv[1])),
            "lifted_c": c_path,
            "note": "Unimplemented instructions emit PPC_UNIMPLEMENTED "
                    "(abort) in lifted.c. bl targets missing from "
                    ".pdata are counted, not lifted (unknown "
                    "boundaries). No claim any game code runs.",
        }
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        self.state["facts"]["lift"] = {
            k: report[k] for k in (
                "functions_discovered", "pdata_entries_skipped",
                "bl_targets_missing_from_pdata", "instructions",
                "implemented", "unimplemented", "implemented_percent",
                "lifted_c")
        }
        self.state["facts"]["lift"]["coverage_report"] = report_path
        self.log(f"  {len(functions)} functions, {total} instructions, "
                 f"{implemented} implemented "
                 f"({report['implemented_percent']}%), "
                 f"{unimplemented} unimplemented (loud abort in C), "
                 f"{len(skipped)} .pdata entries skipped, "
                 f"{len(missing_bl)} bl targets missing from .pdata")
        self.log(f"  wrote {c_path} + {report_path}")

    def stage_compile(self) -> None:
        """Compile is Mac/CI work (no clang on iOS / here may lack
        the iphoneos SDK). Stage completes only with evidence:
        an export bundle in the workdir whose obj/ holds one object
        per lifted chunk + runtime/hle. Otherwise stop with the
        exact command — never claim compiled."""
        export = self._find_export()
        if export is None:
            raise StageNotBuilt(
                "no compile-export bundle in workdir (lifted.h + "
                "lifted-*.c + runtime.c + hle.c + basefile.pe + "
                "compile-manifest.json); run BUILD in the app, copy "
                "the *-compile-export folder here, then: "
                "sh tools/compile_lifted.sh --dir <export> --ios")
        try:
            facts = validate_export(export)
        except PackageError as exc:
            raise StageNotBuilt(str(exc))
        objdir = os.path.join(export, "obj")
        wanted = [c[:-2] + ".o" for c in facts["chunks"]] + \
            ["runtime.o", "hle.o"]
        objects = [n for n in wanted
                   if os.path.isfile(os.path.join(objdir, n))
                   and os.path.getsize(os.path.join(objdir, n)) > 0]
        expected = len(wanted)
        if len(objects) < expected:
            missing = [n for n in wanted if n not in objects]
            raise StageNotBuilt(
                f"export valid ({len(facts['chunks'])} chunks) but "
                f"{len(objects)}/{expected} objects compiled "
                f"(missing/empty: {missing[:3]}); run on "
                f"Mac/CI: sh tools/compile_lifted.sh --dir {export} "
                "--ios --jobs 8 --opt 1")
        self.state["facts"]["compile"] = {
            "export": export, "objects": len(objects),
            "chunks": len(facts["chunks"])}
        self.log(f"  compiled evidence: {len(objects)} objects for "
                 f"{len(facts['chunks'])} chunks + runtime/hle")

    def _find_export(self) -> str | None:
        candidates = [self.workdir] + [
            os.path.join(self.workdir, name)
            for name in sorted(os.listdir(self.workdir))
            if name.endswith("-compile-export")]
        for candidate in candidates:
            if os.path.isfile(os.path.join(
                    candidate, "compile-manifest.json")):
                try:
                    validate_export(candidate)
                except PackageError:
                    continue
                return candidate
        return None

    def stage_package(self) -> None:
        """Package a prebuilt guest .app + export into an unsigned
        IPA. Building the .app itself is Mac/CI work
        (tools/package_guest_ipa.sh); with no .app present this
        stops with that command instead of faking an IPA."""
        app = next((os.path.join(self.workdir, name)
                    for name in ("Guest.app", "guest.app")
                    if os.path.isdir(os.path.join(self.workdir, name))),
                   None)
        if app is None:
            raise StageNotBuilt(
                "no guest .app in workdir; on Mac/CI run: "
                "sh tools/package_guest_ipa.sh --export <export> "
                "--out Guest-unsigned.ipa (compiles + builds shell "
                "+ packages). No fake IPA.")
        out = os.path.join(self.workdir, "Guest-unsigned.ipa")
        try:
            export = self._find_export()
            compiled = (
                "compile" in self.state["done"]
                and self.state["facts"].get("compile", {})
                .get("export") == export and export is not None)
            result = package_ipa(app, out,
                                 export_dir=export,
                                 compiled=compiled, force=True)
        except PackageError as exc:
            raise StageNotBuilt(str(exc))
        self.state["facts"]["package"] = {
            "ipa": out, "bytes": result["bytes"],
            "sha256": result["sha256"]}
        self.log(f"  unsigned guest IPA {out} ({result['bytes']} "
                 f"bytes, sha256={result['sha256']}); sign externally, "
                 "keep entitlements. Packaged != playable.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="x360.pipeline")
    sub = parser.add_subparsers(dest="command", required=True)
    p_inspect = sub.add_parser("inspect", help="identify a dump")
    p_inspect.add_argument("dump")
    p_build = sub.add_parser("build", help="run the resumable pipeline")
    p_build.add_argument("dump")
    p_build.add_argument("--profile")
    p_build.add_argument("--workdir", default="build")
    args = parser.parse_args(argv)

    if args.command == "inspect":
        print(json.dumps(inspect(args.dump).to_dict(), indent=2))
        return 0
    return Pipeline(args.dump, args.profile, args.workdir).run()


if __name__ == "__main__":
    sys.exit(main())
