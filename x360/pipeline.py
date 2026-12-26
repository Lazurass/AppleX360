"""Resumable build pipeline: inspect → extract → verify → decrypt → lift
→ compile → package.

Implemented stages do real work. Unimplemented stages raise StageNotBuilt —
the pipeline never fakes a build.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .extract import Xdvdfs
from .inspect import inspect, sha256

STAGES = ("inspect", "extract", "verify", "decrypt", "lift", "compile", "package")


class StageNotBuilt(RuntimeError):
    pass


class Pipeline:
    def __init__(self, dump: str, profile_path: str | None, workdir: str):
        self.dump = dump
        self.profile_path = profile_path
        self.workdir = workdir
        os.makedirs(workdir, exist_ok=True)
        self.state_path = os.path.join(workdir, "pipeline-state.json")
        self.state = self._load_state()

    def _load_state(self) -> dict:
        if os.path.exists(self.state_path):
            with open(self.state_path) as f:
                return json.load(f)
        return {"dump": self.dump, "done": [], "facts": {}}

    def _save_state(self) -> None:
        with open(self.state_path, "w") as f:
            json.dump(self.state, f, indent=2)

    def log(self, message: str) -> None:
        print(message, flush=True)

    def run(self) -> int:
        for stage in STAGES:
            if stage in self.state["done"]:
                self.log(f"[{stage}] already done, skipping (resumable)")
                continue
            self.log(f"[{stage}] …")
            try:
                getattr(self, f"stage_{stage}")()
            except StageNotBuilt as exc:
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
        with open(self.profile_path) as f:
            profile = json.load(f)
        digest = sha256(self.dump)
        self.state["facts"]["sha256"] = digest
        expected = profile.get("xex_sha256", "")
        if expected and expected != digest:
            raise StageNotBuilt(
                f"hash mismatch: profile expects {expected}, dump is {digest}"
            )
        self.log(f"  profile={profile.get('title', '?')} sha256={digest}")

    # --- not built yet (fail loudly, never fake) ----------------------------
    def stage_decrypt(self) -> None:
        raise StageNotBuilt("XEX unpack/decrypt is roadmap stage 3, not built yet")

    def stage_lift(self) -> None:
        raise StageNotBuilt(
            "Xenon PPC64 → ARM64 lift is roadmap stage 4, not built yet"
        )

    def stage_compile(self) -> None:
        raise StageNotBuilt("guest compile is roadmap stage 6, not built yet")

    def stage_package(self) -> None:
        raise StageNotBuilt("packaging is roadmap stage 7, not built yet")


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
