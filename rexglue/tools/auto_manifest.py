#!/usr/bin/env python3
"""AppleX360 auto-manifest generator prototype (any-game generic builder).

Inputs : inspect/profile JSON (title_id, xex_sha256, image_base, entry_point)
         + optional decrypted flat basefile.pe for function discovery.
Outputs: manifest.toml (ReXGlue codegen, verified schema 2027-01-02:
         [project]/[entrypoint], setjmp/longjmp inside [entrypoint],
         manual functions as keyed [entrypoint.functions] table — there
         is NO [[functions]] array in ReXGlue), profile.json (cache record
         keyed by xex sha256). No game code is emitted; addresses only.

Discovery mirrors AppleX360 x360/pe.py (read-only reference):
.pdata functions, bl targets missing from .pdata, aligned data-pointer
scan outside .pdata/.reloc/.idata. Manual-function list = candidates
not in .pdata. setjmp/longjmp detected by CRT pattern
std r13,152(r3) / ld r13,152(r7) (per Sleeping Dogs manifest note).
Unknown/ambiguous results are reported, never guessed silently.
"""
from __future__ import annotations
import argparse, hashlib, json, re, struct, sys
from pathlib import Path

SDK_VERSION = "0.13.1"  # pinned; see rexglue/PINS.toml

def load_pins(profiles_dir=None):
    """Known-good pins are DATA (rexglue/profiles/*.json), never code.
    Fast path only; the generic path must work without any pin."""
    pins = {}
    if profiles_dir:
        for f in sorted(Path(profiles_dir).glob("*.json")):
            if f.name == "schema.json":
                continue
            d = json.loads(f.read_text())
            sha = str(d.get("xex_sha256", "")).lower()
            if re.fullmatch(r"[0-9a-f]{64}", sha):
                pins[sha] = d
    return pins

def _std(rs, ra, ds): return (62 << 26) | (rs << 21) | (ra << 16) | (ds & ~3)
def _ld(rt, ra, ds): return (62 << 26) | (rt << 21) | (ra << 16) | (ds & ~3) | 1
SETJMP_WORD, LONGJMP_WORD = _std(13, 3, 152), _ld(13, 7, 152)

class PE:
    """Minimal flat-image PE reader (bytes at RVA; PointerToRawData stale)."""
    def __init__(self, data: bytes):
        if data[:2] != b"MZ": raise ValueError("basefile.pe: no MZ")
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off+4] != b"PE\0\0": raise ValueError("no PE sig")
        machine, nsec = struct.unpack_from("<HH", data, pe_off + 4)
        if machine != 0x01F2: raise ValueError(f"machine {machine:#x} != PPC BE")
        opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
        opt = pe_off + 24
        self.image_base = struct.unpack_from("<I", data, opt + 28)[0]
        self.entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
        self.data, self.sections = data, []
        for i in range(nsec):
            o = opt + opt_size + i * 40
            name = data[o:o+8].split(b"\0")[0].decode("ascii", "replace")
            vsize, va = struct.unpack_from("<II", data, o + 8)
            chars = struct.unpack_from("<I", data, o + 36)[0]
            self.sections.append(dict(name=name, va=va, size=vsize, chars=chars))
    def bytes_at(self, rva, size):
        return self.data[rva:rva+size] if 0 <= rva and rva+size <= len(self.data) else None
    def code_sections(self):
        return [s for s in self.sections if s["chars"] & 0x20000000]
    def in_code(self, va):
        rva = va - self.image_base
        return any(s["va"] <= rva < s["va"] + s["size"] for s in self.code_sections())
    def pdata_functions(self):
        sec = next((s for s in self.sections if s["name"] == ".pdata"), None)
        if not sec: return [], ["no .pdata section"]
        raw = self.bytes_at(sec["va"], sec["size"]) or b""
        funcs, skipped = [], []
        for i in range(0, len(raw) - 7, 8):
            begin, packed = struct.unpack_from(">II", raw, i)
            size = ((packed >> 8) & 0x3FFFFF) * 4
            if begin and size and self.in_code(begin): funcs.append((begin, size))
            elif begin: skipped.append(f"pdata {begin:#x} invalid/outside code")
        return sorted(set(funcs)), skipped
    def words(self, sec):
        raw = self.bytes_at(sec["va"], sec["size"]) or b""
        for i in range(0, len(raw) - 3, 4):
            yield self.image_base + sec["va"] + i, struct.unpack_from(">I", raw, i)[0]
    def branch_targets(self):
        out = set()
        for s in self.code_sections():
            for pc, w in self.words(s):
                if w >> 26 != 18: continue
                li = w & 0x03FFFFFC
                if li & 0x02000000: li -= 0x04000000
                t = (li if w & 2 else pc + li) & 0xFFFFFFFF
                if self.in_code(t): out.add(t)
        return out
    def data_pointers(self):
        out = set()
        for s in self.sections:
            if s in self.code_sections() or s["name"] in (".pdata", ".reloc", ".idata"):
                continue
            for _pc, w in self.words(s):
                if w % 4 == 0 and self.in_code(w): out.add(w)
        return out
    def find_pattern(self, word):
        return sorted(pc for s in self.code_sections()
                      for pc, w in self.words(s) if w == word)

def slug(title_id, sha):
    # [project].name must be a valid identifier (run #21: hyphens rejected)
    return f"title_{title_id.lower()}_{sha[:8]}"

def generate(info: dict, pe_data: bytes | None, pins: dict | None = None) -> dict:
    sha = info["xex_sha256"].lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha): raise ValueError("bad xex_sha256")
    title_id = str(info["title_id"]).upper()
    if not re.fullmatch(r"[0-9A-F]{8}", title_id): raise ValueError("bad title_id")
    pin = (pins or {}).get(sha)
    report = {"known_pin": bool(pin), "warnings": []}
    manual, setjmp, longjmp = [], None, None
    if pe_data:
        pe = PE(pe_data)
        funcs, skipped = pe.pdata_functions()
        known = {a for a, _ in funcs}
        cand = pe.branch_targets() | pe.data_pointers()
        manual = sorted(c for c in cand if c not in known)
        # Confidence categories (GPT): .pdata = verified boundary;
        # branch/data-pointer = candidate, NEVER silently trusted;
        # pin/manual = human-confirmed. Candidates go to
        # [entrypoint.functions] only as candidates, flagged here.
        report.update(confidence={"verified_pdata": len(funcs),
                                  "candidate_branch_or_pointer": len(manual),
                                  "manual_pin": bool(pin)},
                      pdata_functions=len(funcs), manual_candidates=len(manual),
                      skipped=skipped[:20], image_base=hex(pe.image_base),
                      entry_point=hex(pe.image_base + pe.entry_rva))
        for name, word in (("setjmp", SETJMP_WORD), ("longjmp", LONGJMP_WORD)):
            hits = pe.find_pattern(word)
            # pattern sits inside the function; entry = nearest pdata/manual <= hit
            starts = sorted(known | set(manual))
            entries = sorted({max((s for s in starts if s <= h), default=h) for h in hits})
            report[f"{name}_candidates"] = [hex(e) for e in entries]
            if len(entries) == 1:
                if name == "setjmp": setjmp = entries[0]
                else: longjmp = entries[0]
            elif entries:
                report["warnings"].append(f"{name}: {len(entries)} candidates, needs profile pick")
    if pin:  # fast path overrides only with exact-hash match
        setjmp = int(pin["setjmp_address"], 16)
        longjmp = int(pin["longjmp_address"], 16)
        report["pin_note"] = pin.get("note", "")
    if setjmp is None or longjmp is None:
        report["warnings"].append("setjmp/longjmp unresolved: codegen will need profile data")
    name = slug(title_id, sha)
    lines = [f'# Auto-generated by AppleX360 auto_manifest; metadata only.',
             f'# title {title_id} xex_sha256 {sha}', '',
             '[project]', f'name = "{name}"', f'sdk_version = "{SDK_VERSION}"',
             'game_root = "input"', '', '[entrypoint]',
             'file_path = "input/default.xex"',
             'out_directory_path = "generated/default"']
    if setjmp: lines.append(f"setjmp_address = {setjmp:#010x}")
    if longjmp: lines.append(f"longjmp_address = {longjmp:#010x}")
    if manual:
        lines += ['', '# candidate boundaries (branch/pointer discovery,',
                  '# not verified; see profile report.confidence)',
                  '[entrypoint.functions]']
        lines += [f"{a:#010x} = {{}}" for a in manual]
    manifest = "\n".join(lines) + "\n"
    profile = {"title_id": title_id, "xex_sha256": sha, "name": name,
               "known_pin": bool(pin), "playable": False,
               "stage": "manifest-generated", "report": report}
    return {"manifest.toml": manifest,
            "profile.json": json.dumps(profile, indent=2) + "\n", "report": report}

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("info_json"); ap.add_argument("--basefile"); ap.add_argument("--profiles")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    info = json.loads(Path(a.info_json).read_text())
    pe = Path(a.basefile).read_bytes() if a.basefile else None
    out = generate(info, pe, load_pins(a.profiles))
    d = Path(a.out); d.mkdir(parents=True, exist_ok=True)
    for k, v in out.items():
        if k != "report": (d / k).write_text(v)
    print(json.dumps(out["report"], indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
