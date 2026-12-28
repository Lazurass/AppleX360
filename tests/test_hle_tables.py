"""HLE ordinal tables + implemented-names consistency.

Parses ios/Sources/AppleX360/Hle.swift: full Xenia ordinal tables
must be complete/unique with corrected ordinals, and
implementedNames must exactly match the HLE_IMPL/HLE_GRP
definitions in the generated C core (no fake implemented claims).
"""
import re
import unittest
from pathlib import Path

HLE = Path(__file__).resolve().parent.parent / \
    "ios/Sources/AppleX360/Hle.swift"


def _tables(src):
    out = {}
    for name, nxt in [("krnlNames", "static let xamNames"),
                      ("xamNames", "static func exportName")]:
        seg = src[src.index("static let " + name):src.index(nxt)]
        raw = "".join(re.findall(r'"([0-9]+:[^"]*)"', seg))
        pairs = [p.split(":", 1) for p in raw.split(";") if p]
        out[name] = {int(o): n for o, n in pairs}
        assert len(pairs) == len(out[name]), f"{name} dup ordinals"
    return out


class HleTables(unittest.TestCase):
    def test_full_tables(self):
        t = _tables(HLE.read_text())
        assert len(t["krnlNames"]) == 922
        assert len(t["xamNames"]) == 1735
        # corrected ordinals (old subset tables had these wrong)
        assert t["xamNames"][598] == "XamUserIsParentalControlled"
        assert t["xamNames"][970] == "XGetAudioFlags"
        assert t["xamNames"][600] == "XamContentCreate"
        assert t["xamNames"][652] == "XNotifyPositionUI"
        assert t["krnlNames"][129] == "KeQueryBasePriorityThread"
        assert t["krnlNames"][266] == "ObLookupAnyThreadByThreadId"
        assert t["krnlNames"][319] == "RtlTimeFieldsToTime"
        assert t["krnlNames"][345] == "XeCryptAesKey"
        # Deadpool first-20 ordinals (beta-53 log) still resolve
        for o in [652, 977, 972, 651, 422, 424, 423, 400, 401, 402,
                  503, 526, 528, 531, 530, 642, 759, 522, 504, 700]:
            assert o in t["xamNames"], o
        for o in [53, 256, 180, 177, 329, 265, 52, 71, 69, 602, 601,
                  599, 598, 219, 59, 259, 260, 143, 21, 40]:
            assert o in t["krnlNames"], o


    def test_implemented_matches_definitions(self):
        src = HLE.read_text()
        impl = set(re.findall(
            r'"([^"]+)"',
            re.search(r"static let implementedNames: Set<String> = \[(.*?)\n    \]",
                      src, re.S).group(1)))
        core = src.split('static let hleCoreC = #"""', 1)[1] \
                  .rsplit('"""#', 1)[0]
        defs = set(re.findall(r"HLE_IMPL\(([A-Za-z0-9_]+)\)", core))
        defs |= set(re.findall(r"HLE_GRP\(([A-Za-z0-9_]+),", core))
        defs |= set(re.findall(r"HLE_GRP_WSA\(([A-Za-z0-9_]+)\)", core))
        defs.discard("name")
        for bits in re.findall(r"HLE_SHA_FUNCS\((\d+)\)", core):
            for suf in ["Init", "Update", "Final", ""]:
                defs.add(f"XeCryptSha{bits}{suf}")
        assert impl == defs, (sorted(impl - defs), sorted(defs - impl))
        assert len(impl) >= 2300
        # every implemented name exists in the tables
        t = _tables(src)
        names = set(t["krnlNames"].values()) | set(t["xamNames"].values())
        assert impl <= names, sorted(impl - names)


    def test_loud_list_wired(self):
        src = HLE.read_text()
        assert "var loudStubs" in src
        root = HLE.parent
        assert "loudStubs" in (root / "ContentView.swift").read_text()
        assert '"loudStubs": result.loudStubs' in \
            (root / "Runtime.swift").read_text()


if __name__ == "__main__":
    unittest.main()
