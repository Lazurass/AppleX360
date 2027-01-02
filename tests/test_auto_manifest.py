import struct, sys, unittest
sys.path.insert(0, "rexglue/tools")
from auto_manifest import generate, load_pins, SETJMP_WORD, LONGJMP_WORD

BASE = 0x82000000
def synthetic_pe():
    # flat image: headers 0x1000, .text RVA 0x1000 size 0x100, .pdata 0x2000, .rdata 0x3000
    data = bytearray(0x4000)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, 0x01F2, 3)          # machine, nsec
    struct.pack_into("<H", data, 0x94, 0xE0)                # opt size
    opt = 0x98
    struct.pack_into("<I", data, opt + 16, 0x1000)          # entry RVA
    struct.pack_into("<I", data, opt + 28, BASE)            # image base
    secs = [(".text", 0x100, 0x1000, 0x60000020),
            (".pdata", 0x18, 0x2000, 0x40000040),
            (".rdata", 0x10, 0x3000, 0x40000040)]
    for i, (name, vsize, va, chars) in enumerate(secs):
        o = opt + 0xE0 + i * 40
        data[o:o+len(name)] = name.encode()
        struct.pack_into("<II", data, o + 8, vsize, va)
        struct.pack_into("<I", data, o + 36, chars)
    def word(rva, w): struct.pack_into(">I", data, rva, w)
    # .text: entry bl -> leaf 0x82001040 (not in pdata); setjmp/longjmp bodies in pdata
    word(0x1000, (18 << 26) | 0x40 | 1)                     # bl +0x40
    word(0x1004, 0x4E800020)                                # blr
    word(0x1040, 0x4E800020)                                # leaf blr
    word(0x1080, SETJMP_WORD); word(0x1084, 0x4E800020)
    word(0x10C0, LONGJMP_WORD); word(0x10C4, 0x4E800020)
    # .pdata: entry, setjmp, longjmp (8 instr each)
    for i, va in enumerate((BASE+0x1000, BASE+0x1080, BASE+0x10C0)):
        struct.pack_into(">II", data, 0x2000 + i*8, va, (8 << 8) | 3)
    # .rdata: vtable pointer to leaf
    word(0x3000, BASE + 0x1040)
    return bytes(data)

INFO = {"title_id": "4D5307E6", "xex_sha256": "a" * 64}

class T(unittest.TestCase):
    def test_generic_unknown_game(self):
        out = generate(INFO, synthetic_pe())
        r = out["report"]
        self.assertFalse(r["known_pin"])
        self.assertEqual(r["pdata_functions"], 3)
        # Verified ReXGlue schema: keyed [entrypoint.functions], setjmp in
        # [entrypoint]; NO [[functions]] array, no reference-addresses file.
        self.assertIn("[entrypoint.functions]", out["manifest.toml"])
        self.assertIn("0x82001040 = {}", out["manifest.toml"])
        self.assertIn("setjmp_address = 0x82001080", out["manifest.toml"])
        self.assertIn("longjmp_address = 0x820010c0", out["manifest.toml"])
        self.assertNotIn("[[functions]]", out["manifest.toml"])
        self.assertNotIn("reference-addresses.toml", out)
        self.assertIn('name = "title_4d5307e6_aaaaaaaa"', out["manifest.toml"])
        self.assertNotIn("title-", out["manifest.toml"])
        self.assertIn('"playable": false', out["profile.json"])
    def test_deadpool_pin_fast_path(self):
        info = {"title_id": "415608EC",
                "xex_sha256": "5a78a5f5319d79a2d64eebff5be10aed83b06263c1ad69a39d077fd6da82c002"}
        out = generate(info, None, load_pins("rexglue/profiles"))
        self.assertTrue(out["report"]["known_pin"])
        self.assertIn("setjmp_address = 0x82f8f1d0", out["manifest.toml"])
    def test_bad_hash_rejected(self):
        with self.assertRaises(ValueError):
            generate({"title_id": "415608EC", "xex_sha256": "zz"}, None)

if __name__ == "__main__":
    unittest.main()
