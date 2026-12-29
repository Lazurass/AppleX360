import json
import os
import struct
import tempfile
import unittest

from x360.pe import PeError, parse_pe
from x360.pipeline import Pipeline, StageNotBuilt

BASE = 0x82000000
TEXT_RVA = 0x1000
PDATA_RVA = 0x2000

# func1 @ BASE+0x1000: bl func2 ; li r3,42 ; blr
# func2 @ BASE+0x100C: sc (unimplemented) ; blr
FUNC1 = [0x4800000D, 0x3860002A, 0x4E800020]
FUNC2 = [0x44000002, 0x4E800020]
# leaf @ BASE+0x1014, bl-target only (not in .pdata): blr
LEAF = [0x4E800020]
TEXT_WORDS = FUNC1 + FUNC2 + LEAF
# patch func1's bl to also be countable: it targets func2 (in .pdata).
# Add a bl to the leaf inside func2's slot would change coverage counts,
# so instead func1 bl -> func2 and we check missing via a second image
# variant in the dedicated test below.


def build_pe(text_words=TEXT_WORDS, pdata_entries=None):
    if pdata_entries is None:
        pdata_entries = [
            (BASE + TEXT_RVA, 0x40000000 | (len(FUNC1) << 8) | 0x03),
            (BASE + TEXT_RVA + 12, (len(FUNC2) << 8)),
            (0, 0),                                   # padding -> skipped
            (BASE + 0x9000, 4 << 8),                  # outside code
            (BASE + TEXT_RVA, 2 << 8),                # duplicate
        ]
    text = struct.pack(f">{len(text_words)}I", *text_words)
    pdata = b"".join(struct.pack(">II", b, p) for b, p in pdata_entries)

    pe_off = 0x80
    optional_size = 224
    # Flat XEX-loaded image: section bytes live at their RVA
    # (.text 0x1000, .pdata 0x2000).  The header PointerToRawData
    # values below (0x200/0x400) are deliberately the stale file
    # layout, like Deadpool's 0x5C00-off .text; parsers must
    # ignore them or every function reads the wrong bytes.
    data = bytearray(0x3000)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_off)
    data[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, pe_off + 4,
                     0x01F2, 2, 0, 0, 0, optional_size, 0x0102)
    optional = pe_off + 24
    struct.pack_into("<H", data, optional, 0x10B)          # PE32
    struct.pack_into("<I", data, optional + 16, TEXT_RVA)  # entry RVA
    struct.pack_into("<I", data, optional + 28, BASE)      # image base
    struct.pack_into("<I", data, optional + 56, 0x3000)    # size of image
    table = optional + optional_size
    for i, (name, vsize, vaddr, raw, raw_ptr, chars) in enumerate([
            (b".text", len(text), TEXT_RVA, len(text), 0x200, 0x60000020),
            (b".pdata", len(pdata), PDATA_RVA, len(pdata), 0x400,
             0x40000040)]):
        off = table + i * 40
        data[off:off + len(name)] = name
        struct.pack_into("<IIII", data, off + 8, vsize, vaddr, raw, raw_ptr)
        struct.pack_into("<I", data, off + 36, chars)
    data[TEXT_RVA:TEXT_RVA + len(text)] = text
    data[PDATA_RVA:PDATA_RVA + len(pdata)] = pdata
    return bytes(data)


class PeParseTests(unittest.TestCase):
    def test_parse_headers_and_sections(self):
        image = parse_pe(build_pe())
        self.assertEqual(image.machine, 0x01F2)
        self.assertEqual(image.image_base, BASE)
        self.assertEqual(image.entry_va, BASE + TEXT_RVA)
        self.assertEqual([s.name for s in image.sections],
                         [".text", ".pdata"])
        self.assertTrue(image.section(".text").is_code)
        self.assertFalse(image.section(".pdata").is_code)
        # Flat image: raw_pointer is the RVA, never the header's
        # stale file-layout PointerToRawData (0x200/0x400 here).
        self.assertEqual(image.section(".text").raw_pointer, TEXT_RVA)
        self.assertEqual(image.section(".pdata").raw_pointer, PDATA_RVA)

    def test_rejects_non_pe(self):
        with self.assertRaises(PeError):
            parse_pe(b"NOPE" + b"\0" * 128)

    def test_pdata_discovery_and_skips(self):
        image = parse_pe(build_pe())
        functions, skipped = image.discover_functions()
        self.assertEqual(
            [(f.address, f.size) for f in functions],
            [(BASE + TEXT_RVA, 12), (BASE + TEXT_RVA + 12, 8)])
        reasons = [e["reason"] for e in skipped]
        self.assertEqual(len(skipped), 3)
        self.assertTrue(any("padding" in r for r in reasons))
        self.assertTrue(any("outside" in r for r in reasons))
        self.assertTrue(any("duplicate" in r for r in reasons))

    def test_packed_length_bits_8_to_29(self):
        # packed 0x40000903 -> 9 instructions -> 0x24 bytes
        words = [0x4E800020] * 9
        image = parse_pe(build_pe(
            text_words=words,
            pdata_entries=[(BASE + TEXT_RVA, 0x40000903)]))
        functions, skipped = image.discover_functions()
        self.assertEqual([(f.address, f.size) for f in functions],
                         [(BASE + TEXT_RVA, 0x24)])
        self.assertEqual(skipped, [])

    def test_words_at_va_big_endian(self):
        image = parse_pe(build_pe())
        self.assertEqual(image.words_at_va(BASE + TEXT_RVA, 3), FUNC1)
        self.assertIsNone(image.words_at_va(BASE + 0x9000, 1))

    def test_bl_target_missing_from_pdata(self):
        # func1: bl leaf(+0x14) ; blr   leaf: blr (no .pdata entry)
        words = [0x48000015, 0x4E800020, 0x38600001, 0x38600002,
                 0x38600003, 0x4E800020]
        image = parse_pe(build_pe(
            text_words=words,
            pdata_entries=[(BASE + TEXT_RVA, 2 << 8)]))
        functions, _ = image.discover_functions()
        self.assertEqual(
            image.bl_targets_missing_from_pdata(functions),
            [BASE + TEXT_RVA + 0x14])


class PipelineLiftTests(unittest.TestCase):
    def _pipeline(self, tmp):
        return Pipeline(os.path.join(tmp, "dump.iso"), None,
                        os.path.join(tmp, "build"))

    def test_stage_lift_writes_c_and_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            pipe = self._pipeline(tmp)
            with open(os.path.join(pipe.workdir, "basefile.pe"),
                      "wb") as f:
                f.write(build_pe())
            pipe.stage_lift()

            with open(os.path.join(pipe.workdir, "lifted.c")) as f:
                c = f.read()
            self.assertIn(f"void sub_{BASE + TEXT_RVA:08x}", c)
            self.assertIn(f"void sub_{BASE + TEXT_RVA + 12:08x}", c)
            self.assertIn("PPC_UNIMPLEMENTED", c)  # sc, loud not silent

            with open(os.path.join(pipe.workdir,
                                   "lift-coverage.json")) as f:
                report = json.load(f)
            self.assertEqual(report["functions_discovered"], 2)
            self.assertEqual(report["pdata_entries_skipped"], 3)
            self.assertEqual(report["instructions"], 5)
            self.assertEqual(report["implemented"], 4)
            self.assertEqual(report["unimplemented"], 1)
            self.assertEqual(report["implemented_percent"], 80.0)
            self.assertEqual(len(report["unimplemented_examples"]), 1)
            self.assertEqual(
                report["unimplemented_examples"][0]["mnemonic"], "sc")
            self.assertEqual(pipe.state["facts"]["lift"]
                             ["functions_discovered"], 2)

    def test_stage_lift_without_basefile_stops_honestly(self):
        with tempfile.TemporaryDirectory() as tmp:
            pipe = self._pipeline(tmp)
            with self.assertRaises(StageNotBuilt):
                pipe.stage_lift()


if __name__ == "__main__":
    unittest.main()
