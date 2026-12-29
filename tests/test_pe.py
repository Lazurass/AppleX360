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
RDATA_RVA = 0x2800
NOP = 0x60000000
BLR = 0x4E800020


def va(offset):
    """Guest VA at .text + offset."""
    return BASE + TEXT_RVA + offset


def bl_word(pc, target):
    return 0x48000001 | ((target - pc) & 0x03FFFFFC)


def b_word(pc, target):
    return 0x48000000 | ((target - pc) & 0x03FFFFFC)


def beq_word(pc, target):
    # bc BO=12 (branch if true), BI=2 (CR0 EQ)
    return 0x41820000 | ((target - pc) & 0xFFFC)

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


def build_pe(text_words=TEXT_WORDS, pdata_entries=None, rdata_words=None):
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
    rdata = (b"" if rdata_words is None else
             struct.pack(f">{len(rdata_words)}I", *rdata_words))
    # Oversized .text (the 8192-byte tail-cap test) pushes .pdata /
    # .rdata past their usual RVAs instead of overlapping them.
    pdata_rva = PDATA_RVA
    if TEXT_RVA + len(text) > pdata_rva:
        pdata_rva = (TEXT_RVA + len(text) + 15) & ~15
    rdata_rva = RDATA_RVA
    if pdata_rva + len(pdata) > rdata_rva:
        rdata_rva = (pdata_rva + len(pdata) + 15) & ~15
    image_size = max(0x3000, pdata_rva + len(pdata),
                     rdata_rva + len(rdata))

    pe_off = 0x80
    optional_size = 224
    # Flat XEX-loaded image: section bytes live at their RVA
    # (.text 0x1000, .pdata 0x2000).  The header PointerToRawData
    # values below (0x200/0x400/0x600) are deliberately the stale
    # file layout, like Deadpool's 0x5C00-off .text; parsers must
    # ignore them or every function reads the wrong bytes.
    data = bytearray(image_size)
    sections = [
        (b".text", len(text), TEXT_RVA, len(text), 0x200, 0x60000020),
        (b".pdata", len(pdata), pdata_rva, len(pdata), 0x400,
         0x40000040),
    ]
    if rdata_words is not None:
        sections.append((b".rdata", len(rdata), rdata_rva, len(rdata),
                         0x600, 0x40000040))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_off)
    data[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, pe_off + 4,
                     0x01F2, len(sections), 0, 0, 0, optional_size,
                     0x0102)
    optional = pe_off + 24
    struct.pack_into("<H", data, optional, 0x10B)          # PE32
    struct.pack_into("<I", data, optional + 16, TEXT_RVA)  # entry RVA
    struct.pack_into("<I", data, optional + 28, BASE)      # image base
    struct.pack_into("<I", data, optional + 56, image_size)
    table = optional + optional_size
    for i, (name, vsize, vaddr, raw, raw_ptr, chars) in enumerate(sections):
        off = table + i * 40
        data[off:off + len(name)] = name
        struct.pack_into("<IIII", data, off + 8, vsize, vaddr, raw, raw_ptr)
        struct.pack_into("<I", data, off + 36, chars)
    data[TEXT_RVA:TEXT_RVA + len(text)] = text
    data[pdata_rva:pdata_rva + len(pdata)] = pdata
    if rdata:
        data[rdata_rva:rdata_rva + len(rdata)] = rdata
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


class GapEntryBodyTests(unittest.TestCase):
    def _gap(self, words, pdata_entries, rdata_words=None):
        image = parse_pe(build_pe(text_words=words,
                                  pdata_entries=pdata_entries,
                                  rdata_words=rdata_words))
        functions, _ = image.discover_functions()
        return image.gap_entry_bodies(functions)

    def test_bl_to_leaf_in_gap_gets_body_and_extra_entry(self):
        # func @+0x00: bl leaf ; blr     leaf @+0x10 (no .pdata):
        # li r3,1 ; blr ; li r3,2 (past the terminator, excluded)
        words = [bl_word(va(0), va(0x10)), BLR, NOP, NOP,
                 0x38600001, BLR, 0x38600002]
        bodies, extra = self._gap(words, [(va(0), 2 << 8)])
        self.assertEqual([(f.address, f.size, f.section) for f in bodies],
                         [(va(0x10), 8, ".text")])
        self.assertEqual(extra, [va(0x10)])

    def test_bc_and_backward_bl_targets_found(self):
        # func @+0x10: beq leaf_fwd ; bl leaf_back ; blr
        # leaf_back @+0x00: li ; blr   leaf_fwd @+0x20: li ; blr
        words = [0x38600001, BLR, NOP, NOP,
                 beq_word(va(0x10), va(0x20)),
                 bl_word(va(0x14), va(0)),
                 BLR, NOP,
                 0x38600002, BLR]
        bodies, extra = self._gap(words, [(va(0x10), 3 << 8)])
        self.assertEqual([(f.address, f.size) for f in bodies],
                         [(va(0), 8), (va(0x20), 8)])
        self.assertEqual(extra, [va(0), va(0x20)])

    def test_data_pointer_only_leaf_found(self):
        # No branch reaches the leaf @+0x10; only a .rdata pointer.
        # .rdata also holds junk, a .pdata start (excluded) and an
        # unaligned code address (excluded).
        words = [0x38600001, BLR, NOP, NOP, 0x38600002, BLR]
        bodies, extra = self._gap(
            words, [(va(0), 2 << 8)],
            rdata_words=[va(0x10), 0x12345678, va(0), va(0x10) + 2])
        self.assertEqual([(f.address, f.size) for f in bodies],
                         [(va(0x10), 8)])
        self.assertEqual(extra, [va(0x10)])

    def test_metadata_sections_not_scanned_for_pointers(self):
        # A skipped .pdata record (zero length) holds the leaf's
        # address; .pdata is metadata, so it must not count as a
        # function pointer.  Nothing else references the leaf.
        words = [0x38600001, BLR, NOP, NOP, 0x38600002, BLR]
        bodies, extra = self._gap(
            words, [(va(0), 2 << 8), (va(0x10), 0)])
        self.assertEqual(bodies, [])
        self.assertEqual(extra, [])

    def test_interior_data_pointer_is_extra_without_body(self):
        # func @+0x00 size 16; .rdata points at +0x08, inside it.
        words = [0x38600001, 0x38600002, 0x38600003, BLR]
        bodies, extra = self._gap(words, [(va(0), 4 << 8)],
                                  rdata_words=[va(0x08)])
        self.assertEqual(bodies, [])
        self.assertEqual(extra, [va(0x08)])

    def test_terminator_truncates_before_data_and_next_function(self):
        # leaf @+0x10: li ; blr, then data words, then the next
        # .pdata function @+0x30.  Body ends right after the blr.
        words = ([bl_word(va(0), va(0x10)), BLR, NOP, NOP,
                  0x38600001, BLR]
                 + [0xDEADBEEF] * 6
                 + [0x38600003, BLR])
        bodies, extra = self._gap(
            words, [(va(0), 2 << 8), (va(0x30), 2 << 8)])
        self.assertEqual([(f.address, f.size) for f in bodies],
                         [(va(0x10), 8)])
        self.assertLess(bodies[0].end, va(0x30))
        self.assertEqual(extra, [va(0x10)])

    def test_nearby_gap_entries_cluster_into_one_body(self):
        # func calls both leaves; leaf A @+0x20 falls through into
        # leaf B @+0x28, whose blr ends both tails at +0x30.
        words = ([bl_word(va(0), va(0x20)), bl_word(va(4), va(0x28)),
                  BLR] + [NOP] * 5
                 + [0x38600001, 0x38600002,      # A @+0x20
                    0x38600003, BLR,             # B @+0x28
                    0x38600004])
        bodies, extra = self._gap(words, [(va(0), 3 << 8)])
        self.assertEqual([(f.address, f.size) for f in bodies],
                         [(va(0x20), 0x10)])
        self.assertEqual(extra, [va(0x20), va(0x28)])

    def test_worklist_follows_gap_leaf_to_leaf_and_interior(self):
        # func @+0x00: bl A ; blr (interior target +0x04 below)
        # A @+0x10: bl B ; b func+4     B @+0x20: li ; blr
        words = [bl_word(va(0), va(0x10)), BLR, NOP, NOP,
                 bl_word(va(0x10), va(0x20)), b_word(va(0x14), va(4)),
                 0xDEADBEEF, 0xDEADBEEF,
                 0x38600001, BLR]
        bodies, extra = self._gap(words, [(va(0), 2 << 8)])
        self.assertEqual([(f.address, f.size) for f in bodies],
                         [(va(0x10), 8), (va(0x20), 8)])
        self.assertEqual(extra, [va(4), va(0x10), va(0x20)])

    def test_tail_capped_at_8192_without_terminator(self):
        # Leaf @+0x08 is 2100 nops then blr: no terminator inside
        # the cap, so the body is exactly 8192 bytes, not refused.
        words = [bl_word(va(0), va(8)), BLR] + [NOP] * 2100 + [BLR]
        bodies, extra = self._gap(words, [(va(0), 2 << 8)])
        self.assertEqual([(f.address, f.size) for f in bodies],
                         [(va(8), 8192)])
        self.assertEqual(extra, [va(8)])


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
