"""Tests for the GuestCode.dylib linker mirror (x360/link.py).

Synthetic arm64.o objects (hand-crafted + via x360/arm64.py helpers)
link to a hand-written MH_DYLIB and parse back: export trie resolves
the 3 contract symbols, zero undefined-symbol machinery, every
BRANCH26 patched with the right delta/opcode, hook veneers + setter +
external stubs byte-checked, dispatch sorted.  Out-of-range and bad
objects fail loudly.  When llvm tools exist the dylib must also parse
under llvm-readobj; dlopen/execution needs arm64 Apple silicon, so
on this host it is parse-back only (stated, not faked).
"""

import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from x360 import link
from x360.arm64 import write_macho_object
from x360.link import LinkError, link_object, parse_dylib

BL = 0x94000000
B = 0x14000000
RET = 0xD65F03C0


def make_object(text_words, defined, undefined, relocs):
    """Hand-crafted arm64.o in the backend's exact format.
    defined: [(name, text_offset)], undefined: [name],
    relocs: [(text_offset, symbol_name)]."""
    text = struct.pack("<%dI" % len(text_words), *text_words)
    symbols = [(name, 0x0F, 1, off) for name, off in defined] + \
              [(name, 0x01, 0, 0) for name in undefined]
    index = {name: i for i, (name, *_r) in enumerate(symbols)}
    strtab = bytearray(b"\x00")
    strx = {}
    for name, *_r in symbols:
        strx[name] = len(strtab)
        strtab += name.encode() + b"\x00"
    sizeofcmds = 152 + 24 + 24 + 80
    text_off = 32 + sizeofcmds
    reloc_off = text_off + len(text)
    sym_off = reloc_off + 8 * len(relocs)
    str_off = sym_off + 16 * len(symbols)
    out = bytearray()
    out += struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 1, 4,
                       sizeofcmds, 0, 0)
    out += struct.pack("<II", 0x19, 152)
    out += b"\x00" * 16
    out += struct.pack("<QQQQIIII", 0, len(text), text_off, len(text),
                       7, 7, 1, 0)
    out += b"__text".ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00")
    out += struct.pack("<QQIIIIIIII", 0, len(text), text_off, 2,
                       reloc_off if relocs else 0, len(relocs),
                       0x80000400, 0, 0, 0)
    out += struct.pack("<IIIIII", 0x32, 24, 2, 17 << 16, 17 << 16, 0)
    out += struct.pack("<IIIIII", 0x2, 24, sym_off, len(symbols),
                       str_off, len(strtab))
    out += struct.pack("<II" + "I" * 18, 0xB, 80, 0, 0, 0, len(defined),
                       len(defined), len(undefined), *([0] * 12))
    assert len(out) == text_off
    out += text
    for offset, symbol in relocs:
        out += struct.pack("<iI", offset,
                           index[symbol] | 1 << 24 | 2 << 25
                           | 1 << 27 | 2 << 28)
    for name, n_type, n_sect, value in symbols:
        out += struct.pack("<IBBHQ", strx[name], n_type, n_sect, 0, value)
    out += strtab
    return bytes(out)


def basic_object():
    # sub_82001000: bl sub_82002000; bl _ppc_call_indirect;
    #               bl _ppc_trap; b sub_82fff000 (external); ret
    # sub_82002000: ret   (defined out of guest order on purpose)
    words = [BL, BL, BL, B, RET, RET]
    return make_object(
        words,
        defined=[("_sub_82002000", 20), ("_sub_82001000", 0)],
        undefined=["_ppc_call_indirect", "_ppc_trap", "_sub_82fff000"],
        relocs=[(0, "_sub_82002000"), (4, "_ppc_call_indirect"),
                (8, "_ppc_trap"), (12, "_sub_82fff000")])


def word_at(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def branch_delta(word):
    imm = word & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return imm * 4


class TestLinkBasic(unittest.TestCase):
    def setUp(self):
        self.dylib, self.stats = link_object(
            basic_object(), entry=0x82D7C338, image_base=0x82000000)
        self.parsed = parse_dylib(self.dylib)

    def test_stats_and_title_info(self):
        self.assertEqual(self.stats["dispatch_count"], 2)
        self.assertEqual(self.stats["external_stubs"], 1)
        self.assertEqual(self.stats["relocs_patched"], 4)
        self.assertTrue(self.stats["linked"])
        self.assertFalse(self.stats["playable"])
        title = self.parsed["title_info"]
        self.assertEqual(title["magic"], 0x41583336)
        self.assertEqual(title["version"], 2)
        self.assertEqual(title["entry"], 0x82D7C338)
        self.assertEqual(title["image_base"], 0x82000000)
        self.assertEqual(title["dispatch_count"], 2)
        self.assertEqual(title["external_count"], 1)

    def test_zero_undefined_and_segments(self):
        for cmd in (0x2, 0x22, 0x80000022, 0x80000034):   # symtab/dyld
            self.assertNotIn(cmd, self.parsed["commands"])
        self.assertIn(0x80000033, self.parsed["commands"])  # exports trie
        text = self.parsed["segments"]["__TEXT"]
        data = self.parsed["segments"]["__DATA"]
        self.assertEqual((text["vmaddr"], text["initprot"]), (0, 5))
        self.assertEqual(data["initprot"], 3)
        for seg in self.parsed["segments"].values():
            self.assertEqual(seg["vmaddr"] % 16384, 0)
            self.assertEqual(seg["vmsize"] % 16384, 0)
            self.assertEqual(seg["fileoff"] % 16384, 0)
        self.assertEqual(self.parsed["hook_slots"], (0, 0, 0))

    def test_exports_and_dispatch(self):
        exports = self.parsed["exports"]
        data = self.parsed["segments"]["__DATA"]
        self.assertEqual(exports["_applex360_title_info"],
                         data["vmaddr"] + 24)
        self.assertEqual(exports["_applex360_dispatch_table"],
                         data["vmaddr"] + 48)
        dispatch = self.parsed["dispatch"]
        self.assertEqual([g for g, _r, _t in dispatch],
                         [0x82001000, 0x82002000])       # sorted
        # textOffset is from mach-header base; the two subs are 20
        # bytes apart in the object, order swapped vs guest order.
        self.assertEqual(dispatch[0][2] - dispatch[1][2], -20)
        setter = exports["_applex360_set_runtime_hooks"]
        self.assertLess(setter, data["vmaddr"])          # in __TEXT

    def test_reloc_patch_deltas_and_opcodes(self):
        dispatch = {g: t for g, _r, t in self.parsed["dispatch"]}
        text_off = dispatch[0x82001000]
        # bl -> defined sub_82002000 (+20), BL opcode preserved.
        word = word_at(self.dylib, text_off)
        self.assertEqual(word >> 26, 0b100101)
        self.assertEqual(text_off + branch_delta(word),
                         dispatch[0x82002000])
        # Hook calls land on veneers right after the 24-byte text.
        veneers = text_off + 24
        for i, reloc_off in enumerate((4, 8)):
            word = word_at(self.dylib, text_off + reloc_off)
            self.assertEqual(word >> 26, 0b100101)
            self.assertEqual(text_off + reloc_off + branch_delta(word),
                             veneers + 20 * i)
        # Tail b -> external stub (after veneers + 40-byte setter),
        # B opcode preserved; stub tail-branches to external veneer.
        stub = veneers + 60 + 40
        word = word_at(self.dylib, text_off + 12)
        self.assertEqual(word >> 26, 0b000101)
        self.assertEqual(text_off + 12 + branch_delta(word), stub)
        stub_word = word_at(self.dylib, stub)
        self.assertEqual(stub_word >> 26, 0b000101)      # B, not BL
        self.assertEqual(stub + branch_delta(stub_word), veneers + 40)

    def test_veneer_and_setter_bytes(self):
        dispatch = {g: t for g, _r, t in self.parsed["dispatch"]}
        veneers = dispatch[0x82001000] + 24
        data_vmaddr = self.parsed["segments"]["__DATA"]["vmaddr"]
        for i in range(3):
            at = veneers + 20 * i
            adrp, ldr, cbz, br, brk = struct.unpack_from(
                "<IIIII", self.dylib, at)
            self.assertEqual(adrp & 0x9F00001F, 0x90000010)   # adrp x16
            imm = ((adrp >> 5) & 0x7FFFF) << 2 | (adrp >> 29) & 3
            if imm & (1 << 20):
                imm -= 1 << 21
            slot = data_vmaddr + 8 * i
            self.assertEqual((at & ~0xFFF) + imm * 4096, slot & ~0xFFF)
            self.assertEqual(ldr, 0xF9400000 | ((slot & 0xFFF) // 8) << 10
                             | 16 << 5 | 16)                  # ldr x16,[x16]
            self.assertEqual(cbz, 0xB4000000 | 2 << 5 | 16)   # cbz x16,+8
            self.assertEqual(br, 0xD61F0200)                  # br x16
            self.assertEqual(brk, 0xD4200000 | 0x360 << 5)    # brk #0x360
        setter = self.parsed["exports"]["_applex360_set_runtime_hooks"]
        words = struct.unpack_from("<10I", self.dylib, setter)
        self.assertEqual(words[0], 0xB4000000 | 9 << 5 | 0)   # cbz x0,brk
        self.assertEqual(words[3], 0xA9400801)                # ldp x1,x2,[x0]
        self.assertEqual(words[4], 0xF9000000 | 16 << 5 | 1)  # str x1,[x16]
        self.assertEqual(words[5], 0xF9000000 | 1 << 10 | 16 << 5 | 2)
        self.assertEqual(words[6], 0xF9400000 | 2 << 10 | 0 << 5 | 1)
        self.assertEqual(words[7], 0xF9000000 | 2 << 10 | 16 << 5 | 1)
        self.assertEqual(words[8], RET)
        self.assertEqual(words[9], 0xD4200000 | 0x360 << 5)


class TestLinkFromBackend(unittest.TestCase):
    def test_arm64_helper_object_links(self):
        blr = 0x4E800020
        def ppc_b(delta, lk):
            return 18 << 26 | (delta & 0x03FFFFFC) | lk
        functions = {
            0x82001000: [blr],
            # bl known fn, bl unknown thunk (external), blr
            0x82002000: [ppc_b(-0x1000, 1), ppc_b(0x1000, 1), blr],
        }
        obj, _stats = write_macho_object(functions)
        dylib, stats = link_object(obj, 0x82002000, 0x82000000)
        parsed = parse_dylib(dylib)
        self.assertEqual(stats["external_stubs"], 1)
        self.assertEqual([g for g, _r, _t in parsed["dispatch"]],
                         [0x82001000, 0x82002000])
        self.assertGreater(stats["relocs_patched"], 0)


    def test_range_dispatch_body_end_beta99(self):
        # Beta-99: indirect call to 0x824cf280, interior +0x1c of
        # sub_824cf264, never a direct-branch/data-pointer
        # candidate, so no exact dispatch row exists. The body
        # row must carry its end so the runtime range-dispatches
        # the miss into the body's jump table instead of fataling.
        blr = 0x4E800020
        li_r3_42 = 14 << 26 | 3 << 21 | 42
        words = [blr] * 16
        words[7] = li_r3_42          # 0x824cf264 + 0x1c
        words[8] = blr
        obj, _stats = write_macho_object({0x824CF264: words})
        dylib, _stats = link_object(obj, 0x824CF264, 0x82000000)
        parsed = parse_dylib(dylib)
        dispatch = {g: (end, t) for g, end, t in parsed["dispatch"]}
        self.assertNotIn(0x824CF280, dispatch)   # unregistered
        end, text_off = dispatch[0x824CF264]
        self.assertEqual(_stats["range_bodies"], 1)
        self.assertEqual(end, 0x824CF264 + 0x40)
        # Jump table in the body: adr at +12 words (prologue 5 +
        # dispatch; movz/movk pairs for the 0x824cf264 start and
        # size make the adr later -- find the ldr/br pair, adr is
        # two words before ldr).
        text = [word_at(dylib, text_off + 4 * i) for i in range(220)]
        ldr = text.index(0xB868692A)
        self.assertEqual(text[ldr + 2], 0xD61F0140)   # br x10
        adr = text[ldr - 1]
        delta = (((adr >> 5) & 0x7FFFF) << 2) | (adr >> 29)
        table = ldr - 1 + delta // 4
        entry = struct.unpack("<i", struct.pack(
            "<I", text[table + 7]))[0]   # guest offset 0x1c / 4
        target = table + entry // 4
        # Lands on the li r3, 42 sequence (movz x8, 42 first).
        self.assertEqual(text[target] & 0xFFE0001F,
                         0xD2800000 | 8)


class TestLinkFailures(unittest.TestCase):
    def test_bad_magic(self):
        with self.assertRaises(LinkError):
            link_object(b"\x00" * 64, 0, 0)

    def test_truncated(self):
        with self.assertRaises(LinkError):
            link_object(basic_object()[:100], 0, 0)

    def test_unknown_undefined_is_loud(self):
        obj = make_object([BL, RET], [("_sub_82001000", 0)],
                          ["_printf"], [(0, "_printf")])
        with self.assertRaisesRegex(LinkError, "_printf"):
            link_object(obj, 0, 0)

    def test_non_branch_reloc_word_is_loud(self):
        obj = make_object([RET, RET], [("_sub_82001000", 0),
                                       ("_sub_82002000", 4)],
                          [], [(0, "_sub_82002000")])
        with self.assertRaisesRegex(LinkError, "non-branch"):
            link_object(obj, 0, 0)

    def test_out_of_range_branch_uses_trampoline_islands(self):
        # Beta-100 regression: jump tables pushed Deadpool __text
        # past BL/B reach; far relocs must link via trampoline
        # islands instead of refusing (which packaged export-only,
        # no GuestCode.dylib).  Far internal both ways + far
        # external stub, in one >128MiB text.
        size = (1 << 27) + 4096
        text = bytearray(size)
        struct.pack_into("<I", text, 0, BL)          # bl sub B (far)
        struct.pack_into("<I", text, 4, BL)          # bl external
        struct.pack_into("<I", text, size - 8, BL)   # bl sub A (far)
        struct.pack_into("<I", text, size - 4, RET)
        defined = [("_sub_82001000", 0), ("_sub_82002000", size - 8)]
        undefined = ["_sub_82fff000"]
        relocs = [(0, "_sub_82002000"), (4, "_sub_82fff000"),
                  (size - 8, "_sub_82001000")]
        symbols = [(name, 0x0F, 1, off) for name, off in defined] + \
                  [(name, 0x01, 0, 0) for name in undefined]
        index = {name: i for i, (name, *_r) in enumerate(symbols)}
        strtab = bytearray(b"\x00")
        strx = {}
        for name, *_r in symbols:
            strx[name] = len(strtab)
            strtab += name.encode() + b"\x00"
        sizeofcmds = 152 + 24 + 24 + 80
        text_off = 32 + sizeofcmds
        reloc_off = text_off + size
        sym_off = reloc_off + 8 * len(relocs)
        str_off = sym_off + 16 * len(symbols)
        out = bytearray()
        out += struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 1, 4,
                           sizeofcmds, 0, 0)
        out += struct.pack("<II", 0x19, 152) + b"\x00" * 16
        out += struct.pack("<QQQQIIII", 0, size, text_off, size, 7, 7,
                           1, 0)
        out += b"__text".ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00")
        out += struct.pack("<QQIIIIIIII", 0, size, text_off, 2,
                           reloc_off, len(relocs), 0x80000400, 0, 0, 0)
        out += struct.pack("<IIIIII", 0x32, 24, 2, 17 << 16, 17 << 16, 0)
        out += struct.pack("<IIIIII", 0x2, 24, sym_off, len(symbols),
                           str_off, len(strtab))
        out += struct.pack("<II" + "I" * 18, 0xB, 80, 0, 0, 0,
                           len(defined), len(defined), len(undefined),
                           *([0] * 12))
        out += text
        for offset, symbol in relocs:
            out += struct.pack("<iI", offset,
                               index[symbol] | 1 << 24 | 2 << 25
                               | 1 << 27 | 2 << 28)
        for name, n_type, n_sect, value in symbols:
            out += struct.pack("<IBBHQ", strx[name], n_type, n_sect, 0,
                               value)
        out += strtab
        dylib, stats = link_object(bytes(out), 0x82001000, 0x82000000)
        parsed = parse_dylib(dylib)
        self.assertEqual(stats["trampolines"], 3)
        self.assertEqual(stats["trampoline_islands"], 2)
        self.assertLessEqual(stats["max_branch_delta"], 1 << 27)
        dispatch = {g: t for g, _r, t in parsed["dispatch"]}
        a_off, b_off = dispatch[0x82001000], dispatch[0x82002000]
        # Island at 0 (2 trampolines) shifts A; island at B too.
        dylib_text_off = parsed["segments"]["__TEXT"]["sections"][0]["offset"]
        self.assertEqual(a_off, dylib_text_off + 32)
        self.assertEqual(b_off, dylib_text_off + 32 + size - 8 + 16)

        def trampoline_target(at):
            adrp, add, br, brk = struct.unpack_from("<IIII", dylib, at)
            self.assertEqual(adrp & 0x9F00001F, 0x90000010)  # adrp x16
            imm = ((adrp >> 5) & 0x7FFFF) << 2 | (adrp >> 29) & 3
            if imm & (1 << 20):
                imm -= 1 << 21
            self.assertEqual(add & 0xFFC003FF, 0x91000210)   # add x16,x16
            self.assertEqual(br, 0xD61F0200)                 # br x16
            self.assertEqual(brk, 0xD4200000 | 0x361 << 5)
            return (at & ~0xFFF) + imm * 4096 + ((add >> 10) & 0xFFF)

        # A -> B and A -> external land on island-0 trampolines.
        for site, want in ((a_off, b_off),):
            word = word_at(dylib, site)
            self.assertEqual(word >> 26, 0b100101)           # BL kept
            self.assertEqual(trampoline_target(
                site + branch_delta(word)), want)
        word = word_at(dylib, a_off + 4)
        stub = parsed["exports"]["_applex360_set_runtime_hooks"] + 40
        self.assertEqual(trampoline_target(
            a_off + 4 + branch_delta(word)), stub)
        # B -> A lands on the island at B, target back at A.
        word = word_at(dylib, b_off)
        self.assertEqual(word >> 26, 0b100101)
        self.assertEqual(trampoline_target(
            b_off + branch_delta(word)), a_off)


class TestImportsBin(unittest.TestCase):
    def test_roundtrip_sorted_empty_name(self):
        blob = link.write_imports_bin([
            {"thunk": 0x82FFF010, "ordinal": 7, "name": "",
             "library": "xam.xex", "is_function": True},
            {"thunk": 0x82FFF000, "ordinal": 3, "name": "ExAllocatePool",
             "library": "xboxkrnl.exe", "is_function": True},
            {"thunk": 0x82FFF000, "ordinal": 4, "name": "KeTimeStampBundle",
             "library": "xboxkrnl.exe", "is_function": False},
        ])
        magic, version, count = struct.unpack_from("<4sII", blob, 0)
        # Duplicate thunk deduped (function wins) per guest format.
        self.assertEqual((magic, version, count), (b"AXIM", 1, 2))
        records = link.parse_imports_bin(blob)
        self.assertEqual([r["thunk"] for r in records],
                         [0x82FFF000, 0x82FFF010])
        self.assertEqual(records[0]["name"], "ExAllocatePool")
        self.assertTrue(records[0]["is_function"])
        self.assertEqual(records[1]["name"], "")
        self.assertEqual(records[1]["library"], "xam.xex")

    def test_empty(self):
        blob = link.write_imports_bin([])
        self.assertEqual(link.parse_imports_bin(blob), [])


class TestLlvmParses(unittest.TestCase):
    def test_llvm_objdump_exports(self):
        tool = next((shutil.which(name) for name in
                     ("llvm-objdump", "llvm-objdump-23", "llvm-objdump-22",
                      "llvm-objdump-21", "llvm-objdump-20")
                     if shutil.which(name)), None)
        if tool is None:
            self.skipTest("no llvm-objdump on this host; parse-back only")
        dylib, _stats = link_object(basic_object(), 0x82001000, 0x82000000)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "GuestCode.dylib"
            path.write_bytes(dylib)
            result = subprocess.run(
                [tool, "--macho", "--exports-trie", "-d",
                 str(path)], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("_applex360_title_info", "_applex360_dispatch_table",
                     "_applex360_set_runtime_hooks"):
            self.assertIn(name, result.stdout)


if __name__ == "__main__":
    unittest.main()
