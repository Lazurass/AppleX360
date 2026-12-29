"""Xbox 360 basefile PE parser + .pdata function discovery.

The decrypted/unpacked XEX payload (``basefile.pe``, produced by the
decrypt stage) is a PE32 image for machine 0x01F2 (PowerPC, big-endian
guest code) with little-endian PE headers, typically loaded at
0x82000000.  Section ``virtual_address`` values are RVAs; guest
addresses are ``image_base + rva``.

``basefile.pe`` is the XEX-loaded flat memory image, not the PE's
original file layout: a section's bytes sit at its RVA.  The header's
PointerToRawData is stale file-layout metadata (Deadpool ``.text`` is
off by 0x5C00) and must never be used to locate section bytes.

Function boundaries come from ``.pdata``: an array of 8-byte
IMAGE_CE_RUNTIME_FUNCTION entries, both words big-endian (guest order,
unlike the PE headers):

- word 0: BeginAddress — guest VA of the function start
  (e.g. 0x82xxxxxx, *not* an RVA).
- word 1: packed unwind info; bits 8..29 hold FunctionLength in
  32-bit instruction units, so ``size = ((packed >> 8) & 0x3FFFFF) * 4``.
  (Sanity: packed 0x40000903 -> 9 instructions -> 0x24 bytes.)

Honest limits: .pdata only lists functions that need unwinding.
Leaf functions / thunks reached only via pointers or ``bl`` may be
missing; ``bl_targets_missing_from_pdata`` counts those so the gap is
reported, never silently ignored, and ``gap_entry_bodies`` recovers
bodies for such entries (see its docstring for the false-positive
and size-cap tradeoffs).  Entries that don't validate
(zero/out-of-image/overlapping) are skipped and reported with reasons.
"""
from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

MACHINE_POWERPC_BE = 0x01F2
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000

# Gap-entry recovery (gap_entry_bodies): one entry's tail is capped
# at 8 KiB and a cluster of overlapping tails at 64 KiB, matching
# Translator.swift's entry-point lifting.
_GAP_TAIL_MAX = 8192
_GAP_CLUSTER_MAX = 65536
# Non-code sections whose words are address-like metadata records
# (unwind entries, relocations, import thunks), not function
# pointers; never scanned for data-pointer candidates.
_DATA_SCAN_SKIP = frozenset({".pdata", ".reloc", ".idata"})


def _branch_target(word: int, pc: int) -> int | None:
    """Direct branch target of a b/bl (op 18) or bc/bcl (op 16).

    AA bit selects absolute (sign-extended displacement as a 32-bit
    address) vs PC-relative.  Returns None for non-branch words.
    """
    op = word >> 26
    if op == 18:
        disp = word & 0x03FFFFFC
        if disp & 0x02000000:
            disp -= 0x04000000
    elif op == 16:
        disp = word & 0xFFFC
        if disp & 0x8000:
            disp -= 0x10000
    else:
        return None
    if word & 2:  # AA
        return disp & 0xFFFFFFFF
    return (pc + disp) & 0xFFFFFFFF


def _is_unconditional_terminator(word: int) -> bool:
    """blr / bctr / unconditional b: no fallthrough past this word."""
    return (word in (0x4E800020, 0x4E800420)
            or (word >> 26 == 18 and not word & 1))


class PeError(ValueError):
    pass


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int  # RVA
    raw_size: int
    # Offset of the section bytes inside flat basefile.pe.  This is
    # always virtual_address, NOT the header PointerToRawData.
    raw_pointer: int
    characteristics: int

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics
                    & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE))

    @property
    def span(self) -> int:
        """Bytes addressable in the loaded image (raw data may be less)."""
        return max(self.virtual_size, self.raw_size)

    def contains_rva(self, rva: int, size: int = 1) -> bool:
        return (self.virtual_address <= rva
                and rva + size <= self.virtual_address + self.span)


@dataclass
class Function:
    address: int  # guest VA
    size: int     # bytes, multiple of 4
    section: str = ""

    @property
    def end(self) -> int:
        return self.address + self.size

    @property
    def word_count(self) -> int:
        return self.size // 4


@dataclass
class PeImage:
    data: bytes
    machine: int
    image_base: int
    entry_rva: int
    size_of_image: int
    sections: list[Section] = field(default_factory=list)

    @property
    def entry_va(self) -> int:
        return self.image_base + self.entry_rva

    def section(self, name: str) -> Section | None:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def code_sections(self) -> list[Section]:
        return [s for s in self.sections if s.is_code]

    def rva_to_offset(self, rva: int, size: int = 1) -> int | None:
        for s in self.sections:
            if s.contains_rva(rva, size):
                off = s.raw_pointer + (rva - s.virtual_address)
                # Past raw data = zero-fill (BSS); no file bytes to read.
                if off + size <= s.raw_pointer + s.raw_size \
                        and off + size <= len(self.data):
                    return off
                return None
        return None

    def read_rva(self, rva: int, size: int) -> bytes | None:
        off = self.rva_to_offset(rva, size)
        if off is None:
            return None
        return self.data[off:off + size]

    def section_bytes(self, s: Section) -> bytes:
        end = min(s.raw_pointer + s.raw_size, len(self.data))
        return self.data[s.raw_pointer:end]

    def words_at_va(self, va: int, count: int) -> list[int] | None:
        """Big-endian guest instruction words at a guest VA."""
        raw = self.read_rva(va - self.image_base, count * 4)
        if raw is None or len(raw) < count * 4:
            return None
        return list(struct.unpack(f">{count}I", raw))

    # --- .pdata ---------------------------------------------------------
    def discover_functions(self) -> tuple[list[Function], list[dict]]:
        """Return (functions, skipped) from .pdata, sorted by address.

        ``skipped`` entries are {"begin": int, "packed": int,
        "reason": str} for every entry that failed validation —
        reported, never silently dropped.
        """
        pdata = self.section(".pdata")
        if pdata is None:
            return [], [{"begin": 0, "packed": 0,
                         "reason": "no .pdata section"}]
        raw = self.section_bytes(pdata)
        code = self.code_sections()
        functions: list[Function] = []
        skipped: list[dict] = []
        seen: set[int] = set()
        for off in range(0, len(raw) - 7, 8):
            begin, packed = struct.unpack_from(">II", raw, off)
            size = ((packed >> 8) & 0x3FFFFF) * 4

            def skip(reason: str) -> None:
                skipped.append({"begin": begin, "packed": packed,
                                "reason": reason})

            if begin == 0 and packed == 0:
                skip("zero padding entry")
                continue
            if size == 0:
                skip("zero function length")
                continue
            if begin % 4:
                skip("begin address not 4-byte aligned")
                continue
            if begin in seen:
                skip("duplicate begin address")
                continue
            rva = begin - self.image_base
            owner = next((s for s in code if s.contains_rva(rva, size)),
                         None)
            if owner is None:
                skip("begin/size outside every code section "
                     "(or past raw data)")
                continue
            if self.rva_to_offset(rva, size) is None:
                skip("function bytes past section raw data")
                continue
            seen.add(begin)
            functions.append(Function(begin, size, owner.name))

        functions.sort(key=lambda f: f.address)
        # Overlapping entries: keep the first (lowest), report the rest.
        kept: list[Function] = []
        for fn in functions:
            if kept and fn.address < kept[-1].end:
                skipped.append({"begin": fn.address, "packed": 0,
                                "reason": f"overlaps previous function "
                                          f"0x{kept[-1].address:08x}"})
                continue
            kept.append(fn)
        return kept, skipped

    def bl_targets_missing_from_pdata(
            self, functions: list[Function]) -> list[int]:
        """Unique ``bl`` targets in code sections with no .pdata entry.

        These are likely leaf functions/thunks .pdata doesn't list.
        Counted for the coverage report; their boundaries are unknown,
        so they are NOT lifted (never guessed).
        """
        known = {f.address for f in functions}
        missing: set[int] = set()
        for s in self.code_sections():
            raw = self.section_bytes(s)
            base_va = self.image_base + s.virtual_address
            for i in range(0, len(raw) - 3, 4):
                (word,) = struct.unpack_from(">I", raw, i)
                if word >> 26 != 18 or not (word & 1):  # b-form, LK=1
                    continue
                li = word & 0x03FFFFFC
                if li & 0x02000000:
                    li -= 0x04000000
                target = li if (word & 2) else base_va + i + li  # AA bit
                target &= 0xFFFFFFFF
                if target not in known and any(
                        c.contains_rva(target - self.image_base)
                        for c in self.code_sections()):
                    missing.add(target)
        return sorted(missing)

    def gap_entry_bodies(
            self, functions: list[Function]
    ) -> tuple[list[Function], list[int]]:
        """Recover bodies for entries .pdata doesn't list.

        Leaf functions have no unwind info, so they sit in the gaps
        between .pdata ranges; compiling only .pdata functions
        leaves them as external loud stubs (beta-90: entry
        0x82d7c338 called sub_82f892b0, which no import defined).
        This mirrors Translator.swift's entry-point lifting, plus a
        data-pointer scan for leaves reached only through vtables /
        function pointers.  ``functions`` is the .pdata list from
        ``discover_functions`` (sorted, non-overlapping; a sorted
        copy is used regardless).

        Candidates are (a) direct branch targets (op 18 b/bl,
        op 16 bc, AA handled) scanned in .pdata bodies, and
        (b) aligned big-endian words in non-code sections — except
        the metadata sections .pdata/.reloc/.idata, whose records
        are address-like but not function pointers — that hold a
        4-aligned address inside a code range.  .pdata starts are
        excluded; branch targets outside every code range (kernel
        imports) are excluded too and stay loud stubs.

        Returns ``(bodies, extra_entries)``.  ``extra_entries`` is
        every candidate that is not a .pdata start, sorted: interior
        targets (inside a .pdata function, for wrapper claiming
        into that body) and gap targets alike, including gap
        targets that start a returned body.  Gap targets get a
        tail ending at the first of: next .pdata start, code
        section end, target + 8192, or just past the first
        unconditional terminator (blr/bctr/b).  Tails are scanned
        for further branch targets as a worklist (interior finds
        join ``extra_entries`` only; gap finds are processed too).
        Sorted gap entries whose tails overlap cluster into one
        body (span capped at 65536, same code section only); the
        body starts at the cluster's first entry.

        Honest limits: the data scan cannot tell a function pointer
        from any other word that happens to hold a code-range
        address (floats, packed data, pointers to data embedded in
        code), so false-positive entries — and bodies decoding data
        as code — are possible; a defined-but-wrong body was chosen
        over a guaranteed loud stub.  A tail with no terminator
        inside 8192 bytes is capped at 8192 rather than refused
        (Translator.swift refused), so the entry is defined but the
        body may end mid-function; fallthrough past the cap is
        covered only if some branch targets it.  Code after an
        unconditional terminator is likewise included only when a
        branch or pointer targets it.
        """
        ordered = sorted(functions, key=lambda f: f.address)
        starts = [f.address for f in ordered]
        start_set = set(starts)

        # Code ranges with bytes actually present in the flat image:
        # (start VA, end VA, section).  raw_pointer is the RVA.
        ranges: list[tuple[int, int, Section]] = []
        for s in self.code_sections():
            start = self.image_base + s.virtual_address
            present = max(0, min(s.raw_size,
                                 len(self.data) - s.raw_pointer))
            if present:
                ranges.append((start, start + present, s))
        ranges.sort(key=lambda r: r[0])
        range_starts = [r[0] for r in ranges]

        def code_range(addr: int) -> tuple[int, int, Section] | None:
            i = bisect.bisect_right(range_starts, addr) - 1
            if i >= 0 and addr < ranges[i][1]:
                return ranges[i]
            return None

        def classify(addr: int) -> str | None:
            """'start' / 'interior' / 'gap', None outside code."""
            if addr in start_set:
                return "start"
            if code_range(addr) is None:
                return None
            i = bisect.bisect_right(starts, addr) - 1
            if i >= 0 and ordered[i].address < addr < ordered[i].end:
                return "interior"
            return "gap"

        extra: set[int] = set()
        queue: list[int] = []
        queued: set[int] = set()

        def add_candidate(addr: int) -> None:
            if addr % 4 or addr in extra:
                return
            kind = classify(addr)
            if kind is None or kind == "start":
                return
            extra.add(addr)
            if kind == "gap" and addr not in queued:
                queued.add(addr)
                queue.append(addr)

        def branch_targets(begin: int, end: int,
                           rng: tuple[int, int, Section]) -> list[int]:
            off = rng[2].raw_pointer + (begin - rng[0])
            raw = memoryview(self.data)[off:off + (end - begin)]
            targets = []
            for i, (word,) in enumerate(struct.iter_unpack(">I", raw)):
                target = _branch_target(word, begin + i * 4)
                if target is not None:
                    targets.append(target)
            return targets

        # (a) Direct branch targets inside .pdata bodies.
        for fn in ordered:
            rng = code_range(fn.address)
            if rng is None:
                continue
            end = min(fn.end, rng[1])
            end = fn.address + (end - fn.address) // 4 * 4
            if end > fn.address:
                for target in branch_targets(fn.address, end, rng):
                    add_candidate(target)

        # (b) Function pointers in non-code, non-metadata sections.
        if ranges:
            lo = ranges[0][0]
            hi = max(r[1] for r in ranges)
            for s in self.sections:
                if s.is_code or s.name in _DATA_SCAN_SKIP:
                    continue
                raw = self.section_bytes(s)
                usable = len(raw) // 4 * 4
                for (value,) in struct.iter_unpack(
                        ">I", memoryview(raw)[:usable]):
                    if value % 4 == 0 and lo <= value < hi:
                        add_candidate(value)

        # Worklist: bound each gap entry's tail, scan it for more
        # candidates.  Bisect keeps containing/next lookups O(log n)
        # at 55k functions; each tail scan is capped at 8192 bytes.
        gap_tails: dict[int, tuple[int, str]] = {}
        index = 0
        while index < len(queue):
            addr = queue[index]
            index += 1
            rng = code_range(addr)
            if rng is None:
                continue
            start, section_end, section = rng
            bound = min(section_end, addr + _GAP_TAIL_MAX)
            nxt = bisect.bisect_left(starts, addr)
            if nxt < len(starts):
                bound = min(bound, starts[nxt])
            bound = addr + (bound - addr) // 4 * 4
            if bound <= addr:
                continue
            off = section.raw_pointer + (addr - start)
            raw = memoryview(self.data)[off:off + (bound - addr)]
            tail_end = bound
            targets = []
            for i, (word,) in enumerate(struct.iter_unpack(">I", raw)):
                target = _branch_target(word, addr + i * 4)
                if target is not None:
                    targets.append(target)
                if _is_unconditional_terminator(word):
                    tail_end = addr + (i + 1) * 4
                    break
            gap_tails[addr] = (tail_end, section.name)
            for target in targets:
                add_candidate(target)

        # Cluster overlapping tails into single bodies.
        clusters: list[list] = []  # [address, end, section name]
        for addr in sorted(gap_tails):
            tail_end, name = gap_tails[addr]
            if (clusters and addr <= clusters[-1][1]
                    and name == clusters[-1][2]
                    and tail_end - clusters[-1][0] <= _GAP_CLUSTER_MAX):
                clusters[-1][1] = max(clusters[-1][1], tail_end)
            else:
                clusters.append([addr, tail_end, name])
        bodies = [Function(addr, end - addr, name)
                  for addr, end, name in clusters]
        return bodies, sorted(extra)


def parse_pe(data: bytes) -> PeImage:
    """Parse PE headers (little-endian) from basefile.pe bytes."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PeError("not a PE image (missing MZ signature)")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
        raise PeError("not a PE image (missing PE signature)")
    machine, section_count = struct.unpack_from("<HH", data, pe_off + 4)
    (optional_size,) = struct.unpack_from("<H", data, pe_off + 20)
    optional = pe_off + 24
    if optional + optional_size > len(data) or optional_size < 96:
        raise PeError("truncated optional header")
    (magic,) = struct.unpack_from("<H", data, optional)
    (entry_rva,) = struct.unpack_from("<I", data, optional + 16)
    if magic == 0x10B:        # PE32 (Xbox 360)
        (image_base,) = struct.unpack_from("<I", data, optional + 28)
        (size_of_image,) = struct.unpack_from("<I", data, optional + 56)
    elif magic == 0x20B:      # PE32+
        (image_base,) = struct.unpack_from("<Q", data, optional + 24)
        (size_of_image,) = struct.unpack_from("<I", data, optional + 56)
    else:
        raise PeError(f"unknown optional-header magic 0x{magic:04x}")

    sections: list[Section] = []
    table = optional + optional_size
    for i in range(section_count):
        off = table + i * 40
        if off + 40 > len(data):
            raise PeError("truncated section table")
        name = data[off:off + 8].split(b"\0")[0].decode("ascii", "replace")
        vsize, vaddr, raw_size, _file_raw_ptr = struct.unpack_from(
            "<IIII", data, off + 8)
        (characteristics,) = struct.unpack_from("<I", data, off + 36)
        # Flat XEX image: bytes sit at the RVA.  _file_raw_ptr is
        # the old file layout and points at the wrong bytes.
        sections.append(Section(name, vsize, vaddr, raw_size, vaddr,
                                characteristics))
    return PeImage(data=data, machine=machine, image_base=image_base,
                   entry_rva=entry_rva, size_of_image=size_of_image,
                   sections=sections)


def load_pe(path: str) -> PeImage:
    with open(path, "rb") as f:
        return parse_pe(f.read())
