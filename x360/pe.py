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
reported, never silently ignored.  Entries that don't validate
(zero/out-of-image/overlapping) are skipped and reported with reasons.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MACHINE_POWERPC_BE = 0x01F2
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000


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
