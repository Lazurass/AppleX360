"""Identify an Xbox 360 dump: XEX2, XGD/XDVDFS image, ISO9660, or GOD.

Pure stdlib. Reads only the small slices it needs, so multi-GB images are
fine. No keys, no decryption — identification and header facts only.
"""
from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import asdict, dataclass, field

XDVDFS_MAGIC = b"MICROSOFT*XBOX*MEDIA"
# Known XDVDFS partition offsets: XGD1/XGD2/XGD3 and plain extracted images.
XDVDFS_PARTITIONS = (0x0, 0xFDA0000, 0xFD90000, 0x2080000, 0x18300000)
GOD_MAGICS = {b"CON ": "god-con", b"LIVE": "god-live", b"PIRS": "god-pirs"}


@dataclass
class DumpInfo:
    path: str
    size: int
    kind: str  # xex2 | xgd-image | iso9660 | god-* | unknown
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _read_at(f, offset: int, length: int) -> bytes:
    f.seek(offset)
    return f.read(length)


def _inspect_xex(f, info: DumpInfo) -> None:
    header = _read_at(f, 0, 24)
    if len(header) < 24:
        return
    _magic, module_flags, header_size, _reserved, security_offset, header_count = (
        struct.unpack(">6I", header)
    )
    info.details.update(
        module_flags=hex(module_flags),
        header_size=header_size,
        security_offset=security_offset,
        optional_header_count=header_count,
    )


def inspect(path: str) -> DumpInfo:
    size = os.path.getsize(path)
    info = DumpInfo(path=path, size=size, kind="unknown")
    with open(path, "rb") as f:
        head = _read_at(f, 0, 4)
        if head == b"XEX2":
            info.kind = "xex2"
            _inspect_xex(f, info)
            return info
        if head in GOD_MAGICS:
            info.kind = GOD_MAGICS[head]
            return info
        for partition in XDVDFS_PARTITIONS:
            magic_at = partition + 0x10000
            if magic_at + len(XDVDFS_MAGIC) <= size and (
                _read_at(f, magic_at, len(XDVDFS_MAGIC)) == XDVDFS_MAGIC
            ):
                info.kind = "xgd-image"
                info.details["xdvdfs_partition_offset"] = hex(partition)
                return info
        if size >= 32768 + 6 and _read_at(f, 32768 + 1, 5) == b"CD001":
            info.kind = "iso9660"
            return info
    return info


def sha256(path: str, chunk: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            digest.update(block)
    return digest.hexdigest()
