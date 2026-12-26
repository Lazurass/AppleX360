"""XDVDFS extraction: walk the directory tree of an XGD image and pull
files out. Sector size 2048. Volume descriptor sits at partition+0x10000:
20-byte magic, root directory sector (LE u32), root directory size (LE u32).
Directory entries form a binary tree; left/right offsets are in 4-byte
units from the directory start, 0xFFFF means none. Entry layout:
left u16, right u16, sector u32, size u32, attributes u8 (0x10 = dir),
name length u8, name bytes. All little-endian.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass

SECTOR = 2048
MAGIC = b"MICROSOFT*XBOX*MEDIA"
PARTITIONS = (0x0, 0xFDA0000, 0xFD90000, 0x2080000, 0x18300000)


@dataclass
class Entry:
    path: str
    sector: int
    size: int
    is_dir: bool


class Xdvdfs:
    def __init__(self, path: str):
        self.path = path
        self.file = open(path, "rb")
        self.partition = self._find_partition()
        self.file.seek(self.partition + 0x10000 + len(MAGIC))
        self.root_sector, self.root_size = struct.unpack("<II", self.file.read(8))

    def _find_partition(self) -> int:
        size = os.path.getsize(self.path)
        for partition in PARTITIONS:
            if partition + 0x10000 + len(MAGIC) <= size:
                self.file.seek(partition + 0x10000)
                if self.file.read(len(MAGIC)) == MAGIC:
                    return partition
        raise ValueError("no XDVDFS partition found")

    def close(self) -> None:
        self.file.close()

    def __enter__(self) -> "Xdvdfs":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _read_dir(self, sector: int, size: int) -> bytes:
        self.file.seek(self.partition + sector * SECTOR)
        return self.file.read(size)

    def _walk(self, data: bytes, offset: int, prefix: str, out: list[Entry]) -> None:
        if offset * 4 + 14 > len(data):
            return
        left, right, sector, size = struct.unpack_from("<HHII", data, offset * 4)
        attributes = data[offset * 4 + 12]
        name_len = data[offset * 4 + 13]
        name = data[offset * 4 + 14: offset * 4 + 14 + name_len].decode(
            "ascii", errors="replace")
        is_dir = bool(attributes & 0x10)
        path = f"{prefix}{name}"
        out.append(Entry(path, sector, size, is_dir))
        if left != 0xFFFF:
            self._walk(data, left, prefix, out)
        if right != 0xFFFF:
            self._walk(data, right, prefix, out)
        if is_dir and size:
            self._walk(self._read_dir(sector, size), 0, path + "/", out)

    def entries(self) -> list[Entry]:
        out: list[Entry] = []
        if self.root_size:
            self._walk(self._read_dir(self.root_sector, self.root_size), 0, "", out)
        return out

    def extract(self, entry: Entry, dest: str) -> str:
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        self.file.seek(self.partition + entry.sector * SECTOR)
        remaining = entry.size
        with open(dest, "wb") as f:
            while remaining:
                chunk = self.file.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                f.write(chunk)
                remaining -= len(chunk)
        return dest

    def extract_all(self, outdir: str) -> list[str]:
        written = []
        for entry in self.entries():
            if entry.is_dir:
                continue
            dest = os.path.join(outdir, entry.path)
            written.append(self.extract(entry, dest))
        return written

    def find(self, name: str) -> Entry | None:
        name = name.lower()
        for entry in self.entries():
            if not entry.is_dir and entry.path.lower() == name:
                return entry
        return None
