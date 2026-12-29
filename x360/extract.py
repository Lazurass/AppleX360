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


class XdvdfsError(ValueError):
    pass


MAX_ENTRIES = 200_000
MAX_DEPTH = 64


def _safe_name(raw: bytes) -> str:
    try:
        name = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise XdvdfsError(f"non-ASCII XDVDFS name {raw!r}") from exc
    if (not name or name in (".", "..") or "/" in name or "\\" in name
            or "\x00" in name or any(ord(c) < 0x20 for c in name)):
        raise XdvdfsError(f"unsafe XDVDFS name {name!r}")
    return name


class Xdvdfs:
    def __init__(self, path: str):
        self.path = path
        self.file_size = os.path.getsize(path)
        self.file = open(path, "rb")
        try:
            self.partition = self._find_partition()
            self.file.seek(self.partition + 0x10000 + len(MAGIC))
            raw = self.file.read(8)
            if len(raw) != 8:
                raise XdvdfsError("truncated XDVDFS volume descriptor")
            self.root_sector, self.root_size = struct.unpack("<II", raw)
            self._check_range(self.root_sector, self.root_size, "root directory")
        except Exception:
            self.file.close()
            raise

    def _check_range(self, sector: int, size: int, what: str) -> None:
        start = self.partition + sector * SECTOR
        if start < self.partition or start > self.file_size or size > self.file_size - start:
            raise XdvdfsError(
                f"{what} range sector={sector} size={size} outside image "
                f"({self.file_size} bytes)")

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
        self._check_range(sector, size, "directory")
        self.file.seek(self.partition + sector * SECTOR)
        data = self.file.read(size)
        if len(data) != size:
            raise XdvdfsError("truncated XDVDFS directory")
        return data

    def entries(self) -> list[Entry]:
        """Iterative walk: BST depth is disc-controlled, recursion
        would RecursionError on a degenerate-but-valid tree."""
        out: list[Entry] = []
        if not self.root_size:
            return out
        seen_dirs = {(self.root_sector, self.root_size)}
        seen_offsets: dict[int, set[int]] = {}
        # (data, offset, prefix, depth)
        stack = [(self._read_dir(self.root_sector, self.root_size),
                  0, "", 0)]
        while stack:
            data, offset, prefix, depth = stack.pop()
            if depth > MAX_DEPTH:
                raise XdvdfsError(
                    "XDVDFS directory nesting too deep (cycle?)")
            offsets = seen_offsets.setdefault(id(data), set())
            if offset in offsets:
                raise XdvdfsError(
                    f"XDVDFS directory tree cycle at offset {offset}")
            offsets.add(offset)
            if len(out) >= MAX_ENTRIES:
                raise XdvdfsError(
                    f"XDVDFS entry count exceeds {MAX_ENTRIES}")
            base = offset * 4
            if base + 14 > len(data):
                raise XdvdfsError(
                    f"XDVDFS entry offset {offset} outside directory")
            left, right, sector, size = struct.unpack_from(
                "<HHII", data, base)
            attributes = data[base + 12]
            name_len = data[base + 13]
            if base + 14 + name_len > len(data):
                raise XdvdfsError("truncated XDVDFS entry name")
            name = _safe_name(data[base + 14:base + 14 + name_len])
            is_dir = bool(attributes & 0x10)
            self._check_range(sector, size, f"entry {prefix}{name}")
            path = f"{prefix}{name}"
            out.append(Entry(path, sector, size, is_dir))
            if is_dir and size:
                key = (sector, size)
                if key in seen_dirs:
                    raise XdvdfsError(
                        f"XDVDFS subdirectory cycle at sector {sector}")
                seen_dirs.add(key)
                stack.append((self._read_dir(sector, size), 0,
                              path + "/", depth + 1))
            if right != 0xFFFF:
                stack.append((data, right, prefix, depth))
            if left != 0xFFFF:
                stack.append((data, left, prefix, depth))
        seen: set[str] = set()
        for entry in out:
            key = entry.path.lower()
            if key in seen:
                raise XdvdfsError(f"duplicate XDVDFS path {entry.path!r}")
            seen.add(key)
        return out

    def extract(self, entry: Entry, dest: str) -> str:
        self._check_range(entry.sector, entry.size, f"entry {entry.path}")
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        self.file.seek(self.partition + entry.sector * SECTOR)
        remaining = entry.size
        try:
            with open(dest, "wb") as f:
                while remaining:
                    chunk = self.file.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise XdvdfsError(
                            f"truncated file {entry.path}: "
                            f"{remaining} bytes missing")
                    f.write(chunk)
                    remaining -= len(chunk)
        except Exception:
            try:
                os.remove(dest)
            except OSError:
                pass
            raise
        return dest

    def extract_all(self, outdir: str) -> list[str]:
        root = os.path.realpath(outdir)
        os.makedirs(root, exist_ok=True)
        written = []
        for entry in self.entries():
            if entry.is_dir:
                continue
            dest = os.path.realpath(os.path.join(root, *entry.path.split("/")))
            if os.path.commonpath([root, dest]) != root:
                raise XdvdfsError(f"extraction path escapes output: {entry.path!r}")
            written.append(self.extract(entry, dest))
        return written

    def find(self, name: str) -> Entry | None:
        name = name.lower()
        for entry in self.entries():
            if not entry.is_dir and entry.path.lower() == name:
                return entry
        return None
