import os
import struct
import tempfile
import unittest

from x360.inspect import XDVDFS_MAGIC, inspect


class InspectTests(unittest.TestCase):
    def write(self, data: bytes) -> str:
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        self.addCleanup(os.unlink, path)
        return path

    def test_xex2(self):
        header = struct.pack(">6I", 0x58455832, 0, 0x1000, 0, 0x2000, 3)
        info = inspect(self.write(header + b"\0" * 64))
        self.assertEqual(info.kind, "xex2")
        self.assertEqual(info.details["header_size"], 0x1000)
        self.assertEqual(info.details["optional_header_count"], 3)

    def test_god(self):
        self.assertEqual(inspect(self.write(b"LIVE" + b"\0" * 64)).kind, "god-live")

    def test_xdvdfs(self):
        data = bytearray(0x10000 + len(XDVDFS_MAGIC))
        data[0x10000:] = XDVDFS_MAGIC
        info = inspect(self.write(bytes(data)))
        self.assertEqual(info.kind, "xgd-image")

    def test_iso9660(self):
        data = bytearray(32768 + 6)
        data[32769:32774] = b"CD001"
        self.assertEqual(inspect(self.write(bytes(data))).kind, "iso9660")

    def test_unknown(self):
        self.assertEqual(inspect(self.write(b"nope" * 16)).kind, "unknown")


if __name__ == "__main__":
    unittest.main()
