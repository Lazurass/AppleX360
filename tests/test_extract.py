import os
import struct
import tempfile
import unittest

from x360.extract import MAGIC, SECTOR, Xdvdfs, XdvdfsError


def entry(left, right, sector, size, attrs, name):
    raw = struct.pack("<HHIIBB", left, right, sector, size, attrs, len(name))
    raw += name.encode()
    raw += b"\xff" * (-len(raw) % 4)
    return raw


def make_image(path):
    # root dir at sector 34: default.xex (sector 40) + data/ (sector 41)
    root = entry(0xFFFF, 7, 40, 8, 0x20, "default.xex")
    root += entry(0xFFFF, 0xFFFF, 41, SECTOR, 0x10, "data")
    sub = entry(0xFFFF, 0xFFFF, 42, 5, 0x20, "a.bin")
    img = bytearray(48 * SECTOR)
    img[0x10000:0x10000 + len(MAGIC)] = MAGIC
    struct.pack_into("<II", img, 0x10000 + len(MAGIC), 34, len(root))
    img[34 * SECTOR:34 * SECTOR + len(root)] = root
    img[40 * SECTOR:40 * SECTOR + 8] = b"XEX2fake"
    img[41 * SECTOR:41 * SECTOR + len(sub)] = sub
    img[42 * SECTOR:42 * SECTOR + 5] = b"hello"
    with open(path, "wb") as f:
        f.write(img)


class TestExtract(unittest.TestCase):
    def test_walk_and_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = os.path.join(tmp, "game.iso")
            make_image(iso)
            with Xdvdfs(iso) as fs:
                paths = sorted(e.path for e in fs.entries())
                self.assertEqual(paths, ["data", "data/a.bin", "default.xex"])
                xex = fs.find("default.xex")
                self.assertIsNotNone(xex)
                out = fs.extract_all(os.path.join(tmp, "out"))
                self.assertEqual(len(out), 2)
            with open(os.path.join(tmp, "out", "default.xex"), "rb") as f:
                self.assertEqual(f.read(), b"XEX2fake")
            with open(os.path.join(tmp, "out", "data", "a.bin"), "rb") as f:
                self.assertEqual(f.read(), b"hello")


    def test_traversal_name_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = os.path.join(tmp, "evil.iso")
            make_image(iso)
            with open(iso, "r+b") as f:
                f.seek(34 * SECTOR + 14)
                f.write(b"../evil.xex"[:11])
            with Xdvdfs(iso) as fs:
                with self.assertRaises(XdvdfsError):
                    fs.entries()

    def test_out_of_bounds_entry_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = os.path.join(tmp, "oob.iso")
            make_image(iso)
            with open(iso, "r+b") as f:
                f.seek(34 * SECTOR + 4)
                f.write(struct.pack("<I", 999999))
            with Xdvdfs(iso) as fs:
                with self.assertRaises(XdvdfsError):
                    fs.entries()


if __name__ == "__main__":
    unittest.main()
