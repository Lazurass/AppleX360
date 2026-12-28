import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from x360.fetch import (FetchUnsupported, TextureUploadCache,
                        decode_resolve, decode_texture_fetch,
                        decode_texture_rgba8, is_resolve_draw,
                        software_resolve, texture_upload_plan,
                        tiled_offset_2d)
from tests.test_fetch import tex_fetch


def tile_image(w, h, pixel_fn, base=0x1000, mem_size=0x40000):
    """Write an 8_8_8_8 tiled image into memory, return mem."""
    mem = bytearray(mem_size)
    pitch = max(32, (w + 31) & ~31)
    for y in range(h):
        for x in range(w):
            off = base + tiled_offset_2d(x, y, pitch, 2) * 4
            mem[off:off + 4] = bytes(pixel_fn(x, y))
    return mem


class TiledTest(unittest.TestCase):
    def test_offset_bijection(self):
        for pitch, log_bpp in [(32, 2), (64, 0), (128, 3),
                               (1280, 2), (32, 4)]:
            offs = [tiled_offset_2d(x, y, pitch, log_bpp)
                    for y in range(64) for x in range(pitch)]
            self.assertEqual(len(set(offs)), len(offs))
            self.assertEqual(max(offs), len(offs) - 1)
        with self.assertRaises(FetchUnsupported):
            tiled_offset_2d(0, 0, 48, 2)

    def test_tiled_8888_untile(self):
        mem = tile_image(64, 32, lambda x, y: (x, y, x ^ y, 255))
        w, h, rgba = decode_texture_rgba8(
            mem, tex_fetch(w=64, h=32, pitch=64, tiled=1))
        self.assertEqual((w, h), (64, 32))
        for x, y in [(0, 0), (7, 1), (31, 31), (63, 17), (32, 8)]:
            i = (y * w + x) * 4
            self.assertEqual(tuple(rgba[i:i + 4]),
                             (x, y, x ^ y, 255))

    def test_tiled_dxt1_untile(self):
        # 64x32 texels = 16x8 blocks; block (bx,by) solid color
        # from bx/by so a wrong block order is visible.
        mem = bytearray(0x40000)
        pitch_blocks = 32  # elem pitch floor
        for by in range(8):
            for bx in range(16):
                c = ((bx * 2) << 11) | ((by * 8) << 5) | bx
                block = struct.pack("<HHI", c, 0, 0)
                off = 0x1000 + tiled_offset_2d(
                    bx, by, pitch_blocks, 3) * 8
                mem[off:off + 8] = block
        w, h, rgba = decode_texture_rgba8(
            mem, tex_fetch(fmt=18, w=64, h=32, pitch=64, tiled=1))
        # pixel in block (3,2): r=expand(6,5)=49, g=expand(16,6)=64,
        # b=expand(3,5)=24
        i = (2 * 4 * w + 3 * 4) * 4
        self.assertEqual(tuple(rgba[i:i + 4]), (49, 64, 24, 255))

    def test_upload_cache_hit_and_invalidate(self):
        mem = tile_image(32, 32, lambda x, y: (x, y, 0, 255))
        fetch = tex_fetch(w=32, h=32, pitch=32, tiled=1)
        cache = TextureUploadCache()
        uploads = []

        def uploader(plan, faces):
            uploads.append((plan, faces))
            return object()

        a, hit = cache.get_or_upload(mem, fetch, uploader)
        self.assertFalse(hit)
        b, hit = cache.get_or_upload(mem, fetch, uploader)
        self.assertTrue(hit)
        self.assertIs(a, b)
        mem[0x1000] ^= 0xFF  # guest write (resolve) invalidates
        c, hit = cache.get_or_upload(mem, fetch, uploader)
        self.assertFalse(hit)
        self.assertIsNot(a, c)
        self.assertEqual((cache.uploads, cache.hits), (2, 1))
        with self.assertRaises(FetchUnsupported):
            cache.get_or_upload(mem, tex_fetch(fmt=63), uploader)
        self.assertEqual(cache.unsupported, 1)

    def test_upload_plan_mip_chain_included(self):
        d = [2, 6 | 0x1000, 63 | (63 << 13), 0x688 << 1,
             3 << 6, (1 << 9) | 0x8000]  # mip_max 3, mip addr
        plan = texture_upload_plan(decode_texture_fetch(d))
        self.assertNotIn("mip-chain", plan.unsupported)
        self.assertEqual(plan.mip_levels, 4)
        self.assertEqual((plan.width, plan.height), (64, 64))
        # mip_min > 0: base absent, loud not garbage
        d[4] = (1 << 2) | (3 << 6)
        with self.assertRaises(FetchUnsupported):
            texture_upload_plan(decode_texture_fetch(d))


def resolve_regs(copy_command=0, clear_color=False, w=32, h=32,
                 dest=0x8000, fmt=6, msaa=0, src=0):
    regs = [0] * 0x2400
    regs[0x2208] = 6  # RB_MODECONTROL copy
    regs[0x2000] = w | (msaa << 16)          # RB_SURFACE_INFO
    regs[0x2001] = 0x1234                    # RB_COLOR_INFO
    regs[0x2318] = src | (copy_command << 20) | \
        (0x100 if clear_color else 0)        # RB_COPY_CONTROL
    regs[0x2319] = dest                      # RB_COPY_DEST_BASE
    regs[0x231A] = w | (h << 16)             # RB_COPY_DEST_PITCH
    regs[0x231B] = fmt << 7                  # RB_COPY_DEST_INFO
    regs[0x231E] = 0xFF332211                # RB_COLOR_CLEAR A,B,G,R
    return regs


class ResolveTest(unittest.TestCase):
    def test_decode_and_is_resolve(self):
        regs = resolve_regs(msaa=2)
        self.assertTrue(is_resolve_draw(regs))
        regs[0x2208] = 4
        self.assertFalse(is_resolve_draw(regs))
        r = decode_resolve(resolve_regs(msaa=2))
        self.assertEqual((r.dest_base, r.dest_width, r.dest_height,
                          r.dest_format, r.samples, r.copies),
                         (0x8000, 32, 32, 6, 4, True))

    def test_clear_only_tiled(self):
        mem = bytearray(0x40000)
        r = decode_resolve(resolve_regs(copy_command=3,
                                        clear_color=True))
        self.assertFalse(r.copies)
        self.assertEqual(software_resolve(mem, r), 32 * 32)
        # read back through the texture path
        w, h, rgba = decode_texture_rgba8(
            mem, tex_fetch(w=32, h=32, base=0x8000, pitch=32,
                           tiled=1))
        self.assertEqual(tuple(rgba[:4]), (0x11, 0x22, 0x33, 0xFF))
        self.assertEqual(tuple(rgba[-4:]), (0x11, 0x22, 0x33, 0xFF))

    def test_copy_msaa_downsample(self):
        mem = bytearray(0x40000)
        r = decode_resolve(resolve_regs(msaa=1))  # 2x
        # 2 samples per pixel: (0,0,0,255) and (100,200,50,255)
        src = bytes([0, 0, 0, 255, 100, 200, 50, 255]) * (32 * 32)
        software_resolve(mem, r, src, 32, 32)
        _, _, rgba = decode_texture_rgba8(
            mem, tex_fetch(w=32, h=32, base=0x8000, pitch=32,
                           tiled=1))
        self.assertEqual(tuple(rgba[:4]), (50, 100, 25, 255))

    def test_resolve_unsupported_loud(self):
        mem = bytearray(0x40000)
        with self.assertRaises(FetchUnsupported):
            software_resolve(mem, decode_resolve(
                resolve_regs(fmt=7)))  # dest format not 8_8_8_8
        with self.assertRaises(FetchUnsupported):
            software_resolve(mem, decode_resolve(
                resolve_regs(src=4)))  # from depth
        with self.assertRaises(FetchUnsupported):
            software_resolve(mem, decode_resolve(resolve_regs()))
        # copy without surface


if __name__ == "__main__":
    unittest.main()
