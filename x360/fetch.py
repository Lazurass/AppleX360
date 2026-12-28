"""Xenos fetch constants, vertex/texture decode, PM4 draw parsing.

Raster/fetch stage (honest scope): decodes the real fetch-constant
layouts (field layouts per Xenia's xenos.h xe_gpu_vertex_fetch_t /
xe_gpu_texture_fetch_t), guest endian modes, common vertex formats,
linear and tiled (XGAddress2DTiledOffset untile) textures in common
formats incl. DXT1/3/5 block decompression, texture-upload planning
+ source-hash cache, EDRAM resolve register decode + software
resolve (clear / copy / MSAA box downsample into a tiled guest
destination), index buffers, and PM4 DRAW_INDX family + SET_CONSTANT
packet payloads. Packed mips, cube/3D/stacked arrays, mip-chain
upload and actual rasterization are NOT done here (EDRAM render-
target / blend / depth-stencil register decode + a software
blend/depth model ARE, mirroring the guest Metal RT) — unsupported
input raises FetchUnsupported instead of returning wrong pixels.
Nothing in this module claims a frame was rendered.

Guest memory arguments are bytes-like physical memory images; fetch
constant addresses are GPU physical addresses (identity model, same
as generated hle.c: 0xA/0xC aliases stripped by caller).
"""

import struct
from dataclasses import dataclass


class FetchUnsupported(Exception):
    """Format/layout this stage does not decode yet (loud, counted)."""


# Endian modes (fetch constant): 0 none, 1 8in16, 2 8in32, 3 16in32.
def swap_dword(v, endian):
    v &= 0xFFFFFFFF
    if endian == 1:
        return ((v >> 8) & 0x00FF00FF) | ((v << 8) & 0xFF00FF00)
    if endian == 2:
        return int.from_bytes(v.to_bytes(4, "little"), "big")
    if endian == 3:
        return ((v >> 16) | (v << 16)) & 0xFFFFFFFF
    return v


def swap_bytes(data, endian):
    """Apply a guest endian mode to a byte string (dword granularity;
    trailing partial dword passed through)."""
    out = bytearray(data)
    for i in range(0, len(out) - 3, 4):
        v = int.from_bytes(out[i:i + 4], "little")
        out[i:i + 4] = swap_dword(v, endian).to_bytes(4, "little")
    return bytes(out)


# ---- fetch constants -------------------------------------------------
# Register window 0x4800: 32 groups of 6 dwords. A group is either one
# texture fetch constant (type 2) or three vertex fetch constants
# (type 3, 2 dwords each, slots 3*group..3*group+2).
FETCH_REG_BASE = 0x4800
ALU_REG_BASE = 0x4000
BOOL_REG_BASE = 0x4900
LOOP_REG_BASE = 0x4908


@dataclass
class VertexFetch:
    slot: int
    type: int          # 3 = vertex
    address: int       # physical byte address
    size_dwords: int
    endian: int

    @property
    def valid(self):
        return self.type == 3 and self.size_dwords > 0


def decode_vertex_fetch(d0, d1, slot=0):
    return VertexFetch(slot=slot, type=d0 & 3,
                       address=d0 & 0xFFFFFFFC,
                       size_dwords=(d1 >> 2) & 0xFFFFFF,
                       endian=d1 & 3)


@dataclass
class TextureFetch:
    slot: int
    type: int          # 2 = texture
    sign: tuple        # per-component sign mode 0..3
    clamp: tuple       # clamp X/Y/Z, 3 bits each
    pitch_texels: int
    tiled: bool
    format: int
    endian: int
    stacked: bool
    base_address: int  # physical
    width: int
    height: int
    depth: int         # stack depth / 3D depth
    swizzle: int       # 12 bits, 3 per component
    exp_adjust: int    # signed
    mag_filter: int
    min_filter: int
    mip_filter: int
    aniso: int
    mip_min: int
    mip_max: int
    lod_bias: int      # signed, 32nds
    border_color: int
    dimension: int     # 0 1D, 1 2D/stacked, 2 3D, 3 cube
    packed_mips: bool
    mip_address: int   # physical

    @property
    def valid(self):
        return self.type == 2 and self.width > 0 and self.height > 0


def _signed(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def decode_texture_fetch(dwords, slot=0):
    if len(dwords) < 6:
        raise FetchUnsupported("texture fetch constant needs 6 dwords")
    d0, d1, d2, d3, d4, d5 = (x & 0xFFFFFFFF for x in dwords[:6])
    dimension = (d5 >> 9) & 3
    if dimension == 0:
        width, height, depth = (d2 & 0xFFFFFF) + 1, 1, 1
    elif dimension == 1:
        width = (d2 & 0x1FFF) + 1
        height = ((d2 >> 13) & 0x1FFF) + 1
        depth = ((d2 >> 26) & 0x3F) + 1
    elif dimension == 2:
        width = (d2 & 0x7FF) + 1
        height = ((d2 >> 11) & 0x7FF) + 1
        depth = ((d2 >> 22) & 0x3FF) + 1
    else:  # cube: 2D size fields
        width = (d2 & 0x1FFF) + 1
        height = ((d2 >> 13) & 0x1FFF) + 1
        depth = 6
    return TextureFetch(
        slot=slot, type=d0 & 3,
        sign=tuple((d0 >> (2 + 2 * i)) & 3 for i in range(4)),
        clamp=tuple((d0 >> (10 + 3 * i)) & 7 for i in range(3)),
        pitch_texels=((d0 >> 22) & 0x1FF) << 5,
        tiled=bool(d0 >> 31),
        format=d1 & 0x3F, endian=(d1 >> 6) & 3,
        stacked=bool((d1 >> 10) & 1),
        base_address=(d1 & 0xFFFFF000),
        width=width, height=height, depth=depth,
        swizzle=(d3 >> 1) & 0xFFF,
        exp_adjust=_signed((d3 >> 13) & 0x3F, 6),
        mag_filter=(d3 >> 19) & 3, min_filter=(d3 >> 21) & 3,
        mip_filter=(d3 >> 23) & 3, aniso=(d3 >> 25) & 7,
        mip_min=(d4 >> 2) & 0xF, mip_max=(d4 >> 6) & 0xF,
        lod_bias=_signed((d4 >> 12) & 0x3FF, 10),
        border_color=d5 & 3, dimension=dimension,
        packed_mips=bool((d5 >> 11) & 1),
        mip_address=(d5 & 0xFFFFF000))


# ---- vertex formats --------------------------------------------------
# Format ids share the Xenos format enum (Xenia VertexFormat /
# TextureFormat values). Only formats decoded exactly are listed;
# anything else raises FetchUnsupported.
# name -> (components, kind) kind: f32/f16/u8/u16/u32/packed565/...
VERTEX_FORMATS = {
    2: ("8", 1, "u8"), 10: ("8_8", 2, "u8"), 6: ("8_8_8_8", 4, "u8"),
    24: ("16", 1, "u16"), 25: ("16_16", 2, "u16"),
    26: ("16_16_16_16", 4, "u16"),
    30: ("16_FLOAT", 1, "f16"), 31: ("16_16_FLOAT", 2, "f16"),
    32: ("16_16_16_16_FLOAT", 4, "f16"),
    33: ("32", 1, "u32"), 34: ("32_32", 2, "u32"),
    35: ("32_32_32_32", 4, "u32"),
    36: ("32_FLOAT", 1, "f32"), 37: ("32_32_FLOAT", 2, "f32"),
    38: ("32_32_32_32_FLOAT", 4, "f32"),
    57: ("32_32_32_FLOAT", 3, "f32"),
    4: ("5_6_5", 3, "565"), 15: ("4_4_4_4", 4, "4444"),
    3: ("1_5_5_5", 4, "1555"), 7: ("2_10_10_10", 4, "2101010"),
}
FLOAT_VERTEX_FORMATS = {30, 31, 32, 36, 37, 38, 57}
_KIND_SIZE = {"u8": 1, "u16": 2, "f16": 2, "u32": 4, "f32": 4,
              "565": 2, "4444": 2, "1555": 2, "2101010": 4}


def vertex_format_size(fmt):
    if fmt not in VERTEX_FORMATS:
        raise FetchUnsupported(f"vertex format {fmt}")
    _, comps, kind = VERTEX_FORMATS[fmt]
    return comps * _KIND_SIZE[kind] if kind in ("u8", "u16", "f16",
                                                "u32", "f32") \
        else _KIND_SIZE[kind]


def _half_to_float(h):
    return struct.unpack("<e", struct.pack("<H", h & 0xFFFF))[0]


def _comp(v, bits, signed, normalized):
    if normalized:
        if signed:
            s = v - (1 << bits) if v & (1 << (bits - 1)) else v
            return max(s / ((1 << (bits - 1)) - 1), -1.0)
        return v / ((1 << bits) - 1)
    if signed:
        return float(v - (1 << bits) if v & (1 << (bits - 1)) else v)
    return float(v)


def decode_vertex(data, fmt, signed=False, normalized=True):
    """Decode one vertex attribute to float4 (missing comps 0,0,0,1
    fill for w only when format has <4 comps, matching fetch dest
    defaults before swizzle). data: raw guest bytes for the format,
    already endian-swapped by caller."""
    if fmt not in VERTEX_FORMATS:
        raise FetchUnsupported(f"vertex format {fmt}")
    _, comps, kind = VERTEX_FORMATS[fmt]
    need = vertex_format_size(fmt)
    if len(data) < need:
        raise FetchUnsupported("vertex data short")
    out = [0.0, 0.0, 0.0, 1.0]
    if kind == "f32":
        vals = struct.unpack_from("<%df" % comps, data)
        out[:comps] = vals
    elif kind == "f16":
        for i in range(comps):
            out[i] = _half_to_float(
                struct.unpack_from("<H", data, i * 2)[0])
    elif kind in ("u8", "u16", "u32"):
        bits = _KIND_SIZE[kind] * 8
        code = {"u8": "B", "u16": "H", "u32": "I"}[kind]
        for i in range(comps):
            v = struct.unpack_from("<" + code, data,
                                   i * _KIND_SIZE[kind])[0]
            out[i] = _comp(v, bits, signed, normalized)
    elif kind == "565":
        v = struct.unpack_from("<H", data)[0]
        out[0] = _comp((v >> 11) & 31, 5, False, True)
        out[1] = _comp((v >> 5) & 63, 6, False, True)
        out[2] = _comp(v & 31, 5, False, True)
    elif kind == "4444":
        v = struct.unpack_from("<H", data)[0]
        for i in range(4):
            out[i] = _comp((v >> (12 - 4 * i)) & 15, 4, False, True)
    elif kind == "1555":
        v = struct.unpack_from("<H", data)[0]
        out[0] = _comp((v >> 10) & 31, 5, False, True)
        out[1] = _comp((v >> 5) & 31, 5, False, True)
        out[2] = _comp(v & 31, 5, False, True)
        out[3] = float((v >> 15) & 1)
    elif kind == "2101010":
        v = struct.unpack_from("<I", data)[0]
        out[0] = _comp(v & 0x3FF, 10, signed, normalized)
        out[1] = _comp((v >> 10) & 0x3FF, 10, signed, normalized)
        out[2] = _comp((v >> 20) & 0x3FF, 10, signed, normalized)
        out[3] = _comp((v >> 30) & 3, 2, False, True)
    return tuple(out)


def fetch_vertex(memory, fetch, index, fmt, stride_dwords,
                 offset_dwords=0, signed=False, normalized=True):
    """vfetch against a physical memory image. Address arithmetic in
    dwords: base + index*stride + offset (mini-fetch: stride 0 and
    caller passes the full-fetch index). Bounds-checked against the
    fetch constant size; out-of-range raises FetchUnsupported."""
    if not fetch.valid:
        raise FetchUnsupported(f"vertex fetch slot {fetch.slot} "
                               f"type={fetch.type}")
    dword = index * stride_dwords + offset_dwords
    size = vertex_format_size(fmt)
    if dword < 0 or dword * 4 + size > fetch.size_dwords * 4:
        raise FetchUnsupported("vfetch out of fetch-constant range")
    addr = fetch.address + dword * 4
    raw = bytes(memory[addr:addr + ((size + 3) & ~3)])
    if len(raw) < size:
        raise FetchUnsupported("vfetch past memory image")
    return decode_vertex(swap_bytes(raw, fetch.endian)[:size], fmt,
                         signed, normalized)


# ---- textures --------------------------------------------------------
# format -> (name, block_w, block_h, block_bytes)
TEXTURE_FORMATS = {
    2: ("8", 1, 1, 1), 8: ("8_A", 1, 1, 1), 9: ("8_B", 1, 1, 1),
    3: ("1_5_5_5", 1, 1, 2), 4: ("5_6_5", 1, 1, 2),
    15: ("4_4_4_4", 1, 1, 2), 10: ("8_8", 1, 1, 2),
    6: ("8_8_8_8", 1, 1, 4), 14: ("8_8_8_8_A", 1, 1, 4),
    50: ("8_8_8_8_AS_16_16_16_16", 1, 1, 4),
    7: ("2_10_10_10", 1, 1, 4),
    24: ("16", 1, 1, 2), 25: ("16_16", 1, 1, 4),
    26: ("16_16_16_16", 1, 1, 8),
    30: ("16_FLOAT", 1, 1, 2), 31: ("16_16_FLOAT", 1, 1, 4),
    32: ("16_16_16_16_FLOAT", 1, 1, 8),
    36: ("32_FLOAT", 1, 1, 4), 37: ("32_32_FLOAT", 1, 1, 8),
    38: ("32_32_32_32_FLOAT", 1, 1, 16),
    57: ("32_32_32_FLOAT", 1, 1, 12),
    18: ("DXT1", 4, 4, 8), 51: ("DXT1_AS_16_16_16_16", 4, 4, 8),
    19: ("DXT2_3", 4, 4, 16), 52: ("DXT2_3_AS_16_16_16_16", 4, 4, 16),
    20: ("DXT4_5", 4, 4, 16), 53: ("DXT4_5_AS_16_16_16_16", 4, 4, 16),
    49: ("DXN", 4, 4, 16), 59: ("DXT5A", 4, 4, 8),
}


def _expand(v, bits):
    return (v * 255) // ((1 << bits) - 1)


def _dxt_color_block(block, alpha_mode):
    """DXT1/3/5 color block -> 16 RGBA tuples. alpha_mode: 1 (DXT1
    punch-through), 3/5 handled by caller alpha block."""
    c0, c1 = struct.unpack_from("<HH", block)
    bits = struct.unpack_from("<I", block, 4)[0]

    def rgb565(c):
        return (_expand((c >> 11) & 31, 5), _expand((c >> 5) & 63, 6),
                _expand(c & 31, 5))
    a, b = rgb565(c0), rgb565(c1)
    if c0 > c1 or alpha_mode != 1:
        cols = [a, b,
                tuple((2 * a[i] + b[i]) // 3 for i in range(3)),
                tuple((a[i] + 2 * b[i]) // 3 for i in range(3))]
        alphas = [255] * 4
    else:
        cols = [a, b, tuple((a[i] + b[i]) // 2 for i in range(3)),
                (0, 0, 0)]
        alphas = [255, 255, 255, 0]
    return [cols[(bits >> (2 * i)) & 3] + (alphas[(bits >> (2 * i)) & 3],)
            for i in range(16)]


def _dxt5_alpha(block):
    a0, a1 = block[0], block[1]
    bits = int.from_bytes(block[2:8], "little")
    if a0 > a1:
        table = [a0, a1] + [((7 - i) * a0 + i * a1) // 7
                             for i in range(1, 7)]
    else:
        table = [a0, a1] + [((5 - i) * a0 + i * a1) // 5
                             for i in range(1, 5)] + [0, 255]
    return [table[(bits >> (3 * i)) & 7] for i in range(16)]


def decode_texture_rgba8(memory, fetch):
    """2D texture (linear or tiled) -> (width, height, RGBA8 bytes),
    swizzle and exp_adjust NOT applied (caller/Metal view swizzle
    owns that; documented). Packed-mips/cube/3D/stacked raise
    FetchUnsupported — no wrong pixels."""
    if not fetch.valid:
        raise FetchUnsupported(f"texture fetch slot {fetch.slot} "
                               f"type={fetch.type}")
    if fetch.dimension != 1 or fetch.stacked or fetch.packed_mips:
        raise FetchUnsupported(
            f"texture dimension={fetch.dimension} stacked="
            f"{fetch.stacked} packed_mips={fetch.packed_mips}")
    if fetch.format not in TEXTURE_FORMATS:
        raise FetchUnsupported(f"texture format {fetch.format}")
    name, bw, bh, bb = TEXTURE_FORMATS[fetch.format]
    w, h = fetch.width, fetch.height
    pitch = fetch.pitch_texels or w
    blocks_x = (pitch + bw - 1) // bw
    rows = (h + bh - 1) // bh
    if fetch.tiled:
        if bb not in (1, 2, 4, 8, 16):
            raise FetchUnsupported(f"tiled texture format {name} "
                                   f"element {bb}B not power of two")
        log_bpp = bb.bit_length() - 1
        # Element pitch: texel pitch converted to blocks, aligned
        # to the 32-element macro tile.
        elem_pitch = max(32, (blocks_x + 31) & ~31)
        offsets = [tiled_offset_2d(bx, by, elem_pitch, log_bpp)
                   for by in range(rows) for bx in range(blocks_x)]
        need = (max(offsets) + 1) * bb if offsets else 0
    else:
        offsets = None
        need = blocks_x * rows * bb
    raw = bytes(memory[fetch.base_address:fetch.base_address + need])
    if len(raw) < need:
        raise FetchUnsupported("texture past memory image")
    raw = swap_bytes(raw, fetch.endian)
    out = bytearray(w * h * 4)
    for by in range(rows):
        for bx in range(blocks_x):
            elem = offsets[by * blocks_x + bx] if offsets is not None \
                else by * blocks_x + bx
            block = raw[elem * bb:(elem + 1) * bb]
            if bw == 4:  # DXT family
                if fetch.format in (18, 51):
                    px = _dxt_color_block(block, 1)
                elif fetch.format in (19, 52):
                    px = _dxt_color_block(block[8:16], 3)
                    px = [p[:3] + (_expand(
                        (block[i // 2] >> (4 * (i % 2))) & 15, 4),)
                        for i, p in enumerate(px)]
                elif fetch.format in (20, 53):
                    px = _dxt_color_block(block[8:16], 5)
                    al = _dxt5_alpha(block[:8])
                    px = [p[:3] + (al[i],) for i, p in enumerate(px)]
                elif fetch.format == 59:  # DXT5A: alpha block as R
                    al = _dxt5_alpha(block)
                    px = [(a, a, a, 255) for a in al]
                elif fetch.format == 49:  # DXN: two alpha blocks RG
                    r = _dxt5_alpha(block[:8])
                    g = _dxt5_alpha(block[8:16])
                    px = [(r[i], g[i], 0, 255) for i in range(16)]
                else:
                    raise FetchUnsupported(name)
                for i, p in enumerate(px):
                    x, y = bx * 4 + i % 4, by * 4 + i // 4
                    if x < w and y < h:
                        out[(y * w + x) * 4:(y * w + x) * 4 + 4] = \
                            bytes(p)
            else:
                x, y = bx, by
                if x >= w:
                    continue
                alias = {8: 2, 9: 2, 14: 6, 50: 6}.get(
                    fetch.format, fetch.format)
                v = decode_vertex(block, alias) \
                    if alias in VERTEX_FORMATS else None
                if v is None:
                    raise FetchUnsupported(name)
                rgba = bytes(max(0, min(255, round(c * 255)))
                             for c in v)
                out[(y * w + x) * 4:(y * w + x) * 4 + 4] = rgba
    return w, h, bytes(out)


# ---- PM4 draw / constants --------------------------------------------
PRIMITIVE_NAMES = {
    0: "none", 1: "point_list", 2: "line_list", 3: "line_strip",
    4: "triangle_list", 5: "triangle_fan", 6: "triangle_strip",
    7: "triangle_with_w_flags", 8: "rectangle_list", 12: "line_loop",
    13: "quad_list", 14: "quad_strip", 15: "polygon",
}


@dataclass
class Draw:
    prim_type: int
    index_count: int
    src_sel: int        # 0 indexed, 2 auto
    index_base: int = 0     # physical, indexed only
    index_size: int = 0     # bytes, indexed only
    index_32bit: bool = False
    endian: int = 0
    inline_indices: tuple = ()  # DRAW_INDX_2 payload indices

    @property
    def prim_name(self):
        return PRIMITIVE_NAMES.get(self.prim_type,
                                   f"prim{self.prim_type}")


def parse_draw(opcode, payload):
    """PM4 DRAW_INDX (0x22) / DRAW_INDX_2 (0x36) / _BIN (0x34/0x35)
    payload dwords (host order). Layout per Xenia command processor:
    DRAW_INDX: viz, prim|src_sel<<6|index32<<11|count<<16,
    [index_base, index_size|endian<<30]. DRAW_INDX_2: same prim word
    first, then inline indices. _BIN variants carry bin ids after the
    draw words; parsed for the draw part, bins counted by caller."""
    if opcode in (0x22, 0x34):
        if len(payload) < 2:
            raise FetchUnsupported("DRAW_INDX short")
        word = payload[1]
        draw = Draw(prim_type=word & 0x3F, index_count=word >> 16,
                    src_sel=(word >> 6) & 3,
                    index_32bit=bool((word >> 11) & 1))
        if draw.src_sel == 0:
            if len(payload) < 4:
                raise FetchUnsupported("DRAW_INDX indexed short")
            draw.index_base = payload[2] & 0xFFFFFFFC
            size_word = payload[3]
            draw.endian = size_word >> 30
            draw.index_size = (size_word & 0xFFFFFF) * \
                (4 if draw.index_32bit else 2)
        return draw
    if opcode in (0x36, 0x35):
        if len(payload) < 1:
            raise FetchUnsupported("DRAW_INDX_2 short")
        word = payload[0]
        draw = Draw(prim_type=word & 0x3F, index_count=word >> 16,
                    src_sel=(word >> 6) & 3,
                    index_32bit=bool((word >> 11) & 1))
        inline = payload[1:]
        if draw.index_32bit:
            draw.inline_indices = tuple(inline[:draw.index_count])
        else:
            vals = []
            for d in inline:
                vals.extend((d & 0xFFFF, d >> 16))
            draw.inline_indices = tuple(vals[:draw.index_count])
        return draw
    raise FetchUnsupported(f"draw opcode 0x{opcode:02x}")


def decode_indices(memory, draw):
    """Index buffer -> tuple of vertex indices (bounds-checked)."""
    if draw.src_sel == 2:
        return tuple(range(draw.index_count))
    if draw.inline_indices:
        return draw.inline_indices
    if draw.src_sel != 0:
        raise FetchUnsupported(f"draw src_sel {draw.src_sel}")
    elem = 4 if draw.index_32bit else 2
    need = draw.index_count * elem
    if need > draw.index_size and draw.index_size:
        raise FetchUnsupported("index count exceeds index_size")
    raw = bytes(memory[draw.index_base:draw.index_base + need])
    if len(raw) < need:
        raise FetchUnsupported("index buffer past memory image")
    raw = swap_bytes(raw + b"\0" * (-len(raw) % 4), draw.endian)[:need]
    code = "<%dI" % draw.index_count if draw.index_32bit \
        else "<%dH" % draw.index_count
    return struct.unpack(code, raw) if draw.index_count else ()


def parse_set_constant(payload):
    """PM4_SET_CONSTANT (0x2D): payload[0] index|type<<16, then values.
    Returns (register_base, values) with bases ALU 0x4000 / FETCH
    0x4800 / BOOL 0x4900 / LOOP 0x4908 (Xenia command processor)."""
    if not payload:
        raise FetchUnsupported("SET_CONSTANT empty")
    index = payload[0] & 0x7FF
    ctype = (payload[0] >> 16) & 0xFF
    bases = {0: ALU_REG_BASE, 1: FETCH_REG_BASE,
             2: BOOL_REG_BASE, 3: LOOP_REG_BASE}
    if ctype not in bases:
        raise FetchUnsupported(f"SET_CONSTANT type {ctype}")
    return bases[ctype] + index, tuple(payload[1:])


# ---- tiled addressing -------------------------------------------------
def tiled_offset_2d(x, y, pitch, log_bpp):
    """XGAddress2DTiledOffset: element index of (x, y) in a tiled 2D
    surface. pitch is in elements (texels, or blocks for compressed
    formats) and must be a multiple of 32; log_bpp = log2(element
    bytes). Formula is the standard Xenos macro/micro-tile swizzle
    (32x32 macro tiles, 8x8 micro tiles)."""
    if pitch <= 0 or pitch % 32:
        raise FetchUnsupported(f"tiled pitch {pitch} not multiple of 32")
    if not 0 <= log_bpp <= 4:
        raise FetchUnsupported(f"tiled log_bpp {log_bpp}")
    macro = ((x >> 5) + (y >> 5) * (pitch >> 5)) << (log_bpp + 7)
    micro = ((x & 7) + ((y & 6) << 2)) << log_bpp
    offset = (macro + ((micro & ~15) << 1) + (micro & 15)
              + ((y & 8) << (3 + log_bpp)) + ((y & 1) << 4))
    return (((offset & ~511) << 3) + ((offset & 448) << 2)
            + (offset & 63) + ((y & 16) << 7)
            + (((((y & 8) >> 2) + (x >> 3)) & 3) << 6)) >> log_bpp


def texture_source_size(fetch):
    """Guest bytes the base level occupies (linear or tiled), or
    raise FetchUnsupported for formats/layouts not decoded."""
    if not fetch.valid:
        raise FetchUnsupported(f"texture fetch slot {fetch.slot}")
    if fetch.dimension != 1 or fetch.stacked or fetch.packed_mips:
        raise FetchUnsupported("texture dimension/stacked/packed_mips")
    if fetch.format not in TEXTURE_FORMATS:
        raise FetchUnsupported(f"texture format {fetch.format}")
    _, bw, bh, bb = TEXTURE_FORMATS[fetch.format]
    pitch = fetch.pitch_texels or fetch.width
    blocks_x = (pitch + bw - 1) // bw
    rows = (fetch.height + bh - 1) // bh
    if not fetch.tiled:
        return blocks_x * rows * bb
    if bb not in (1, 2, 4, 8, 16):
        raise FetchUnsupported("tiled element not power of two")
    elem_pitch = max(32, (blocks_x + 31) & ~31)
    log_bpp = bb.bit_length() - 1
    last = max(tiled_offset_2d(bx, by, elem_pitch, log_bpp)
               for by in range(rows) for bx in range(blocks_x))
    return (last + 1) * bb


def texture_source_hash(memory, fetch):
    """FNV-1a over the base-level source bytes: upload-cache key
    part that catches in-place guest writes (resolve destinations
    reused as textures)."""
    size = texture_source_size(fetch)
    raw = bytes(memory[fetch.base_address:fetch.base_address + size])
    if len(raw) < size:
        raise FetchUnsupported("texture past memory image")
    h = 2166136261
    for b in raw:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


@dataclass
class TextureUploadPlan:
    slot: int
    key: tuple          # identity without content hash
    width: int
    height: int
    format: int
    tiled: bool
    source_bytes: int
    unsupported: tuple  # e.g. ("mip-chain",) — counted, not faked


def texture_upload_plan(fetch):
    """Base-level upload plan. Mip chains are NOT uploaded yet:
    when mip_max > mip_min the plan says so in unsupported instead
    of pretending the chain exists."""
    size = texture_source_size(fetch)
    unsupported = []
    if fetch.mip_max > fetch.mip_min:
        unsupported.append("mip-chain")
    if fetch.exp_adjust:
        unsupported.append("exp-adjust-in-decode")  # MSL applies it
    key = (fetch.base_address, fetch.width, fetch.height,
           fetch.format, fetch.tiled, fetch.endian,
           fetch.pitch_texels, fetch.swizzle)
    return TextureUploadPlan(fetch.slot, key, fetch.width,
                             fetch.height, fetch.format, fetch.tiled,
                             size, tuple(unsupported))


class TextureUploadCache:
    """Content-keyed upload cache: same fetch constant + same source
    hash = hit (no re-upload); guest writes (resolve) change the
    hash and force re-upload. Unsupported fetches raise and are
    counted, never cached as placeholder success."""

    def __init__(self):
        self._entries = {}
        self.uploads = 0
        self.hits = 0
        self.unsupported = 0

    def get_or_upload(self, memory, fetch, uploader):
        """uploader(plan, w, h, rgba8) -> host texture handle."""
        try:
            plan = texture_upload_plan(fetch)
            digest = texture_source_hash(memory, fetch)
        except FetchUnsupported:
            self.unsupported += 1
            raise
        key = plan.key + (digest,)
        if key in self._entries:
            self.hits += 1
            return self._entries[key], True
        w, h, rgba = decode_texture_rgba8(memory, fetch)
        handle = uploader(plan, w, h, rgba)
        self._entries[key] = handle
        self.uploads += 1
        return handle, False


# ---- EDRAM resolve -----------------------------------------------------
# Register indices (Xenia numbering). A draw issued with
# RB_MODECONTROL edram_mode == 6 (copy) is a resolve, not a draw:
# RB_COPY_* describe the destination in guest memory (tiled texture),
# RB_SURFACE_INFO/RB_COLOR_INFO/RB_DEPTH_INFO the EDRAM source.
REG_RB_SURFACE_INFO = 0x2000
REG_RB_COLOR_INFO = 0x2001
# Color targets are NOT contiguous: RB_DEPTH_INFO sits between
# RT0 and RT1 (Xenia register numbering).
REG_RB_COLOR_INFO_REGS = (0x2001, 0x2003, 0x2004, 0x2005)
REG_RB_DEPTH_INFO = 0x2002
REG_RB_MODE_CONTROL = 0x2208
REG_RB_COPY_CONTROL = 0x2318
REG_RB_COPY_DEST_BASE = 0x2319
REG_RB_COPY_DEST_PITCH = 0x231A
REG_RB_COPY_DEST_INFO = 0x231B
REG_RB_DEPTH_CLEAR = 0x231D
REG_RB_COLOR_CLEAR = 0x231E
EDRAM_MODE_COPY = 6


@dataclass
class Resolve:
    copy_control: int
    dest_base: int       # guest physical, page aligned
    dest_width: int      # RB_COPY_DEST_PITCH bits 0-13 (texels)
    dest_height: int     # bits 16-29
    dest_info: int
    dest_format: int     # RB_COPY_DEST_INFO bits 7-12
    surface_info: int
    surface_pitch: int   # RB_SURFACE_INFO bits 0-13 (pixels)
    msaa: int            # bits 16-17: 0 1x, 1 2x, 2 4x
    color_info: int
    depth_info: int
    color_clear: int     # packed in dest format, red low
    depth_clear: int     # bits 8-31 depth, 0-7 stencil

    @property
    def copies(self):
        # copy_command bits 20-21; 3 = clear only.
        return ((self.copy_control >> 20) & 3) != 3

    @property
    def clears_color(self):
        return bool((self.copy_control >> 8) & 1)

    @property
    def clears_depth(self):
        return bool((self.copy_control >> 9) & 1)

    @property
    def src_select(self):
        return self.copy_control & 7

    @property
    def from_depth(self):
        return self.src_select == 4

    @property
    def samples(self):
        return (1, 2, 4, 4)[self.msaa]


def is_resolve_draw(regs):
    """regs: mapping or sequence indexed by register number."""
    return (regs[REG_RB_MODE_CONTROL] & 7) == EDRAM_MODE_COPY


def decode_resolve(regs):
    def r(i):
        return regs[i] & 0xFFFFFFFF
    surface = r(REG_RB_SURFACE_INFO)
    pitch = r(REG_RB_COPY_DEST_PITCH)
    dest_info = r(REG_RB_COPY_DEST_INFO)
    src = r(REG_RB_COPY_CONTROL) & 7
    return Resolve(
        copy_control=r(REG_RB_COPY_CONTROL),
        dest_base=r(REG_RB_COPY_DEST_BASE) & 0x1FFFF000,
        dest_width=pitch & 0x3FFF,
        dest_height=(pitch >> 16) & 0x3FFF,
        dest_info=dest_info,
        dest_format=(dest_info >> 7) & 0x3F,
        surface_info=surface,
        surface_pitch=surface & 0x3FFF,
        msaa=(surface >> 16) & 3,
        color_info=r(REG_RB_COLOR_INFO_REGS[min(src, 3)]),
        depth_info=r(REG_RB_DEPTH_INFO),
        color_clear=r(REG_RB_COLOR_CLEAR),
        depth_clear=r(REG_RB_DEPTH_CLEAR))


def software_resolve(memory, resolve, src_rgba8=None, src_w=0,
                     src_h=0, endian=0):
    """Execute a resolve into guest memory (bytearray, modified).

    Honest model: destination is a tiled 8_8_8_8 texture (dest
    format 6; other dest formats raise FetchUnsupported). Clear-only
    fills color_clear (red low). Copy takes an RGBA8 EDRAM surface
    model: src_rgba8 holds resolve.samples RGBA quads per pixel,
    contiguous per pixel; MSAA is box-averaged. Depth-source and
    format conversion are not modelled and raise. endian is the
    guest endian mode applied to destination dwords (dest-info
    endian bits are not decoded yet, caller passes it).
    Returns pixels written."""
    if resolve.dest_format != 6:
        raise FetchUnsupported(
            f"resolve dest format {resolve.dest_format} (only 6)")
    if resolve.from_depth:
        raise FetchUnsupported("resolve from depth not modelled")
    w, h = resolve.dest_width, resolve.dest_height
    if w <= 0 or h <= 0:
        raise FetchUnsupported("resolve dest size 0")
    pitch = max(32, (w + 31) & ~31)
    need = (max(tiled_offset_2d(x, y, pitch, 2)
                for y in range(h) for x in range(w)) + 1) * 4
    if resolve.dest_base + need > len(memory):
        raise FetchUnsupported("resolve dest past memory image")
    if not resolve.copies:
        if not resolve.clears_color:
            raise FetchUnsupported("resolve clear-only, no color clear")
        pixel = resolve.color_clear.to_bytes(4, "little")
        pixels = [pixel] * (w * h)
    else:
        if src_rgba8 is None or src_w < w or src_h < h:
            raise FetchUnsupported("resolve copy without EDRAM surface")
        samples = resolve.samples
        if len(src_rgba8) < src_w * src_h * samples * 4:
            raise FetchUnsupported("resolve source surface short")
        pixels = []
        for y in range(h):
            for x in range(w):
                acc = [0, 0, 0, 0]
                base = (y * src_w + x) * samples * 4
                for sidx in range(samples):
                    for c in range(4):
                        acc[c] += src_rgba8[base + sidx * 4 + c]
                pixels.append(bytes((a + samples // 2) // samples
                                    for a in acc))
    for y in range(h):
        for x in range(w):
            off = resolve.dest_base + \
                tiled_offset_2d(x, y, pitch, 2) * 4
            dword = int.from_bytes(pixels[y * w + x], "little")
            memory[off:off + 4] = swap_dword(dword, endian) \
                .to_bytes(4, "little")
    return w * h



# ---- EDRAM render target / blend / depth state ---------------------
# Register indices (Xenia numbering). The draw hook in generated
# hle.c snapshots these 16 dwords per draw (state_regs, in this
# order): surface, color0..3 info, depth info, depth control,
# blend control RT0, color mask, blend factor RGBA (float bits),
# stencil ref/mask, mode control, color control. Guest shell
# (GuestRaster.swift / MetalGuestView.swift) decodes the same
# layout into a cached Metal EDRAM color+depth target, pipeline
# blend/write-mask state and a depth-stencil state. Only RT0 is
# rendered by the shell today; RT1-3 info is decoded/carried so a
# resolve can name its source surface, MRT draws are not faked.
REG_RB_COLOR_MASK = 0x2104
REG_RB_BLEND_RED = 0x2105    # ..ALPHA 0x2108, float bits
REG_RB_STENCILREFMASK = 0x210D
REG_RB_DEPTHCONTROL = 0x2200
REG_RB_BLENDCONTROL0 = 0x2201
REG_RB_COLORCONTROL = 0x2202
STATE_SNAPSHOT_DWORDS = 16
EDRAM_MODE_COLOR_DEPTH = 4
EDRAM_MODE_DEPTH_ONLY = 5

# RB_COLOR_INFO format (bits 16-19) -> host attachment name the
# guest shell can create, or None (draw skipped + counted there).
# 1/0xA/0xC are views of the 0/2/3 surface (base format keying).
COLOR_FORMAT_HOST = {
    0: "bgra8Unorm", 1: "bgra8Unorm",      # 8_8_8_8 (+gamma; BGRA host, resolve swaps R/B)
    2: "rgb10a2Unorm", 10: "rgb10a2Unorm",  # 2_10_10_10 (+view)
    3: "rgba16Float", 12: "rgba16Float",    # 2_10_10_10 float
    4: "rg16Unorm", 5: "rgba16Unorm",
    6: "rg16Float", 7: "rgba16Float",
    14: "r32Float", 15: "rg32Float",
}
COMPARE_FUNCS = ("never", "less", "equal", "lessEqual", "greater",
                 "notEqual", "greaterEqual", "always")
STENCIL_OPS = ("keep", "zero", "replace", "incrementClamp",
               "decrementClamp", "invert", "incrementWrap",
               "decrementWrap")
# RB_BLENDCONTROL factor codes (5 bits each). 1 is ONE; the rest
# per Xenia BlendFactor. Unknown codes raise, never default.
BLEND_FACTORS = {
    0: "zero", 1: "one", 4: "srcColor", 5: "oneMinusSrcColor",
    6: "srcAlpha", 7: "oneMinusSrcAlpha", 8: "dstColor",
    9: "oneMinusDstColor", 10: "dstAlpha",
    11: "oneMinusDstAlpha", 12: "constantColor",
    13: "oneMinusConstantColor", 14: "constantAlpha",
    15: "oneMinusConstantAlpha", 16: "srcAlphaSaturated",
}
BLEND_OPS = {0: "add", 1: "subtract", 2: "min", 3: "max",
             4: "reverseSubtract"}


def base_color_format(fmt):
    """Xenia GetBaseColorFormat: views share the base surface."""
    return {1: 0, 10: 2, 12: 3}.get(fmt, fmt)


@dataclass
class StencilFace:
    func: str
    stencil_fail: str
    depth_pass: str
    depth_fail: str


@dataclass
class RenderState:
    surface_pitch: int       # RB_SURFACE_INFO bits 0-13 (pixels)
    msaa: int                # bits 16-17: 0 1x, 1 2x, 2 4x
    color_bases: tuple       # RB_COLOR{,1,2,3}_INFO bits 0-11 (tiles)
    color_formats: tuple     # bits 16-19
    depth_base: int          # RB_DEPTH_INFO bits 0-11 (tiles)
    depth_format: int        # bits 16-19: 0 D24S8, 1 D24FS8
    edram_mode: int          # RB_MODECONTROL bits 0-2
    # Blend (RT0)
    blend_src: str
    blend_op: str
    blend_dst: str
    blend_src_alpha: str
    blend_op_alpha: str
    blend_dst_alpha: str
    write_mask: int          # RB_COLOR_MASK bits 0-3 (R,G,B,A)
    blend_factor: tuple      # RB_BLEND_RED..ALPHA floats
    # Depth / stencil
    stencil_enable: bool
    depth_enable: bool
    depth_write: bool
    depth_func: str
    stencil_front: StencilFace
    stencil_back: StencilFace
    stencil_ref: int
    stencil_read_mask: int
    stencil_write_mask: int
    alpha_test_enable: bool  # RB_COLORCONTROL bit 3 (not applied)
    alpha_func: str

    @property
    def samples(self):
        return (1, 2, 4, 4)[self.msaa]

    @property
    def depth_only(self):
        return self.edram_mode == EDRAM_MODE_DEPTH_ONLY

    @property
    def blend_enable(self):
        return not (self.blend_src == "one"
                    and self.blend_dst == "zero"
                    and self.blend_op == "add"
                    and self.blend_src_alpha == "one"
                    and self.blend_dst_alpha == "zero"
                    and self.blend_op_alpha == "add")

    def color_key(self, rt=0):
        """Host EDRAM surface identity: (base tiles, base format,
        pitch, msaa). Height is not in these registers (scissor /
        viewport own it) — the shell keys height separately."""
        return (self.color_bases[rt],
                base_color_format(self.color_formats[rt]),
                self.surface_pitch, self.msaa)

    def depth_key(self):
        return (self.depth_base, self.surface_pitch, self.msaa)


def _stencil_face(word):
    return StencilFace(
        func=COMPARE_FUNCS[word & 7],
        stencil_fail=STENCIL_OPS[(word >> 3) & 7],
        depth_pass=STENCIL_OPS[(word >> 6) & 7],
        depth_fail=STENCIL_OPS[(word >> 9) & 7])


def _blend_factor(code):
    if code not in BLEND_FACTORS:
        raise FetchUnsupported(f"blend factor code {code}")
    return BLEND_FACTORS[code]


def _blend_op(code):
    if code not in BLEND_OPS:
        raise FetchUnsupported(f"blend op code {code}")
    return BLEND_OPS[code]


def decode_render_state(state_regs):
    """Decode the 16-dword draw state snapshot (order above).
    Unknown blend factor/op codes raise FetchUnsupported so the
    caller counts the draw skipped instead of blending wrong."""
    if len(state_regs) != STATE_SNAPSHOT_DWORDS:
        raise FetchUnsupported(
            f"state snapshot {len(state_regs)} dwords, "
            f"want {STATE_SNAPSHOT_DWORDS}")
    r = [v & 0xFFFFFFFF for v in state_regs]
    surface, color = r[0], r[1:5]
    depth_info, depth_ctl, blend_ctl = r[5], r[6], r[7]
    front = _stencil_face(depth_ctl >> 8)
    back = (_stencil_face(depth_ctl >> 20)
            if depth_ctl & 0x80 else front)
    return RenderState(
        surface_pitch=surface & 0x3FFF,
        msaa=(surface >> 16) & 3,
        color_bases=tuple(c & 0xFFF for c in color),
        color_formats=tuple((c >> 16) & 0xF for c in color),
        depth_base=depth_info & 0xFFF,
        depth_format=(depth_info >> 16) & 0xF,
        edram_mode=r[14] & 7,
        blend_src=_blend_factor(blend_ctl & 0x1F),
        blend_op=_blend_op((blend_ctl >> 5) & 7),
        blend_dst=_blend_factor((blend_ctl >> 8) & 0x1F),
        blend_src_alpha=_blend_factor((blend_ctl >> 16) & 0x1F),
        blend_op_alpha=_blend_op((blend_ctl >> 21) & 7),
        blend_dst_alpha=_blend_factor((blend_ctl >> 24) & 0x1F),
        write_mask=r[8] & 0xF,
        blend_factor=tuple(
            struct.unpack("<f", struct.pack("<I", v))[0]
            for v in r[9:13]),
        stencil_enable=bool(depth_ctl & 1),
        depth_enable=bool(depth_ctl & 2),
        depth_write=bool(depth_ctl & 2) and bool(depth_ctl & 4),
        depth_func=COMPARE_FUNCS[(depth_ctl >> 4) & 7],
        stencil_front=front,
        stencil_back=back,
        stencil_ref=r[13] & 0xFF,
        stencil_read_mask=(r[13] >> 8) & 0xFF,
        stencil_write_mask=(r[13] >> 16) & 0xFF,
        alpha_test_enable=bool(r[15] & 8),
        alpha_func=COMPARE_FUNCS[r[15] & 7])


def state_snapshot_from_regs(regs):
    """Build the 16-dword snapshot from a register file mapping /
    sequence (same order hle.c emits)."""
    idx = [REG_RB_SURFACE_INFO, *REG_RB_COLOR_INFO_REGS,
           REG_RB_DEPTH_INFO, REG_RB_DEPTHCONTROL,
           REG_RB_BLENDCONTROL0, REG_RB_COLOR_MASK,
           REG_RB_BLEND_RED, REG_RB_BLEND_RED + 1,
           REG_RB_BLEND_RED + 2, REG_RB_BLEND_RED + 3,
           REG_RB_STENCILREFMASK, REG_RB_MODE_CONTROL,
           REG_RB_COLORCONTROL]
    return [regs[i] & 0xFFFFFFFF for i in idx]


def compare_pass(func, ref, value):
    """Xenos compare: does ref <func> value pass?"""
    return {
        "never": False, "less": ref < value,
        "equal": ref == value, "lessEqual": ref <= value,
        "greater": ref > value, "notEqual": ref != value,
        "greaterEqual": ref >= value, "always": True,
    }[func]


def _factor_value(name, src, dst, factor, alpha_channel):
    if name == "zero":
        return (0.0,) * 4
    if name == "one":
        return (1.0,) * 4
    if name == "srcColor":
        return src
    if name == "oneMinusSrcColor":
        return tuple(1.0 - c for c in src)
    if name == "srcAlpha":
        return (src[3],) * 4
    if name == "oneMinusSrcAlpha":
        return (1.0 - src[3],) * 4
    if name == "dstColor":
        return dst
    if name == "oneMinusDstColor":
        return tuple(1.0 - c for c in dst)
    if name == "dstAlpha":
        return (dst[3],) * 4
    if name == "oneMinusDstAlpha":
        return (1.0 - dst[3],) * 4
    if name == "constantColor":
        return factor
    if name == "oneMinusConstantColor":
        return tuple(1.0 - c for c in factor)
    if name == "constantAlpha":
        return (factor[3],) * 4
    if name == "oneMinusConstantAlpha":
        return (1.0 - factor[3],) * 4
    if name == "srcAlphaSaturated":
        if alpha_channel:
            return (1.0,) * 4
        f = min(src[3], 1.0 - dst[3])
        return (f, f, f, 1.0)
    raise FetchUnsupported(f"blend factor {name}")


def blend_pixel(state, src, dst):
    """Software model of one RT0 blend (float RGBA in/out, no
    format clamp — the host attachment clamps). Write mask and
    depth-only mode are applied; min/max ignore factors on real
    hardware paths in some drivers, here factors apply first
    (documented model, matches D3D/Metal equation shape)."""
    if state.depth_only:
        return tuple(dst)
    sf = _factor_value(state.blend_src, src, dst,
                       state.blend_factor, False)
    df = _factor_value(state.blend_dst, src, dst,
                       state.blend_factor, False)
    saf = _factor_value(state.blend_src_alpha, src, dst,
                        state.blend_factor, True)
    daf = _factor_value(state.blend_dst_alpha, src, dst,
                        state.blend_factor, True)

    def combine(op, s, d):
        if op == "add":
            return s + d
        if op == "subtract":
            return s - d
        if op == "reverseSubtract":
            return d - s
        if op == "min":
            return min(s, d)
        return max(s, d)

    out = []
    for c in range(4):
        if not (state.write_mask >> c) & 1:
            out.append(dst[c])
        elif c < 3:
            out.append(combine(state.blend_op,
                               src[c] * sf[c], dst[c] * df[c]))
        else:
            out.append(combine(state.blend_op_alpha,
                               src[c] * saf[c], dst[c] * daf[c]))
    return tuple(out)


def depth_clear_value(depth_clear, depth_format):
    """RB_DEPTH_CLEAR -> (depth [0,1], stencil). D24FS8 (format
    1) stores a 20e4 float in bits 8-31; D24S8 a 24-bit unorm."""
    raw = (depth_clear >> 8) & 0xFFFFFF
    stencil = depth_clear & 0xFF
    if depth_format == 1:
        # 20e4: 4-bit exponent (bias 15), 20-bit mantissa with
        # implicit leading 1 for nonzero exponent.
        exp = raw >> 20
        mant = raw & 0xFFFFF
        if exp == 0:
            return mant / float(1 << 20) * (2.0 ** -14), stencil
        return (1.0 + mant / float(1 << 20)) * (2.0 ** (exp - 15)), stencil
    return raw / float(0xFFFFFF), stencil

# ---- uniform upload ---------------------------------------------------
# Xenos constant register windows (dword indices): VS ALU c0-c255 at
# 0x4000 (1024 dwords), PS ALU c0-c255 at 0x4400 (1024), fetch
# constants at 0x4800 (192), bool constants at 0x4900 (8 dwords =
# 256 bits), loop constants at 0x4908 (32). The draw hook snapshot
# (hle.c const_regs) packs them as [VS ALU 1024][PS ALU 1024]
# [bools 8][loops 32] = 2088 dwords; fetch regs travel separately.
VS_ALU_REG_BASE = 0x4000
PS_ALU_REG_BASE = 0x4400
CONST_SNAPSHOT_DWORDS = 2088
UNIFORM_BYTES = (256 + 2 + 8 + 48) * 16  # XenosUniforms in MSL


def pack_uniforms(const_regs, fetch_regs, pixel):
    """Pack one stage's XenosUniforms buffer (little-endian bytes):
    c[256] vec4 from the VS (pixel=False) or PS ALU window,
    bools[2] uint4, loops[8] uint4, fetch[48] uint4. Mirrors
    MetalGuestView.fillUniforms. Raises FetchUnsupported on a
    short snapshot instead of silently zero-filling."""
    if len(const_regs) != CONST_SNAPSHOT_DWORDS:
        raise FetchUnsupported(
            f"const snapshot {len(const_regs)} dwords, "
            f"want {CONST_SNAPSHOT_DWORDS}")
    if len(fetch_regs) != 192:
        raise FetchUnsupported(
            f"fetch snapshot {len(fetch_regs)} dwords, want 192")
    alu = const_regs[1024:2048] if pixel else const_regs[0:1024]
    words = (list(alu) + list(const_regs[2048:2056])
             + list(const_regs[2056:2088]) + list(fetch_regs))
    return struct.pack("<%dI" % len(words),
                       *[w & 0xFFFFFFFF for w in words])
