"""Xenos fetch constants, vertex/texture decode, PM4 draw parsing.

Raster/fetch stage (honest scope): decodes the real fetch-constant
layouts (field layouts per Xenia's xenos.h xe_gpu_vertex_fetch_t /
xe_gpu_texture_fetch_t), guest endian modes, common vertex formats,
linear and tiled (XGAddress2DTiledOffset untile) textures in common
formats incl. DXT1/3/5 block decompression, texture-upload planning
+ source-hash cache, EDRAM resolve register decode + software
resolve (clear / copy / MSAA box downsample into a tiled guest
destination), index buffers, and PM4 DRAW_INDX family + SET_CONSTANT
packet payloads. Authored mip chains (incl. packed mip tails),
cube faces (base + mips), viewport/scissor register decode,
EDRAM render-target / MRT blend+mask / depth-stencil / cull /
alpha-test decode + a software blend/depth model, and per-fetch
sampler-state decode ARE done here, mirroring the guest Metal RT.
3D/stacked arrays and actual rasterization are NOT — unsupported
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


CLAMP_MODES = ("repeat", "mirroredRepeat", "clampToEdge",
               "mirrorClampToEdge", "clampToHalfway",
               "mirrorClampToHalfway", "clampToBorder",
               "mirrorClampToBorder")
TEXTURE_FILTERS = ("point", "linear", "baseMap", "useFetchConst")
BORDER_COLORS = ("abgrBlack", "abgrWhite", "acbycrBlack",
                 "acbcrBlack")


@dataclass
class SamplerState:
    clamp: tuple          # CLAMP_MODES names, x/y/z
    mag_filter: str
    min_filter: str
    mip_filter: str
    aniso_max: int        # 1 = disabled
    lod_bias: float       # fetch lod_bias / 32
    mip_min: int
    mip_max: int          # baseMap mip filter pins max = min
    border_color: str
    unsupported: tuple    # host-inexpressible pieces, counted


def sampler_state(fetch):
    """Per-fetch sampler state. Metal has no halfway clamp, no
    mirror-clamp-to-border and no sampler LOD bias: those land in
    `unsupported` (guest shell counts them and uses the closest
    address mode, never silently exact)."""
    unsupported = []
    clamp = tuple(CLAMP_MODES[c & 7] for c in fetch.clamp)
    for axis, mode in zip("xyz", clamp):
        if mode in ("clampToHalfway", "mirrorClampToHalfway",
                    "mirrorClampToBorder"):
            unsupported.append(f"clamp-{axis}-{mode}")
    mag = TEXTURE_FILTERS[fetch.mag_filter & 3]
    minf = TEXTURE_FILTERS[fetch.min_filter & 3]
    mip = TEXTURE_FILTERS[fetch.mip_filter & 3]
    if mag in ("baseMap", "useFetchConst"):
        unsupported.append(f"mag-filter-{mag}")
    if minf in ("baseMap", "useFetchConst"):
        unsupported.append(f"min-filter-{minf}")
    if mip == "useFetchConst":
        unsupported.append("mip-filter-useFetchConst")
    if fetch.aniso == 0:
        aniso = 1
    elif 1 <= fetch.aniso <= 5:
        aniso = 1 << (fetch.aniso - 1)
    else:
        aniso = 1
        unsupported.append(f"aniso-{fetch.aniso}")
    if fetch.lod_bias:
        unsupported.append("lod-bias")
    mip_max = fetch.mip_min if mip == "baseMap" else max(
        fetch.mip_max, fetch.mip_min)
    return SamplerState(
        clamp=clamp, mag_filter=mag, min_filter=minf,
        mip_filter=mip, aniso_max=aniso,
        lod_bias=fetch.lod_bias / 32.0, mip_min=fetch.mip_min,
        mip_max=mip_max,
        border_color=BORDER_COLORS[fetch.border_color & 3],
        unsupported=tuple(unsupported))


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


def _align(v, a):
    return (v + a - 1) & ~(a - 1)


def _log2_ceil(v):
    return (v - 1).bit_length() if v > 1 else 0


def _next_pow2(v):
    return 1 << _log2_ceil(v)


def packed_mip_level(width, height):
    """First level in the packed mip tail (shorter side <= 16)."""
    log2_size = min(_log2_ceil(width), _log2_ceil(height))
    return log2_size - 4 if log2_size > 4 else 0


def packed_mip_offset(fetch, level):
    """(x_blocks, y_blocks) of a packed level in its tail, or None
    when the level is not packed. Layout per Xenia
    GetPackedMipOffset (BSD): first three packed levels step along
    the shorter side, the rest along the longer side."""
    if not fetch.packed_mips:
        return None
    log2_w, log2_h = _log2_ceil(fetch.width), _log2_ceil(fetch.height)
    log2_size = min(log2_w, log2_h)
    if log2_size > 4 + level:
        return None
    base = log2_size - 4 if log2_size > 4 else 0
    packed = level - base
    if packed < 3:
        x, y = (0, 16 >> packed) if log2_w > log2_h \
            else (16 >> packed, 0)
    elif log2_w > log2_h:
        x, y = (1 << (log2_w - base)) >> (packed - 2), 0
    else:
        x, y = 0, (1 << (log2_h - base)) >> (packed - 2)
    if fetch.format not in TEXTURE_FORMATS:
        raise FetchUnsupported(f"texture format {fetch.format}")
    _, bw, bh, _ = TEXTURE_FORMATS[fetch.format]
    return x // bw, y // bh


def effective_mip_max(fetch):
    """Last authored level present. No mip address = base only,
    except a packed tail starting at level 0 (mips share the base
    tail layout at mip_address; base tail is at base_address)."""
    size_max = max(fetch.width, fetch.height).bit_length() - 1
    packed0 = fetch.packed_mips and \
        packed_mip_level(fetch.width, fetch.height) == 0
    if not fetch.mip_address and not packed0:
        return 0
    return max(min(fetch.mip_max, size_max),
               min(fetch.mip_min, size_max))


def _check_texture(fetch):
    if not fetch.valid:
        raise FetchUnsupported(f"texture fetch slot {fetch.slot} "
                               f"type={fetch.type}")
    if fetch.dimension not in (0, 1, 3) or fetch.stacked:
        raise FetchUnsupported(
            f"texture dimension={fetch.dimension} "
            f"stacked={fetch.stacked} (3D/stacked not decoded)")
    if fetch.format not in TEXTURE_FORMATS:
        raise FetchUnsupported(f"texture format {fetch.format}")
    if fetch.mip_min > 0:
        raise FetchUnsupported(
            f"mip_min={fetch.mip_min} base level absent")


def _level_stride(fetch, level, is_base):
    """(row_pitch_bytes, z_rows, array_stride_bytes) for a stored
    level. Mip strides come from the base size rounded up to
    powers of two, pitch/height aligned to 32 blocks, linear mip
    rows to 256 bytes, array layers to 4 KB (Xenia guest layout)."""
    _, bw, bh, bb = TEXTURE_FORMATS[fetch.format]
    if is_base:
        pitch_unaligned = fetch.pitch_texels or fetch.width
        height_unaligned = fetch.height
    else:
        pitch_unaligned = max(_next_pow2(fetch.width) >> level, 1)
        height_unaligned = max(_next_pow2(fetch.height) >> level, 1)
    row_blocks = _align(_align(pitch_unaligned, bw) // bw, 32)
    row_bytes = row_blocks * bb
    if not fetch.tiled and not is_base:
        row_bytes = _align(row_bytes, 256)
    z_rows = _align(_align(height_unaligned, bh) // bh, 32) \
        if fetch.dimension != 0 else 1
    return row_bytes, z_rows, _align(row_bytes * z_rows, 4096)


@dataclass
class TextureLevelLayout:
    level: int
    face: int
    width: int
    height: int
    address: int          # guest physical
    pitch_texels: int
    offset_x_blocks: int  # packed-tail offset, else 0
    offset_y_blocks: int
    array_stride: int     # bytes between faces/layers


def texture_level_layout(fetch, level, face=0):
    """Guest layout of one mip level / cube face. Level 0 at
    base_address (faces array_stride apart); levels >= 1 at
    mip_address, level-major (all faces of a level, then the
    next), each stored level 4 KB aligned. Packed levels share
    the tail stored at the packed level (level 0 packed: base
    tail at base_address, mip tail at mip_address)."""
    _check_texture(fetch)
    faces = 6 if fetch.dimension == 3 else 1
    if not 0 <= face < faces:
        raise FetchUnsupported(f"cube face {face}")
    if level < 0 or level > effective_mip_max(fetch):
        raise FetchUnsupported(
            f"mip level {level} > {effective_mip_max(fetch)}")
    _, bw, _, bb = TEXTURE_FORMATS[fetch.format]
    packed_level = packed_mip_level(fetch.width, fetch.height) \
        if fetch.packed_mips else None
    offset = packed_mip_offset(fetch, level) or (0, 0)
    if level == 0:
        _, _, stride = _level_stride(fetch, 0, True)
        return TextureLevelLayout(
            0, face, fetch.width, fetch.height,
            fetch.base_address + face * stride,
            fetch.pitch_texels or fetch.width,
            offset[0], offset[1], stride)
    stored = min(level, packed_level) if packed_level is not None \
        else level
    # Packed tail at level 0 is stored as a second level-0 layout
    # at mip_address (pitch from power-of-two size, not fetch).
    row_bytes, _, stride = _level_stride(fetch, stored, False)
    region_offset = sum(
        _level_stride(fetch, l, False)[2] * faces
        for l in range(1, stored))
    return TextureLevelLayout(
        level, face, max(fetch.width >> level, 1),
        max(fetch.height >> level, 1),
        fetch.mip_address + region_offset + face * stride,
        row_bytes // bb * bw, offset[0], offset[1], stride)


def _level_element_offsets(fetch, layout):
    """Element indices (blocks) of visible blocks, row-major."""
    _, bw, bh, bb = TEXTURE_FORMATS[fetch.format]
    blocks_x = (layout.pitch_texels + bw - 1) // bw
    rows = (layout.height + bh - 1) // bh
    if fetch.tiled:
        if bb not in (1, 2, 4, 8, 16):
            raise FetchUnsupported(
                f"tiled texture format {fetch.format} "
                f"element {bb}B not power of two")
        elem_pitch = max(32, (blocks_x + 31) & ~31)
        log_bpp = bb.bit_length() - 1
        return blocks_x, rows, [
            tiled_offset_2d(bx + layout.offset_x_blocks,
                            by + layout.offset_y_blocks,
                            elem_pitch, log_bpp)
            for by in range(rows) for bx in range(blocks_x)]
    return blocks_x, rows, [
        (by + layout.offset_y_blocks) * blocks_x
        + bx + layout.offset_x_blocks
        for by in range(rows) for bx in range(blocks_x)]


def _level_extent(fetch, layout):
    _, _, _, bb = TEXTURE_FORMATS[fetch.format]
    _, _, offsets = _level_element_offsets(fetch, layout)
    return (max(offsets) + 1) * bb if offsets else 0


def decode_texture_level_rgba8(memory, fetch, level=0, face=0):
    """One mip level / cube face (linear or tiled, incl. packed
    tail offsets) -> (width, height, RGBA8 bytes). Swizzle and
    exp_adjust NOT applied (MSL tfetch owns that; documented)."""
    layout = texture_level_layout(fetch, level, face)
    name, bw, bh, bb = TEXTURE_FORMATS[fetch.format]
    w, h = layout.width, layout.height
    blocks_x, rows, offsets = _level_element_offsets(fetch, layout)
    need = (max(offsets) + 1) * bb if offsets else 0
    raw = bytes(memory[layout.address:layout.address + need])
    if len(raw) < need:
        raise FetchUnsupported("texture past memory image")
    raw = swap_bytes(raw, fetch.endian)
    out = bytearray(w * h * 4)
    for by in range(rows):
        for bx in range(blocks_x):
            elem = offsets[by * blocks_x + bx]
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


def decode_texture_rgba8(memory, fetch):
    """Base level (cube face 0) -> (width, height, RGBA8)."""
    return decode_texture_level_rgba8(memory, fetch, 0, 0)


def decode_texture_mip_chain(memory, fetch, face=0):
    """[(width, height, RGBA8)] for levels 0..effective_mip_max."""
    return [decode_texture_level_rgba8(memory, fetch, level, face)
            for level in range(effective_mip_max(fetch) + 1)]


def decode_texture_cube_rgba8(memory, fetch):
    """[[level images] x 6 faces]; dimension must be cube (3)."""
    if fetch.dimension != 3:
        raise FetchUnsupported(
            f"cube decode dimension={fetch.dimension}")
    return [decode_texture_mip_chain(memory, fetch, face)
            for face in range(6)]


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


def texture_source_ranges(fetch):
    """[(address, extent_bytes)] per face/level referenced by the
    upload (packed levels overlap inside their tail; extents are
    the bytes each level reads). Raises FetchUnsupported for
    3D/stacked/unknown formats / absent base."""
    _check_texture(fetch)
    faces = 6 if fetch.dimension == 3 else 1
    ranges = []
    for face in range(faces):
        for level in range(effective_mip_max(fetch) + 1):
            layout = texture_level_layout(fetch, level, face)
            ranges.append((layout.address,
                           _level_extent(fetch, layout)))
    return ranges


def texture_source_size(fetch):
    """Sum of per-level source extents (see ranges; packed-tail
    overlaps counted per level, so this is bytes referenced, not
    the allocation size)."""
    return sum(size for _, size in texture_source_ranges(fetch))


def texture_source_hash(memory, fetch):
    """FNV-1a over every face/level source extent: upload-cache
    key part that catches in-place guest writes (resolve
    destinations reused as textures, mip tail writes)."""
    h = 2166136261
    for addr, size in texture_source_ranges(fetch):
        raw = bytes(memory[addr:addr + size])
        if len(raw) < size:
            raise FetchUnsupported("texture past memory image")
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
    unsupported: tuple  # counted notes, not faked features
    mip_levels: int = 1
    faces: int = 1      # 6 for cube, else 1
    dimension: int = 1


def texture_upload_plan(fetch):
    """Upload plan: authored mip chain + cube faces included.
    3D/stacked/absent-base raise FetchUnsupported (counted by
    caller, placeholder bound) instead of pretending."""
    size = texture_source_size(fetch)
    unsupported = []
    if fetch.exp_adjust:
        unsupported.append("exp-adjust-in-decode")  # MSL applies it
    key = (fetch.base_address, fetch.mip_address, fetch.width,
           fetch.height, fetch.format, fetch.tiled, fetch.endian,
           fetch.pitch_texels, fetch.swizzle, fetch.dimension,
           fetch.packed_mips, effective_mip_max(fetch))
    return TextureUploadPlan(
        fetch.slot, key, fetch.width, fetch.height, fetch.format,
        fetch.tiled, size, tuple(unsupported),
        mip_levels=effective_mip_max(fetch) + 1,
        faces=6 if fetch.dimension == 3 else 1,
        dimension=fetch.dimension)


class TextureUploadCache:
    """Content-keyed upload cache: same fetch constant + same
    source hash (all faces/levels) = hit; guest writes change
    the hash and force re-upload. Unsupported fetches raise and
    are counted, never cached as placeholder success."""

    def __init__(self):
        self._entries = {}
        self.uploads = 0
        self.hits = 0
        self.unsupported = 0

    def get_or_upload(self, memory, fetch, uploader):
        """uploader(plan, faces) -> handle, where faces is
        [[(w, h, rgba8) per level] per face] (1 face unless cube)."""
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
        if fetch.dimension == 3:
            faces = decode_texture_cube_rgba8(memory, fetch)
        else:
            faces = [decode_texture_mip_chain(memory, fetch)]
        handle = uploader(plan, faces)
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
# hle.c snapshots these 31 dwords per draw (state_regs, in this
# order): surface, color0..3 info, depth info, depth control,
# blend control RT0, color mask, blend factor RGBA (float bits),
# stencil ref/mask, mode control, color control, PA_CL_VTE_CNTL,
# PA_CL_VPORT_XSCALE..ZOFFSET (6 float-bit dwords),
# PA_SU_SC_MODE_CNTL, PA_SC_WINDOW_OFFSET,
# PA_SC_WINDOW_SCISSOR_TL/BR, RB_ALPHA_REF (float bits),
# blend control RT1..RT3. Guest shell
# (GuestRaster.swift / MetalGuestView.swift) decodes the same
# layout into cached Metal EDRAM color (MRT0-3) + depth targets,
# per-RT pipeline blend/write-mask state, depth-stencil state,
# cull mode/front facing and alpha test. RB_COLOR_MASK carries
# one write-mask nibble per RT (bits 4*rt..4*rt+3); a zero
# nibble means that RT is not written by the draw.
REG_RB_COLOR_MASK = 0x2104
REG_RB_BLEND_RED = 0x2105    # ..ALPHA 0x2108, float bits
REG_RB_STENCILREFMASK = 0x210D
REG_RB_DEPTHCONTROL = 0x2200
REG_RB_BLENDCONTROL0 = 0x2201
# Blend controls are NOT contiguous: color control, PA mode and
# VTE sit between them (Xenia register numbering).
REG_RB_BLENDCONTROL_REGS = (0x2201, 0x2203, 0x2204, 0x2207)
REG_RB_ALPHA_REF = 0x210E  # float bits
REG_RB_COLORCONTROL = 0x2202
REG_PA_SC_WINDOW_OFFSET = 0x2080
REG_PA_SC_WINDOW_SCISSOR_TL = 0x2081
REG_PA_SC_WINDOW_SCISSOR_BR = 0x2082
REG_PA_CL_VPORT_XSCALE = 0x210F  # +1 XOFFSET +2 YSCALE +3 YOFFSET
                                 # +4 ZSCALE +5 ZOFFSET (float bits)
REG_PA_SU_SC_MODE_CNTL = 0x2205
REG_PA_CL_VTE_CNTL = 0x2206
STATE_SNAPSHOT_DWORDS = 31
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
class BlendState:
    src: str
    op: str
    dst: str
    src_alpha: str
    op_alpha: str
    dst_alpha: str

    @property
    def enable(self):
        return not (self.src == "one" and self.dst == "zero"
                    and self.op == "add"
                    and self.src_alpha == "one"
                    and self.dst_alpha == "zero"
                    and self.op_alpha == "add")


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
    write_mask: int          # RB_COLOR_MASK RT0 nibble (R,G,B,A)
    blend_controls: tuple    # BlendState per RT0-3
    write_masks: tuple       # RB_COLOR_MASK nibble per RT0-3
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
    alpha_test_enable: bool  # RB_COLORCONTROL bit 3
    alpha_func: str          # bits 0-2
    alpha_ref: float         # RB_ALPHA_REF float bits
    cull_front: bool         # PA_SU_SC_MODE_CNTL bit 0
    cull_back: bool          # bit 1
    front_face_cw: bool      # bit 2 (FACE: front = clockwise)
    # Viewport / scissor (PA_*)
    vte_cntl: int            # PA_CL_VTE_CNTL enables bits 0-5
    viewport_scale: tuple    # (x, y, z) effective (disabled = 1)
    viewport_offset: tuple   # (x, y, z) effective (disabled = 0,
                             # + window offset when enabled)
    window_offset: tuple     # PA_SC_WINDOW_OFFSET signed 15-bit
    scissor_tl: tuple        # window scissor, offset applied
    scissor_br: tuple        # exclusive bottom-right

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

    @property
    def active_color_targets(self):
        """RTs this draw writes: nonzero mask nibble, not
        depth-only. Empty = depth/stencil-only draw."""
        if self.depth_only:
            return ()
        return tuple(rt for rt in range(4) if self.write_masks[rt])

    @property
    def host_cull_mode(self):
        if self.cull_front and self.cull_back:
            return "both"  # no Metal mode: shell skips polygonal
        if self.cull_front:
            return "front"
        if self.cull_back:
            return "back"
        return "none"

    def alpha_pass(self, alpha):
        """Alpha test on oC0.a: pass iff alpha <func> alpha_ref."""
        if not self.alpha_test_enable:
            return True
        return compare_pass(self.alpha_func, alpha, self.alpha_ref)

    def color_key(self, rt=0):
        """Host EDRAM surface identity: (base tiles, base format,
        pitch, msaa). Height is not in these registers (scissor /
        viewport own it) — the shell keys height separately."""
        return (self.color_bases[rt],
                base_color_format(self.color_formats[rt]),
                self.surface_pitch, self.msaa)

    def depth_key(self):
        return (self.depth_base, self.surface_pitch, self.msaa)

    @property
    def viewport_xy_enabled(self):
        return self.vte_cntl & 0xF == 0xF

    def host_viewport(self, target_w, target_h):
        """Metal viewport (x, y, w, h, znear, zfar) or None when
        the guest viewport cannot be expressed as one: VTE XY
        scale/offset not all enabled (position may already be
        window-space — shell counts it, never guesses), non-finite
        or zero scale, or flipped X / non-flipped Y (Metal
        viewport extents are positive; guest Y scale is normally
        negative). Z maps guest depth = scale*ndc + offset."""
        import math
        if not self.viewport_xy_enabled:
            return None
        sx, sy, sz = self.viewport_scale
        ox, oy, oz = self.viewport_offset
        if not all(math.isfinite(v) for v in
                   (sx, sy, sz, ox, oy, oz)):
            return None
        if sx <= 0 or sy >= 0:
            return None
        znear = min(max(oz, 0.0), 1.0)
        zfar = min(max(oz + sz, 0.0), 1.0)
        return (ox - sx, oy + sy, 2 * sx, -2 * sy, znear, zfar)

    def scissor_rect(self, target_w, target_h):
        """Window scissor clamped to the target: (x, y, w, h).
        Empty rect (w or h 0) means the draw is fully scissored.
        Screen scissor is not captured (register index not
        verified), so this is window scissor only — documented."""
        x0 = min(max(self.scissor_tl[0], 0), target_w)
        y0 = min(max(self.scissor_tl[1], 0), target_h)
        x1 = min(max(self.scissor_br[0], x0), target_w)
        y1 = min(max(self.scissor_br[1], y0), target_h)
        return (x0, y0, x1 - x0, y1 - y0)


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
    """Decode the 31-dword draw state snapshot (order above).
    Unknown blend factor/op codes raise FetchUnsupported so the
    caller counts the draw skipped instead of blending wrong."""
    if len(state_regs) != STATE_SNAPSHOT_DWORDS:
        raise FetchUnsupported(
            f"state snapshot {len(state_regs)} dwords, "
            f"want {STATE_SNAPSHOT_DWORDS}")
    r = [v & 0xFFFFFFFF for v in state_regs]
    surface, color = r[0], r[1:5]
    depth_info, depth_ctl, blend_ctl = r[5], r[6], r[7]
    blend_ctls = (r[7], r[28], r[29], r[30])
    def f32(v):
        return struct.unpack("<f", struct.pack("<I", v))[0]
    def s15(v):
        return v - 0x8000 if v & 0x4000 else v
    vte = r[16]
    scale = tuple(f32(r[17 + 2 * i]) if vte >> (2 * i) & 1 else 1.0
                  for i in range(3))
    offset = [f32(r[18 + 2 * i]) if vte >> (2 * i + 1) & 1 else 0.0
              for i in range(3)]
    win_off = (s15(r[24] & 0x7FFF), s15((r[24] >> 16) & 0x7FFF))
    if r[23] >> 16 & 1:  # vtx_window_offset_enable
        offset[0] += win_off[0]
        offset[1] += win_off[1]
    sc_tl = (r[25] & 0x7FFF, (r[25] >> 16) & 0x7FFF)
    sc_br = (r[26] & 0x7FFF, (r[26] >> 16) & 0x7FFF)
    if not r[25] >> 31:  # window_offset_disable clear
        sc_tl = (sc_tl[0] + win_off[0], sc_tl[1] + win_off[1])
        sc_br = (sc_br[0] + win_off[0], sc_br[1] + win_off[1])
    blends = tuple(BlendState(
        src=_blend_factor(c & 0x1F), op=_blend_op((c >> 5) & 7),
        dst=_blend_factor((c >> 8) & 0x1F),
        src_alpha=_blend_factor((c >> 16) & 0x1F),
        op_alpha=_blend_op((c >> 21) & 7),
        dst_alpha=_blend_factor((c >> 24) & 0x1F))
        for c in blend_ctls)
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
        blend_src=blends[0].src, blend_op=blends[0].op,
        blend_dst=blends[0].dst,
        blend_src_alpha=blends[0].src_alpha,
        blend_op_alpha=blends[0].op_alpha,
        blend_dst_alpha=blends[0].dst_alpha,
        write_mask=r[8] & 0xF,
        blend_controls=blends,
        write_masks=tuple((r[8] >> (4 * rt)) & 0xF
                          for rt in range(4)),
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
        alpha_func=COMPARE_FUNCS[r[15] & 7],
        alpha_ref=f32(r[27]),
        cull_front=bool(r[23] & 1), cull_back=bool(r[23] & 2),
        front_face_cw=bool(r[23] & 4),
        vte_cntl=vte, viewport_scale=scale,
        viewport_offset=tuple(offset), window_offset=win_off,
        scissor_tl=sc_tl, scissor_br=sc_br)


def state_snapshot_from_regs(regs):
    """Build the 31-dword snapshot from a register file mapping /
    sequence (same order hle.c emits)."""
    idx = [REG_RB_SURFACE_INFO, *REG_RB_COLOR_INFO_REGS,
           REG_RB_DEPTH_INFO, REG_RB_DEPTHCONTROL,
           REG_RB_BLENDCONTROL0, REG_RB_COLOR_MASK,
           REG_RB_BLEND_RED, REG_RB_BLEND_RED + 1,
           REG_RB_BLEND_RED + 2, REG_RB_BLEND_RED + 3,
           REG_RB_STENCILREFMASK, REG_RB_MODE_CONTROL,
           REG_RB_COLORCONTROL, REG_PA_CL_VTE_CNTL,
           *[REG_PA_CL_VPORT_XSCALE + i for i in range(6)],
           REG_PA_SU_SC_MODE_CNTL, REG_PA_SC_WINDOW_OFFSET,
           REG_PA_SC_WINDOW_SCISSOR_TL,
           REG_PA_SC_WINDOW_SCISSOR_BR, REG_RB_ALPHA_REF,
           *REG_RB_BLENDCONTROL_REGS[1:]]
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


def blend_pixel(state, src, dst, rt=0):
    """Software model of one RT blend (float RGBA in/out, no
    format clamp — the host attachment clamps). Write mask and
    depth-only mode are applied; min/max ignore factors on real
    hardware paths in some drivers, here factors apply first
    (documented model, matches D3D/Metal equation shape)."""
    if state.depth_only:
        return tuple(dst)
    blend = state.blend_controls[rt]
    sf = _factor_value(blend.src, src, dst,
                       state.blend_factor, False)
    df = _factor_value(blend.dst, src, dst,
                       state.blend_factor, False)
    saf = _factor_value(blend.src_alpha, src, dst,
                        state.blend_factor, True)
    daf = _factor_value(blend.dst_alpha, src, dst,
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
        if not (state.write_masks[rt] >> c) & 1:
            out.append(dst[c])
        elif c < 3:
            out.append(combine(blend.op,
                               src[c] * sf[c], dst[c] * df[c]))
        else:
            out.append(combine(blend.op_alpha,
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
UNIFORM_BYTES = (256 + 2 + 8 + 48 + 1) * 16  # XenosUniforms in MSL


def pack_uniforms(const_regs, fetch_regs, pixel,
                  alpha_ref=0.0, alpha_func=7, alpha_enable=False):
    """Pack one stage's XenosUniforms buffer (little-endian bytes):
    c[256] vec4 from the VS (pixel=False) or PS ALU window,
    bools[2] uint4, loops[8] uint4, fetch[48] uint4, then
    alpha_ref/alpha_func/alpha_enable/pad. Mirrors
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
                       *[w & 0xFFFFFFFF for w in words]) + struct.pack(
        "<fIII", alpha_ref, alpha_func & 7,
        1 if alpha_enable else 0, 0)
