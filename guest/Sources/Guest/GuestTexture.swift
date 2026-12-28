import Foundation

/// Texture upload from fetch constants + tiled untile.
///
/// Swift mirror of the tested Python model (x360/fetch.py):
/// fetch-constant decode (32 groups x 6 dwords at register window
/// 0x4800, snapshot handed to the draw hook), XGAddress2DTiledOffset
/// untile, linear/tiled decode to RGBA8 incl. DXT1/3/5/DXN/DXT5A,
/// and a content-hash upload cache (guest writes / resolve
/// destinations reused as textures change the hash and re-upload).
///
/// Authored mip chains (incl. packed mip tails), 1D and cube
/// faces decode here. Honest scope: 3D/stacked, absent base
/// (mipMin > 0) and unknown formats return nil and are counted
/// by the caller as unsupported (placeholder bound), never faked.
/// Swizzle/exp-adjust stay in the MSL tfetch path, not here.
/// Sampler fields (clamp/filters/aniso/lod/border) decode here;
/// MetalGuestView builds a per-slot MTLSamplerState from them
/// (mirror of fetch.py sampler_state; halfway/mirror-border
/// clamp + lod bias have no Metal sampler equivalent and are
/// counted approximations there).
enum GuestTexture {
    struct Fetch {
        var type: UInt32
        var pitchTexels: Int
        var tiled: Bool
        var format: UInt32
        var endian: UInt32
        var stacked: Bool
        var baseAddress: UInt32
        var width: Int
        var height: Int
        var swizzle: UInt32
        var dimension: UInt32
        var packedMips: Bool
        var mipAddress: UInt32
        var mipMin: UInt32
        var mipMax: UInt32
        var clampModes: [UInt32]  // x/y/z, 0-7
        var magFilter: UInt32
        var minFilter: UInt32
        var mipFilter: UInt32
        var aniso: UInt32
        var lodBias: Int          // 32nds
        var borderColor: UInt32
        var valid: Bool { type == 2 && width > 0 && height > 0 }
    }

    static func decodeFetch(_ d: [UInt32]) -> Fetch? {
        guard d.count >= 6 else { return nil }
        let dimension = (d[5] >> 9) & 3
        let width: Int
        let height: Int
        switch dimension {
        case 0:
            width = Int(d[2] & 0xFFFFFF) + 1; height = 1
        case 2:
            width = Int(d[2] & 0x7FF) + 1
            height = Int((d[2] >> 11) & 0x7FF) + 1
        default:
            width = Int(d[2] & 0x1FFF) + 1
            height = Int((d[2] >> 13) & 0x1FFF) + 1
        }
        return Fetch(
            type: d[0] & 3,
            pitchTexels: Int(((d[0] >> 22) & 0x1FF) << 5),
            tiled: d[0] >> 31 != 0,
            format: d[1] & 0x3F,
            endian: (d[1] >> 6) & 3,
            stacked: (d[1] >> 10) & 1 != 0,
            baseAddress: d[1] & 0xFFFFF000,
            width: width, height: height,
            swizzle: (d[3] >> 1) & 0xFFF,
            dimension: dimension,
            packedMips: (d[5] >> 11) & 1 != 0,
            mipAddress: d[5] & 0xFFFFF000,
            mipMin: (d[4] >> 2) & 0xF,
            mipMax: (d[4] >> 6) & 0xF,
            clampModes: (0..<3).map {
                (d[0] >> UInt32(10 + 3 * $0)) & 7
            },
            magFilter: (d[3] >> 19) & 3,
            minFilter: (d[3] >> 21) & 3,
            mipFilter: (d[3] >> 23) & 3,
            aniso: (d[3] >> 25) & 7,
            lodBias: {
                let v = Int((d[4] >> 12) & 0x3FF)
                return v & 0x200 != 0 ? v - 0x400 : v
            }(),
            borderColor: d[5] & 3)
    }

    /// XGAddress2DTiledOffset element index; pitch in elements,
    /// multiple of 32; logBpp = log2(element bytes).
    static func tiledOffset(x: Int, y: Int, pitch: Int,
                            logBpp: Int) -> Int {
        let macro = ((x >> 5) + (y >> 5) * (pitch >> 5))
            << (logBpp + 7)
        let micro = ((x & 7) + ((y & 6) << 2)) << logBpp
        let offset = macro + ((micro & ~15) << 1) + (micro & 15)
            + ((y & 8) << (3 + logBpp)) + ((y & 1) << 4)
        return (((offset & ~511) << 3) + ((offset & 448) << 2)
            + (offset & 63) + ((y & 16) << 7)
            + (((((y & 8) >> 2) + (x >> 3)) & 3) << 6)) >> logBpp
    }

    // format -> (blockW, blockH, blockBytes); mirrors fetch.py
    static let formats: [UInt32: (Int, Int, Int)] = [
        2: (1, 1, 1), 8: (1, 1, 1), 9: (1, 1, 1),
        3: (1, 1, 2), 4: (1, 1, 2), 15: (1, 1, 2), 10: (1, 1, 2),
        6: (1, 1, 4), 14: (1, 1, 4), 50: (1, 1, 4), 7: (1, 1, 4),
        18: (4, 4, 8), 51: (4, 4, 8), 59: (4, 4, 8),
        19: (4, 4, 16), 52: (4, 4, 16), 20: (4, 4, 16),
        53: (4, 4, 16), 49: (4, 4, 16),
    ]

    struct LevelLayout {
        var level: Int
        var face: Int
        var width: Int
        var height: Int
        var address: UInt32
        var pitchTexels: Int
        var offsetXBlocks: Int
        var offsetYBlocks: Int
        var arrayStride: Int
    }

    private static func align(_ v: Int, _ a: Int) -> Int {
        (v + a - 1) & ~(a - 1)
    }
    private static func log2Ceil(_ v: Int) -> Int {
        v > 1 ? Int.bitWidth - (v - 1).leadingZeroBitCount : 0
    }
    static func packedMipLevel(width: Int, height: Int) -> Int {
        let log2Size = min(log2Ceil(width), log2Ceil(height))
        return log2Size > 4 ? log2Size - 4 : 0
    }
    static func effectiveMipMax(_ f: Fetch) -> Int {
        let sizeMax = max(f.width, f.height).bitWidth
            - max(f.width, f.height).leadingZeroBitCount - 1
        let packed0 = f.packedMips
            && packedMipLevel(width: f.width, height: f.height) == 0
        if f.mipAddress == 0 && !packed0 { return 0 }
        return max(min(Int(f.mipMax), sizeMax),
                   min(Int(f.mipMin), sizeMax))
    }
    private static func packedOffset(_ f: Fetch, level: Int)
        -> (Int, Int)? {
        guard f.packedMips, let (bw, bh, _) = formats[f.format]
        else { return nil }
        let log2W = log2Ceil(f.width), log2H = log2Ceil(f.height)
        let log2Size = min(log2W, log2H)
        if log2Size > 4 + level { return nil }
        let base = log2Size > 4 ? log2Size - 4 : 0
        let packed = level - base
        let x: Int, y: Int
        if packed < 3 {
            if log2W > log2H { x = 0; y = 16 >> packed }
            else { x = 16 >> packed; y = 0 }
        } else if log2W > log2H {
            x = (1 << (log2W - base)) >> (packed - 2); y = 0
        } else {
            x = 0; y = (1 << (log2H - base)) >> (packed - 2)
        }
        return (x / bw, y / bh)
    }
    private static func levelStride(_ f: Fetch, level: Int,
                                    isBase: Bool)
        -> (rowBytes: Int, stride: Int)? {
        guard let (bw, bh, bb) = formats[f.format] else { return nil }
        let pitchUnaligned = isBase
            ? (f.pitchTexels > 0 ? f.pitchTexels : f.width)
            : max((1 << log2Ceil(f.width)) >> level, 1)
        let heightUnaligned = isBase ? f.height
            : max((1 << log2Ceil(f.height)) >> level, 1)
        let rowBlocks = align(align(pitchUnaligned, bw) / bw, 32)
        var rowBytes = rowBlocks * bb
        if !f.tiled && !isBase { rowBytes = align(rowBytes, 256) }
        let zRows = f.dimension == 0 ? 1
            : align(align(heightUnaligned, bh) / bh, 32)
        return (rowBytes, align(rowBytes * zRows, 4096))
    }

    /// Mirror of fetch.py texture_level_layout.
    static func levelLayout(_ f: Fetch, level: Int, face: Int = 0)
        -> LevelLayout? {
        guard f.valid, [0, 1, 3].contains(f.dimension), !f.stacked,
              f.mipMin == 0, formats[f.format] != nil else { return nil }
        let faces = f.dimension == 3 ? 6 : 1
        guard face >= 0, face < faces, level >= 0,
              level <= effectiveMipMax(f),
              let (_, _, bb) = formats[f.format] else { return nil }
        let offset = packedOffset(f, level: level) ?? (0, 0)
        if level == 0 {
            guard let (_, stride) = levelStride(f, level: 0,
                                                isBase: true)
            else { return nil }
            return LevelLayout(
                level: 0, face: face, width: f.width,
                height: f.height,
                address: f.baseAddress &+ UInt32(face * stride),
                pitchTexels: f.pitchTexels > 0 ? f.pitchTexels
                    : f.width,
                offsetXBlocks: offset.0, offsetYBlocks: offset.1,
                arrayStride: stride)
        }
        let packedLevel = f.packedMips
            ? packedMipLevel(width: f.width, height: f.height) : nil
        let stored = packedLevel.map { min(level, $0) } ?? level
        guard let (rowBytes, stride) = levelStride(f, level: stored,
                                                   isBase: false)
        else { return nil }
        var regionOffset = 0
        if stored > 1 {
            for l in 1..<stored {
                guard let (_, s) = levelStride(f, level: l,
                                               isBase: false)
                else { return nil }
                regionOffset += s * faces
            }
        }
        let bw = formats[f.format]!.0
        return LevelLayout(
            level: level, face: face,
            width: max(f.width >> level, 1),
            height: max(f.height >> level, 1),
            address: f.mipAddress &+ UInt32(regionOffset
                                            + face * stride),
            pitchTexels: rowBytes / bb * bw,
            offsetXBlocks: offset.0, offsetYBlocks: offset.1,
            arrayStride: stride)
    }

    private static func levelExtent(_ f: Fetch,
                                    _ layout: LevelLayout) -> Int? {
        guard let (bw, bh, bb) = formats[f.format] else { return nil }
        let blocksX = (layout.pitchTexels + bw - 1) / bw
        let rows = (layout.height + bh - 1) / bh
        if !f.tiled {
            return ((rows - 1 + layout.offsetYBlocks) * blocksX
                    + blocksX - 1 + layout.offsetXBlocks + 1) * bb
        }
        guard [1, 2, 4, 8, 16].contains(bb) else { return nil }
        let elemPitch = max(32, (blocksX + 31) & ~31)
        let logBpp = bb.trailingZeroBitCount
        var last = 0
        for by in 0..<rows {
            for bx in 0..<blocksX {
                last = max(last, tiledOffset(
                    x: bx + layout.offsetXBlocks,
                    y: by + layout.offsetYBlocks,
                    pitch: elemPitch, logBpp: logBpp))
            }
        }
        return (last + 1) * bb
    }

    static func sourceRanges(_ f: Fetch)
        -> [(address: UInt32, size: Int)]? {
        let faces = f.dimension == 3 ? 6 : 1
        var ranges: [(UInt32, Int)] = []
        for face in 0..<faces {
            for level in 0...effectiveMipMax(f) {
                guard let layout = levelLayout(f, level: level,
                                               face: face),
                      let size = levelExtent(f, layout)
                else { return nil }
                ranges.append((layout.address, size))
            }
        }
        return ranges
    }

    static func sourceSize(_ f: Fetch) -> Int? {
        sourceRanges(f)?.reduce(0) { $0 + $1.size }
    }

    static func sourceHash(base: UnsafeMutablePointer<UInt8>,
                           fetch f: Fetch) -> UInt32? {
        guard let ranges = sourceRanges(f) else { return nil }
        var total = 0
        var h: UInt32 = 2166136261
        for range in ranges {
            total += range.size
            guard total <= 256 * 1024 * 1024 else { return nil }
            let src = base.advanced(by: Int(range.address))
            for i in 0..<range.size {
                h = (h ^ UInt32(src[i])) &* 16777619
            }
        }
        return h
    }

    private static func swapDword(_ v: UInt32, _ endian: UInt32)
        -> UInt32 {
        switch endian {
        case 1:
            return ((v >> 8) & 0x00FF00FF) | ((v << 8) & 0xFF00FF00)
        case 2:
            return v.byteSwapped
        case 3:
            return (v >> 16) | (v << 16)
        default:
            return v
        }
    }

    private static func expand(_ v: Int, _ bits: Int) -> UInt8 {
        UInt8((v * 255) / ((1 << bits) - 1))
    }

    private static func dxtColor(_ block: [UInt8], alphaMode: Int)
        -> [(UInt8, UInt8, UInt8, UInt8)] {
        let c0 = Int(block[0]) | Int(block[1]) << 8
        let c1 = Int(block[2]) | Int(block[3]) << 8
        var bits: UInt32 = 0
        for i in 0..<4 { bits |= UInt32(block[4 + i]) << (8 * i) }
        func rgb(_ c: Int) -> (Int, Int, Int) {
            (Int(expand((c >> 11) & 31, 5)),
             Int(expand((c >> 5) & 63, 6)),
             Int(expand(c & 31, 5)))
        }
        let a = rgb(c0)
        let b = rgb(c1)
        var cols: [(Int, Int, Int)] = []
        var alphas: [UInt8] = []
        if c0 > c1 || alphaMode != 1 {
            cols = [a, b,
                    ((2 * a.0 + b.0) / 3, (2 * a.1 + b.1) / 3,
                     (2 * a.2 + b.2) / 3),
                    ((a.0 + 2 * b.0) / 3, (a.1 + 2 * b.1) / 3,
                     (a.2 + 2 * b.2) / 3)]
            alphas = [255, 255, 255, 255]
        } else {
            cols = [a, b,
                    ((a.0 + b.0) / 2, (a.1 + b.1) / 2,
                     (a.2 + b.2) / 2),
                    (0, 0, 0)]
            alphas = [255, 255, 255, 0]
        }
        return (0..<16).map { i in
            let idx = Int((bits >> (2 * i)) & 3)
            let c = cols[idx]
            return (UInt8(c.0), UInt8(c.1), UInt8(c.2), alphas[idx])
        }
    }

    private static func dxt5Alpha(_ block: [UInt8]) -> [UInt8] {
        let a0 = Int(block[0])
        let a1 = Int(block[1])
        var bits: UInt64 = 0
        for i in 0..<6 { bits |= UInt64(block[2 + i]) << (8 * i) }
        var table: [Int] = []
        if a0 > a1 {
            table = [a0, a1] + (1...6).map {
                ((7 - $0) * a0 + $0 * a1) / 7
            }
        } else {
            table = [a0, a1] + (1...4).map {
                ((5 - $0) * a0 + $0 * a1) / 5
            } + [0, 255]
        }
        return (0..<16).map {
            UInt8(table[Int((bits >> (3 * $0)) & 7)])
        }
    }

    /// Decode one mip level / cube face to RGBA8. nil =
    /// unsupported (counted by caller). Guest memory is read via
    /// base + layout address (identity physical model, hle.c).
    static func decodeLevelRGBA8(base: UnsafeMutablePointer<UInt8>,
                                 fetch f: Fetch, level: Int = 0,
                                 face: Int = 0)
        -> (width: Int, height: Int, rgba: [UInt8])? {
        guard let layout = levelLayout(f, level: level, face: face),
              let size = levelExtent(f, layout),
              let (bw, bh, bb) = formats[f.format],
              size <= 256 * 1024 * 1024,
              layout.width * layout.height <= 64 * 1024 * 1024
        else { return nil }
        let src = base.advanced(by: Int(layout.address))
        var raw = [UInt8](repeating: 0, count: size)
        for i in 0..<size { raw[i] = src[i] }
        if f.endian != 0 {
            var i = 0
            while i + 4 <= size {
                var v: UInt32 = 0
                for k in 0..<4 { v |= UInt32(raw[i + k]) << (8 * k) }
                v = swapDword(v, f.endian)
                for k in 0..<4 {
                    raw[i + k] = UInt8((v >> (8 * k)) & 0xFF)
                }
                i += 4
            }
        }
        let blocksX = (layout.pitchTexels + bw - 1) / bw
        let rows = (layout.height + bh - 1) / bh
        let elemPitch = max(32, (blocksX + 31) & ~31)
        let logBpp = bb.trailingZeroBitCount
        var out = [UInt8](repeating: 0,
                          count: layout.width * layout.height * 4)
        for by in 0..<rows {
            for bx in 0..<blocksX {
                let elem = f.tiled
                    ? tiledOffset(x: bx + layout.offsetXBlocks,
                                  y: by + layout.offsetYBlocks,
                                  pitch: elemPitch, logBpp: logBpp)
                    : (by + layout.offsetYBlocks) * blocksX
                        + bx + layout.offsetXBlocks
                let block = Array(raw[(elem * bb)..<((elem + 1) * bb)])
                if bw == 4 {
                    var px: [(UInt8, UInt8, UInt8, UInt8)]
                    switch f.format {
                    case 18, 51:
                        px = dxtColor(block, alphaMode: 1)
                    case 19, 52:
                        px = dxtColor(Array(block[8..<16]),
                                      alphaMode: 3)
                        for i in 0..<16 {
                            let nib = (block[i / 2] >> (4 * (i % 2)))
                                & 15
                            px[i].3 = expand(Int(nib), 4)
                        }
                    case 20, 53:
                        px = dxtColor(Array(block[8..<16]),
                                      alphaMode: 5)
                        let al = dxt5Alpha(Array(block[0..<8]))
                        for i in 0..<16 { px[i].3 = al[i] }
                    case 59:
                        px = dxt5Alpha(block).map { ($0, $0, $0, 255) }
                    case 49:
                        let r = dxt5Alpha(Array(block[0..<8]))
                        let g = dxt5Alpha(Array(block[8..<16]))
                        px = (0..<16).map { (r[$0], g[$0], 0, 255) }
                    default:
                        return nil
                    }
                    for i in 0..<16 {
                        let x = bx * 4 + i % 4
                        let y = by * 4 + i / 4
                        if x < layout.width && y < layout.height {
                            let o = (y * layout.width + x) * 4
                            out[o] = px[i].0; out[o + 1] = px[i].1
                            out[o + 2] = px[i].2; out[o + 3] = px[i].3
                        }
                    }
                } else {
                    let x = bx
                    let y = by
                    if x >= layout.width { continue }
                    let o = (y * layout.width + x) * 4
                    switch f.format {
                    case 6, 14, 50:
                        out[o] = block[0]; out[o + 1] = block[1]
                        out[o + 2] = block[2]; out[o + 3] = block[3]
                    case 10:
                        out[o] = block[0]; out[o + 1] = block[1]
                        out[o + 3] = 255
                    case 2, 8, 9:
                        out[o] = block[0]; out[o + 1] = block[0]
                        out[o + 2] = block[0]; out[o + 3] = 255
                    case 4:
                        let v = Int(block[0]) | Int(block[1]) << 8
                        out[o] = expand((v >> 11) & 31, 5)
                        out[o + 1] = expand((v >> 5) & 63, 6)
                        out[o + 2] = expand(v & 31, 5)
                        out[o + 3] = 255
                    case 15:
                        let v = Int(block[0]) | Int(block[1]) << 8
                        for c in 0..<4 {
                            out[o + c] = expand(
                                (v >> (12 - 4 * c)) & 15, 4)
                        }
                    case 3:
                        let v = Int(block[0]) | Int(block[1]) << 8
                        out[o] = expand((v >> 10) & 31, 5)
                        out[o + 1] = expand((v >> 5) & 31, 5)
                        out[o + 2] = expand(v & 31, 5)
                        out[o + 3] = (v >> 15) & 1 != 0 ? 255 : 0
                    case 7:
                        var v: UInt32 = 0
                        for k in 0..<4 {
                            v |= UInt32(block[k]) << (8 * k)
                        }
                        out[o] = UInt8((v & 0x3FF) * 255 / 1023)
                        out[o + 1] = UInt8(
                            ((v >> 10) & 0x3FF) * 255 / 1023)
                        out[o + 2] = UInt8(
                            ((v >> 20) & 0x3FF) * 255 / 1023)
                        out[o + 3] = UInt8((v >> 30) * 255 / 3)
                    default:
                        return nil
                    }
                }
            }
        }
        return (layout.width, layout.height, out)
    }

    static func decodeRGBA8(base: UnsafeMutablePointer<UInt8>,
                            fetch f: Fetch)
        -> (width: Int, height: Int, rgba: [UInt8])? {
        decodeLevelRGBA8(base: base, fetch: f, level: 0, face: 0)
    }

    /// [[level images] per face]; nil if any level unsupported.
    static func decodeAllLevels(base: UnsafeMutablePointer<UInt8>,
                                fetch f: Fetch)
        -> [[(width: Int, height: Int, rgba: [UInt8])]]? {
        let faces = f.dimension == 3 ? 6 : 1
        var out: [[(width: Int, height: Int, rgba: [UInt8])]] = []
        for face in 0..<faces {
            var levels: [(width: Int, height: Int, rgba: [UInt8])] = []
            for level in 0...effectiveMipMax(f) {
                guard let img = decodeLevelRGBA8(base: base, fetch: f,
                                                 level: level,
                                                 face: face)
                else { return nil }
                levels.append(img)
            }
            out.append(levels)
        }
        return out
    }

    /// Untile a tiled 8_8_8_8 frontbuffer/resolve destination into
    /// RGBA8 (red low in guest memory). Used for present.
    static func untile8888(base: UnsafeMutablePointer<UInt8>,
                           address: UInt32, width: Int,
                           height: Int) -> [UInt8]? {
        guard width > 0, height > 0,
              width * height <= 64 * 1024 * 1024 else { return nil }
        let pitch = max(32, (width + 31) & ~31)
        var out = [UInt8](repeating: 0, count: width * height * 4)
        let src = base.advanced(by: Int(address))
        for y in 0..<height {
            for x in 0..<width {
                let off = tiledOffset(x: x, y: y, pitch: pitch,
                                      logBpp: 2) * 4
                let o = (y * width + x) * 4
                out[o] = src[off]; out[o + 1] = src[off + 1]
                out[o + 2] = src[off + 2]; out[o + 3] = src[off + 3]
            }
        }
        return out
    }

    /// Write RGBA8 into a tiled 8_8_8_8 guest destination (resolve
    /// execution; mirror of fetch.py software_resolve dest write).
    static func tile8888(base: UnsafeMutablePointer<UInt8>,
                         address: UInt32, width: Int, height: Int,
                         rgba: [UInt8]) -> Bool {
        guard width > 0, height > 0,
              rgba.count >= width * height * 4 else { return false }
        let pitch = max(32, (width + 31) & ~31)
        let dst = base.advanced(by: Int(address))
        for y in 0..<height {
            for x in 0..<width {
                let off = tiledOffset(x: x, y: y, pitch: pitch,
                                      logBpp: 2) * 4
                let o = (y * width + x) * 4
                dst[off] = rgba[o]; dst[off + 1] = rgba[o + 1]
                dst[off + 2] = rgba[o + 2]; dst[off + 3] = rgba[o + 3]
            }
        }
        return true
    }
}
