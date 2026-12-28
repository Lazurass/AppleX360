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
/// Honest scope: base level only — mip chains, cube/3D/stacked,
/// packed mips and unknown formats return nil and are counted by
/// the caller as unsupported (placeholder bound), never faked.
/// Swizzle/exp-adjust stay in the MSL tfetch path, not here.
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
        var mipMin: UInt32
        var mipMax: UInt32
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
            mipMin: (d[4] >> 2) & 0xF,
            mipMax: (d[4] >> 6) & 0xF)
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

    static func sourceSize(_ f: Fetch) -> Int? {
        guard f.valid, f.dimension == 1, !f.stacked, !f.packedMips,
              let (bw, bh, bb) = formats[f.format] else { return nil }
        let pitch = f.pitchTexels > 0 ? f.pitchTexels : f.width
        let blocksX = (pitch + bw - 1) / bw
        let rows = (f.height + bh - 1) / bh
        if !f.tiled { return blocksX * rows * bb }
        guard [1, 2, 4, 8, 16].contains(bb) else { return nil }
        let elemPitch = max(32, (blocksX + 31) & ~31)
        let logBpp = bb.trailingZeroBitCount
        var last = 0
        for by in 0..<rows {
            for bx in 0..<blocksX {
                last = max(last, tiledOffset(x: bx, y: by,
                                             pitch: elemPitch,
                                             logBpp: logBpp))
            }
        }
        return (last + 1) * bb
    }

    static func sourceHash(base: UnsafeMutablePointer<UInt8>,
                           fetch f: Fetch) -> UInt32? {
        guard let size = sourceSize(f), size > 0,
              size <= 256 * 1024 * 1024 else { return nil }
        var h: UInt32 = 2166136261
        let src = base.advanced(by: Int(f.baseAddress))
        for i in 0..<size {
            h = (h ^ UInt32(src[i])) &* 16777619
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

    /// Decode base level to RGBA8. nil = unsupported (counted by
    /// caller). Guest memory is read via base + baseAddress
    /// (identity physical model, same as hle.c).
    static func decodeRGBA8(base: UnsafeMutablePointer<UInt8>,
                            fetch f: Fetch)
        -> (width: Int, height: Int, rgba: [UInt8])? {
        guard let size = sourceSize(f),
              let (bw, bh, bb) = formats[f.format],
              size <= 256 * 1024 * 1024,
              f.width * f.height <= 64 * 1024 * 1024 else { return nil }
        let src = base.advanced(by: Int(f.baseAddress))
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
        let pitch = f.pitchTexels > 0 ? f.pitchTexels : f.width
        let blocksX = (pitch + bw - 1) / bw
        let rows = (f.height + bh - 1) / bh
        let elemPitch = max(32, (blocksX + 31) & ~31)
        let logBpp = bb.trailingZeroBitCount
        var out = [UInt8](repeating: 0, count: f.width * f.height * 4)
        for by in 0..<rows {
            for bx in 0..<blocksX {
                let elem = f.tiled
                    ? tiledOffset(x: bx, y: by, pitch: elemPitch,
                                  logBpp: logBpp)
                    : by * blocksX + bx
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
                        if x < f.width && y < f.height {
                            let o = (y * f.width + x) * 4
                            out[o] = px[i].0; out[o + 1] = px[i].1
                            out[o + 2] = px[i].2; out[o + 3] = px[i].3
                        }
                    }
                } else {
                    let x = bx
                    let y = by
                    if x >= f.width { continue }
                    let o = (y * f.width + x) * 4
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
        return (f.width, f.height, out)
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
