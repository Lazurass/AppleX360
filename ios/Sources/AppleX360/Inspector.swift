import Foundation

/// Identifies an Xbox 360 dump from small file slices — multi-GB images are
/// never loaded into memory. No keys, no decryption: identification only.
enum DumpInspector {
    struct Result {
        let kind: String
        let detail: String
    }

    private static let xdvdfsMagic = Array("MICROSOFT*XBOX*MEDIA".utf8)
    private static let xdvdfsPartitions: [UInt64] = [
        0x0, 0xFDA0000, 0xFD90000, 0x2080000, 0x18300000,
    ]

    static func inspect(url: URL) throws -> Result {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let size = try handle.seekToEnd()

        func read(at offset: UInt64, length: Int) -> [UInt8] {
            guard offset < size else { return [] }
            try? handle.seek(toOffset: offset)
            let data = (try? handle.read(upToCount: length)) ?? nil
            return data.map { Array($0) } ?? []
        }

        let head = read(at: 0, length: 4)
        if head == Array("XEX2".utf8) {
            let header = read(at: 0, length: 24)
            func be32(_ offset: Int) -> UInt32 {
                guard header.count >= offset + 4 else { return 0 }
                return header[offset..<offset + 4].reduce(0) { ($0 << 8) | UInt32($1) }
            }
            return Result(
                kind: "xex2",
                detail: "header_size=0x\(String(be32(8), radix: 16)) "
                    + "security_offset=0x\(String(be32(16), radix: 16)) "
                    + "optional_headers=\(be32(20))"
            )
        }
        for (magic, kind) in [("CON ", "god-con"), ("LIVE", "god-live"), ("PIRS", "god-pirs")]
        where head == Array(magic.utf8) {
            return Result(kind: kind, detail: "GOD container")
        }
        for partition in xdvdfsPartitions
        where read(at: partition + 0x10000, length: xdvdfsMagic.count) == xdvdfsMagic {
            return Result(
                kind: "xgd-image",
                detail: "XDVDFS partition @ 0x\(String(partition, radix: 16))"
            )
        }
        if read(at: 32769, length: 5) == Array("CD001".utf8) {
            return Result(kind: "iso9660", detail: "ISO9660 image (no XDVDFS partition found)")
        }
        return Result(kind: "unknown", detail: "not XEX2, XGD/XDVDFS, ISO9660, or GOD")
    }
}
