import Foundation

/// XDVDFS extractor — walks the directory tree of an XGD image and pulls
/// files out on-device. Sector size 2048; volume descriptor at
/// partition+0x10000; directory entries form a binary tree with offsets
/// in 4-byte units (0xFFFF = none), all little-endian.
enum DumpExtractor {
    struct Entry {
        let path: String
        let sector: UInt32
        let size: UInt32
        let isDir: Bool
    }

    private static let sectorSize: UInt64 = 2048
    private static let magic = Array("MICROSOFT*XBOX*MEDIA".utf8)
    private static let partitions: [UInt64] = [0x0, 0xFDA0000, 0xFD90000, 0x2080000, 0x18300000]

    static func entries(url: URL) throws -> [Entry] {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let fileSize = try handle.seekToEnd()

        func read(at offset: UInt64, length: Int) -> [UInt8] {
            guard offset < fileSize else { return [] }
            try? handle.seek(toOffset: offset)
            let data = (try? handle.read(upToCount: length)) ?? nil
            return data.map { Array($0) } ?? []
        }
        func le32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
            guard bytes.count >= offset + 4 else { return 0 }
            return UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8
                | UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
        }

        var partition: UInt64?
        for candidate in partitions
        where read(at: candidate + 0x10000, length: magic.count) == magic {
            partition = candidate
            break
        }
        guard let base = partition else {
            throw NSError(domain: "AppleX360", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "no XDVDFS partition found"])
        }
        let descriptor = read(at: base + 0x10000 + UInt64(magic.count), length: 8)
        let rootSector = le32(descriptor, 0)
        let rootSize = le32(descriptor, 4)

        var out: [Entry] = []
        func walk(data: [UInt8], offset: Int, prefix: String) {
            let at = offset * 4
            guard at + 14 <= data.count else { return }
            let left = Int(data[at]) | Int(data[at + 1]) << 8
            let right = Int(data[at + 2]) | Int(data[at + 3]) << 8
            let sector = le32(data, at + 4)
            let size = le32(data, at + 8)
            let isDir = data[at + 12] & 0x10 != 0
            let nameLen = Int(data[at + 13])
            let nameBytes = Array(data[(at + 14)..<min(at + 14 + nameLen, data.count)])
            let name = String(bytes: nameBytes, encoding: .ascii) ?? "?"
            let path = prefix + name
            out.append(Entry(path: path, sector: sector, size: size, isDir: isDir))
            if left != 0xFFFF { walk(data: data, offset: left, prefix: prefix) }
            if right != 0xFFFF { walk(data: data, offset: right, prefix: prefix) }
            if isDir && size > 0 {
                let sub = read(at: base + UInt64(sector) * sectorSize, length: Int(size))
                walk(data: sub, offset: 0, prefix: path + "/")
            }
        }
        if rootSize > 0 {
            let root = read(at: base + UInt64(rootSector) * sectorSize, length: Int(rootSize))
            walk(data: root, offset: 0, prefix: "")
        }
        return out
    }

    /// Extracts default.xex into Documents/extracted, returns file count
    /// of the whole image listing.
    static func extractDefaultXex(url: URL) throws -> (files: Int, bytes: Int) {
        let all = try entries(url: url)
        let files = all.filter { !$0.isDir }
        guard let xex = files.first(where: { $0.path.lowercased() == "default.xex" }) else {
            throw NSError(domain: "AppleX360", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "default.xex not found in image"])
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var base: UInt64 = 0
        for candidate in partitions {
            try? handle.seek(toOffset: candidate + 0x10000)
            let data = (try? handle.read(upToCount: magic.count)) ?? nil
            if data.map({ Array($0) }) == magic { base = candidate; break }
        }
        try handle.seek(toOffset: base + UInt64(xex.sector) * sectorSize)
        let data = try handle.read(upToCount: Int(xex.size)) ?? Data()
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let dir = docs.appendingPathComponent("extracted")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try data.write(to: dir.appendingPathComponent("default.xex"))
        return (files.count, data.count)
    }
}
