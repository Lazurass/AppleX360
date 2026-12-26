import CryptoKit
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
        // Iterative walk: real images have thousands of entries, recursion
        // would blow the stack.
        var stack: [(data: [UInt8], offset: Int, prefix: String)] = []
        if rootSize > 0 {
            let root = read(at: base + UInt64(rootSector) * sectorSize, length: Int(rootSize))
            stack.append((root, 0, ""))
        }
        var visited = Set<String>()
        while let node = stack.popLast() {
            if out.count > 200_000 { break }
            let visitKey = "\(node.prefix)#\(node.offset)#\(node.data.count)"
            if visited.contains(visitKey) { continue }
            visited.insert(visitKey)
            let data = node.data
            let at = node.offset * 4
            guard at + 14 <= data.count else { continue }
            let left = Int(data[at]) | Int(data[at + 1]) << 8
            let right = Int(data[at + 2]) | Int(data[at + 3]) << 8
            let sector = le32(data, at + 4)
            let size = le32(data, at + 8)
            let isDir = data[at + 12] & 0x10 != 0
            let nameLen = Int(data[at + 13])
            let nameBytes = Array(data[(at + 14)..<min(at + 14 + nameLen, data.count)])
            let name = String(bytes: nameBytes, encoding: .ascii) ?? "?"
            let path = node.prefix + name
            out.append(Entry(path: path, sector: sector, size: size, isDir: isDir))
            if left != 0xFFFF { stack.append((data, left, node.prefix)) }
            if right != 0xFFFF { stack.append((data, right, node.prefix)) }
            if isDir && size > 0 && size < 64 * 1024 * 1024 {
                let sub = read(at: base + UInt64(sector) * sectorSize, length: Int(size))
                stack.append((sub, 0, path + "/"))
            }
        }
        return out
    }

    /// Extracts default.xex into Documents/extracted, returns file count
    /// of the whole image listing.
    static func extractDefaultXex(url: URL) throws -> (files: Int, bytes: Int, sha256: String) {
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
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let dir = docs.appendingPathComponent("extracted")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let dest = dir.appendingPathComponent("default.xex")
        FileManager.default.createFile(atPath: dest.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: dest)
        defer { try? outHandle.close() }
        var remaining = Int(xex.size)
        var written = 0
        var hasher = SHA256()
        while remaining > 0 {
            let chunk = try handle.read(upToCount: min(1024 * 1024, remaining)) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
            try outHandle.write(contentsOf: chunk)
            written += chunk.count
            remaining -= chunk.count
        }
        return (files.count, written, hasher.finalize().map { String(format: "%02x", $0) }.joined())
    }
}
