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
            // Per-chunk pool: a >100 MiB xex must not let each
            // chunk's autoreleased read/write temporaries pile up
            // for the whole loop (jetsam). Counters/hasher are
            // updated outside the pool from the returned values.
            let step = try autoreleasepool {
                () throws -> (count: Int, hasher: SHA256) in
                let chunk = try handle.read(
                    upToCount: min(1024 * 1024, remaining)) ?? Data()
                if chunk.isEmpty { return (0, hasher) }
                var updatedHasher = hasher
                updatedHasher.update(data: chunk)
                try outHandle.write(contentsOf: chunk)
                return (chunk.count, updatedHasher)
            }
            if step.count == 0 { break }
            hasher = step.hasher
            written += step.count
            remaining -= step.count
        }
        return (files.count, written, hasher.finalize().map { String(format: "%02x", $0) }.joined())
    }
}

extension DumpExtractor {
    struct ExtractAllResult {
        let files: Int
        let bytes: Int64
        let skipped: Int
        let xexBytes: Int64
        let sha256: String
    }

    private static func partitionBase(handle: FileHandle) -> UInt64? {
        for candidate in partitions {
            try? handle.seek(toOffset: candidate + 0x10000)
            let data = (try? handle.read(upToCount: magic.count)) ?? nil
            if data.map({ Array($0) }) == magic { return candidate }
        }
        return nil
    }

    /// Split an XDVDFS path into safe components, or nil when the
    /// path could escape the destination (absolute, empty, "." or
    /// ".." components, backslashes, NUL). Xbox names never contain
    /// these; a hostile/corrupt image must not write outside
    /// Documents/extracted/game.
    private static func sanitizedComponents(_ path: String) -> [String]? {
        if path.contains("\\") { return nil }
        if path.unicodeScalars.contains(where: { $0.value == 0 }) {
            return nil
        }
        let parts = path.split(separator: "/",
                               omittingEmptySubsequences: false)
        if parts.isEmpty { return nil }
        for part in parts where part.isEmpty || part == "." || part == ".." {
            return nil
        }
        return parts.map { String($0) }
    }

    /// Total bytes of regular files under a directory (0 when it
    /// does not exist). Manual walk, same reason as ZipWriter:
    /// FileManager.enumerator does not descend into packages.
    private static func directoryBytes(_ url: URL) -> Int64 {
        let fm = FileManager.default
        var total: Int64 = 0
        func walk(_ dir: URL) {
            let children = (try? fm.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: [
                    .isRegularFileKey, .isDirectoryKey, .fileSizeKey,
                ],
                options: [])) ?? []
            for child in children {
                let values = try? child.resourceValues(
                    forKeys: [.isRegularFileKey, .isDirectoryKey,
                              .fileSizeKey])
                if values?.isDirectory == true {
                    walk(child)
                } else if values?.isRegularFile == true {
                    total += Int64(values?.fileSize ?? 0)
                }
            }
        }
        walk(url)
        return total
    }

    /// Extract EVERY file in the image to
    /// Documents/extracted/game/<path> (the guest maps game:\ onto
    /// the packaged GameData/, so the on-disc layout must survive
    /// verbatim), plus the extracted/default.xex copy + sha256 the
    /// existing pipeline expects. Streams in 1 MiB chunks.
    ///
    /// Stale extracted/game is cleared first. Case-insensitive
    /// duplicate paths (APFS would merge/clobber them) and unsafe
    /// paths are skipped and counted, never silently overwritten.
    /// Fails loudly on a truncated file or when free space cannot
    /// hold the extraction — a partial game tree must never look
    /// like a successful extract.
    ///
    /// progress(filesDone, filesTotal, bytesDone, bytesTotal) is
    /// called on the caller's thread, throttled to every ~50 files
    /// or ~256 MiB, plus start and finish.
    static func extractAll(
        url: URL,
        progress: @escaping (Int, Int, Int64, Int64) -> Void
            = { _, _, _, _ in }
    ) throws -> ExtractAllResult {
        let fm = FileManager.default
        let all = try entries(url: url)

        // Plan first: validate default.xex, totals and duplicates
        // before touching the disk, so a bad image destroys nothing.
        var seenFiles = Set<String>()
        var seenDirs = Set<String>()
        var blockedPrefixes: [String] = []
        var dirPlan: [[String]] = []
        var filePlan: [(entry: Entry, components: [String])] = []
        var skipped = 0
        func ancestorIsFile(_ key: String) -> Bool {
            var prefix = ""
            for part in key.split(separator: "/").dropLast() {
                prefix += (prefix.isEmpty ? "" : "/") + part
                if seenFiles.contains(prefix) { return true }
            }
            return false
        }
        for entry in all {
            guard let components = sanitizedComponents(entry.path) else {
                if !entry.isDir { skipped += 1 }
                continue
            }
            let key = components.joined(separator: "/").lowercased()
            if entry.isDir {
                if seenFiles.contains(key) || ancestorIsFile(key)
                    || blockedPrefixes.contains(
                        where: { key.hasPrefix($0) }) {
                    // A file already owns this path; everything
                    // under it is unreachable on a real filesystem.
                    blockedPrefixes.append(key + "/")
                } else if !seenDirs.contains(key) {
                    seenDirs.insert(key)
                    dirPlan.append(components)
                }
                continue
            }
            if seenFiles.contains(key) || seenDirs.contains(key)
                || ancestorIsFile(key)
                || blockedPrefixes.contains(
                    where: { key.hasPrefix($0) }) {
                skipped += 1
                continue
            }
            seenFiles.insert(key)
            filePlan.append((entry, components))
        }
        guard let xex = filePlan.first(where: {
            $0.components.count == 1
                && $0.components[0].lowercased() == "default.xex"
        }) else {
            throw NSError(domain: "AppleX360", code: 2,
                          userInfo: [NSLocalizedDescriptionKey:
                              "default.xex not found in image"])
        }
        let filesTotal = filePlan.count
        let bytesTotal = filePlan.reduce(Int64(0)) {
            $0 + Int64($1.entry.size)
        }
        let xexBytes = Int64(xex.entry.size)

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let base = partitionBase(handle: handle) else {
            throw NSError(domain: "AppleX360", code: 1,
                          userInfo: [NSLocalizedDescriptionKey:
                              "no XDVDFS partition found"])
        }

        let docs = fm.urls(for: .documentDirectory,
                           in: .userDomainMask)[0]
        let extractedDir = docs.appendingPathComponent("extracted")
        let gameDir = extractedDir.appendingPathComponent("game")
        let xexDest = extractedDir.appendingPathComponent("default.xex")

        // Free-space preflight. The stale extraction is about to be
        // cleared, so its bytes count as available; check BEFORE
        // clearing so a too-full device keeps the old extraction.
        // Needed = game tree + the extra default.xex copy. (The
        // packaged IPA later needs roughly another game-tree worth
        // of space; packaging fails loudly if it is not there.)
        let needed = bytesTotal + xexBytes
        var free: Int64?
        if let values = try? docs.resourceValues(
            forKeys: [.volumeAvailableCapacityForImportantUsageKey]) {
            free = values.volumeAvailableCapacityForImportantUsage
        }
        if free == nil {
            let attrs = try? fm.attributesOfFileSystem(
                forPath: docs.path)
            free = (attrs?[.systemFreeSize] as? NSNumber)?.int64Value
        }
        if let free {
            let stale = directoryBytes(gameDir)
                + (((try? fm.attributesOfItem(atPath: xexDest.path))?[.size]
                    as? NSNumber)?.int64Value ?? 0)
            guard free + stale >= needed else {
                throw NSError(domain: "AppleX360", code: 3,
                              userInfo: [NSLocalizedDescriptionKey:
                                  "not enough free space to extract "
                                  + "game data: need \(needed) bytes, "
                                  + "have \(free + stale) bytes "
                                  + "(incl. stale extraction)"])
            }
        }

        // Clear stale game tree, recreate it and every directory
        // (empty dirs included — the game may expect them).
        try fm.createDirectory(at: extractedDir,
                               withIntermediateDirectories: true)
        try? fm.removeItem(at: gameDir)
        try fm.createDirectory(at: gameDir,
                               withIntermediateDirectories: true)
        for components in dirPlan {
            var dir = gameDir
            for component in components {
                dir.appendPathComponent(component)
            }
            try fm.createDirectory(at: dir,
                                   withIntermediateDirectories: true)
        }

        var filesDone = 0
        var bytesDone: Int64 = 0
        var lastReportedBytes: Int64 = 0
        var hasher = SHA256()
        progress(0, filesTotal, 0, bytesTotal)
        for item in filePlan {
            var dest = gameDir
            for component in item.components {
                dest.appendPathComponent(component)
            }
            // Belt and braces on top of sanitizedComponents.
            guard dest.path.hasPrefix(gameDir.path + "/") else {
                skipped += 1
                continue
            }
            try fm.createDirectory(
                at: dest.deletingLastPathComponent(),
                withIntermediateDirectories: true)
            let isXex = item.components.count == 1
                && item.components[0].lowercased() == "default.xex"
            fm.createFile(atPath: dest.path, contents: nil)
            let outHandle = try FileHandle(forWritingTo: dest)
            // default.xex is tee'd to extracted/default.xex and
            // hashed in the same pass — no re-read of the image.
            var xexHandle: FileHandle?
            if isXex {
                fm.createFile(atPath: xexDest.path, contents: nil)
                xexHandle = try FileHandle(forWritingTo: xexDest)
            }
            try handle.seek(
                toOffset: base + UInt64(item.entry.sector) * sectorSize)
            var remaining = Int64(item.entry.size)
            var written: Int64 = 0
            while remaining > 0 {
                // Per-chunk pool: this loop streams the whole
                // multi-GB image, so each chunk's autoreleased
                // read/write temporaries must drain per MiB, not
                // accumulate until extractAll returns (jetsam).
                // Counters/hasher/progress stay outside the pool,
                // updated from the returned values; a 0 count is
                // the truncated-image case handled below exactly
                // as before (close both handles, then throw).
                let step = try autoreleasepool {
                    () throws -> (count: Int, hasher: SHA256) in
                    let chunk = try handle.read(
                        upToCount: Int(
                            min(Int64(1024 * 1024), remaining)))
                        ?? Data()
                    if chunk.isEmpty { return (0, hasher) }
                    try outHandle.write(contentsOf: chunk)
                    var updatedHasher = hasher
                    if let xexHandle {
                        try xexHandle.write(contentsOf: chunk)
                        updatedHasher.update(data: chunk)
                    }
                    return (chunk.count, updatedHasher)
                }
                if step.count == 0 {
                    try? outHandle.close()
                    if let xexHandle { try? xexHandle.close() }
                    throw NSError(domain: "AppleX360", code: 4,
                                  userInfo: [NSLocalizedDescriptionKey:
                                      "truncated image: "
                                      + "\(item.entry.path) ended "
                                      + "\(remaining) bytes early"])
                }
                hasher = step.hasher
                written += Int64(step.count)
                bytesDone += Int64(step.count)
                remaining -= Int64(step.count)
                if bytesDone - lastReportedBytes >= 256 * 1024 * 1024 {
                    lastReportedBytes = bytesDone
                    progress(filesDone, filesTotal,
                             bytesDone, bytesTotal)
                }
            }
            try outHandle.close()
            if let xexHandle { try xexHandle.close() }
            guard written == Int64(item.entry.size) else {
                throw NSError(domain: "AppleX360", code: 4,
                              userInfo: [NSLocalizedDescriptionKey:
                                  "short write extracting "
                                  + "\(item.entry.path): \(written) of "
                                  + "\(item.entry.size) bytes"])
            }
            filesDone += 1
            if filesDone % 50 == 0 || filesDone == filesTotal
                || bytesDone - lastReportedBytes >= 256 * 1024 * 1024 {
                lastReportedBytes = bytesDone
                progress(filesDone, filesTotal, bytesDone, bytesTotal)
            }
        }
        progress(filesDone, filesTotal, bytesDone, bytesTotal)
        return ExtractAllResult(
            files: filesDone, bytes: bytesDone, skipped: skipped,
            xexBytes: xexBytes,
            sha256: hasher.finalize()
                .map { String(format: "%02x", $0) }.joined())
    }
}
