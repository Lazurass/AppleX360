import Foundation

/// XEX2 header analysis — first step of the decrypt stage. Parses the
/// big-endian header and optional-header table of the extracted
/// default.xex and reports what kind of unpack it needs. No keys are
/// bundled; decryption itself is not faked.
enum XexInfo {
    struct Info {
        let moduleFlags: UInt32
        let headerSize: UInt32
        let securityOffset: UInt32
        let optionalHeaders: [(id: UInt32, value: UInt32)]
        let entryPoint: UInt32
        let imageBase: UInt32
        let encryption: UInt16
        let compression: UInt16
        let titleID: UInt32
        let imageSize: UInt32
        let loadAddress: UInt32
        let pageDescriptors: UInt32
    }

    static func parse(url: URL) throws -> Info {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: 64 * 1024) ?? Data()
        let bytes = [UInt8](data)
        func be32(_ offset: Int) -> UInt32 {
            guard bytes.count >= offset + 4 else { return 0 }
            return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16
                | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
        }
        guard bytes.count >= 24, Array(bytes[0..<4]) == Array("XEX2".utf8) else {
            throw NSError(domain: "AppleX360", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "extracted file is not XEX2"])
        }
        let count = Int(be32(20))
        var headers: [(UInt32, UInt32)] = []
        for index in 0..<min(count, 256) {
            let at = 24 + index * 8
            headers.append((be32(at), be32(at + 4)))
        }
        func be16(_ offset: Int) -> UInt16 {
            guard bytes.count >= offset + 2 else { return 0 }
            return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        }
        let opt = Dictionary(headers.map { ($0.0, $0.1) }, uniquingKeysWith: { first, _ in first })
        let formatOffset = Int(opt[0x000003FF] ?? 0)
        let executionOffset = Int(opt[0x00040006] ?? 0)
        let security = Int(be32(16))
        return Info(
            moduleFlags: be32(4), headerSize: be32(8),
            securityOffset: be32(16), optionalHeaders: headers,
            entryPoint: opt[0x00010100] ?? 0,
            imageBase: opt[0x00010201] ?? 0,
            encryption: formatOffset > 0 ? be16(formatOffset + 4) : 0,
            compression: formatOffset > 0 ? be16(formatOffset + 6) : 0,
            titleID: executionOffset > 0 ? be32(executionOffset + 12) : 0,
            imageSize: be32(security + 4),
            loadAddress: be32(security + 0x110),
            pageDescriptors: be32(security + 0x180))
    }

    static func extractedXexURL() -> URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("extracted/default.xex")
    }
}
