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
        return Info(moduleFlags: be32(4), headerSize: be32(8),
                    securityOffset: be32(16), optionalHeaders: headers)
    }

    static func extractedXexURL() -> URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("extracted/default.xex")
    }
}
