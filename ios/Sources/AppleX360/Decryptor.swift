import Foundation
import CommonCrypto

enum Decryptor {
    enum DecryptError: Error { case badKey, aesFailed, badLayout(String) }

    static func hexBytes(_ hex: String) -> [UInt8]? {
        let clean = hex.filter { $0.isHexDigit }
        guard clean.count == 32 else { return nil }
        var out: [UInt8] = []
        var index = clean.startIndex
        while index < clean.endIndex {
            let next = clean.index(index, offsetBy: 2)
            guard let byte = UInt8(clean[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        return out
    }

    static func aesCBCDecrypt(_ data: [UInt8], key: [UInt8]) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: data.count + kCCBlockSizeAES128)
        var moved = 0
        let status = CCCrypt(
            CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES),
            CCOptions(0), key, key.count,
            [UInt8](repeating: 0, count: kCCBlockSizeAES128),
            data, data.count, &out, out.count, &moved)
        guard status == kCCSuccess else { throw DecryptError.aesFailed }
        return Array(out.prefix(moved))
    }

    /// Decrypt + basic-unpack a XEX2. Retail key is user-supplied, never bundled.
    /// Returns the unpacked PE bytes.
    static func unpack(xex: Data, retailKeyHex: String) throws -> Data {
        guard let retailKey = hexBytes(retailKeyHex) else { throw DecryptError.badKey }
        let bytes = [UInt8](xex)
        func be32(_ o: Int) -> Int {
            guard bytes.count >= o + 4 else { return 0 }
            return Int(bytes[o]) << 24 | Int(bytes[o + 1]) << 16 | Int(bytes[o + 2]) << 8 | Int(bytes[o + 3])
        }
        func be16(_ o: Int) -> Int {
            guard bytes.count >= o + 2 else { return 0 }
            return Int(bytes[o]) << 8 | Int(bytes[o + 1])
        }
        let headerSize = be32(8)
        let security = be32(16)
        let count = min(be32(20), 256)
        var formatOffset = 0
        for i in 0..<count {
            let id = be32(24 + i * 8)
            if id == 0x000003FF { formatOffset = be32(28 + i * 8) }
        }
        guard formatOffset > 0, headerSize < bytes.count else {
            throw DecryptError.badLayout("no file format info")
        }
        let encryption = be16(formatOffset + 4)
        let compression = be16(formatOffset + 6)
        guard compression == 1 else {
            throw DecryptError.badLayout("compression \(compression) not basic")
        }
        var payload = Array(bytes[headerSize...])
        if encryption == 1 {
            let keyOffset = security + 0x150
            guard bytes.count >= keyOffset + 16 else { throw DecryptError.badLayout("no session key") }
            let encryptedKey = Array(bytes[keyOffset..<(keyOffset + 16)])
            let sessionKey = try aesCBCDecrypt(encryptedKey, key: retailKey)
            let usable = payload.count - (payload.count % 16)
            payload = try aesCBCDecrypt(Array(payload.prefix(usable)), key: sessionKey)
        }
        // Basic compression: (data_size, zero_size) block table after 8-byte header.
        var result = Data()
        var cursor = 0
        let formatSize = be32(formatOffset)
        var block = formatOffset + 8
        let tableEnd = formatSize > 8 ? formatOffset + formatSize : bytes.count
        while block + 8 <= min(tableEnd, bytes.count) {
            let dataSize = be32(block)
            let zeroSize = be32(block + 4)
            block += 8
            if dataSize == 0 && zeroSize == 0 { break }
            guard cursor + dataSize <= payload.count else {
                throw DecryptError.badLayout("block overruns payload cursor=\(cursor) data=\(dataSize) payload=\(payload.count) result=\(result.count)")
            }
            result.append(contentsOf: payload[cursor..<(cursor + dataSize)])
            result.append(Data(count: zeroSize))
            cursor += dataSize
        }
        return result
    }
}
