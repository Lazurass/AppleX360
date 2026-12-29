import Foundation

enum PeInfo {
    struct Section {
        let name: String; let virtualSize: UInt32; let virtualAddress: UInt32
        let rawSize: UInt32; let rawPointer: UInt32; let characteristics: UInt32
        var isCode: Bool { characteristics & 0x20000020 != 0 }
    }
    struct Info {
        let machine: UInt16
        let sectionCount: UInt16
        let entryRVA: UInt32
        let imageBase: UInt64
        let sections: [Section]
    }
    static func parse(url: URL) throws -> Info {
        let data = try Data(contentsOf: url)
        let b = [UInt8](data.prefix(65536))
        func le16(_ o: Int) -> UInt16 { o + 2 <= b.count ? UInt16(b[o]) | UInt16(b[o + 1]) << 8 : 0 }
        func le32(_ o: Int) -> UInt32 { o + 4 <= b.count ? UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24 : 0 }
        func le64(_ o: Int) -> UInt64 { UInt64(le32(o)) | UInt64(le32(o + 4)) << 32 }
        let pe = Int(le32(0x3C))
        let machine = le16(pe + 4)
        let count = le16(pe + 6)
        let optionalSize = Int(le16(pe + 20))
        let optional = pe + 24
        let entry = le32(optional + 16)
        let base = UInt64(le32(optional + 28))
        var sections: [Section] = []
        for i in 0..<Int(count) {
            let o = optional + optionalSize + i * 40
            guard o + 40 <= b.count else { break }
            let name = String(bytes: b[o..<(o + 8)].filter { $0 != 0 }, encoding: .ascii) ?? "?"
            // basefile.pe is the XEX memory image: a section's
            // bytes sit at its virtual address. The header's raw
            // pointer is the old file layout (Deadpool .text is off
            // by 0x5C00), so it must not be used.
            sections.append(Section(name: name, virtualSize: le32(o + 8),
                                    virtualAddress: le32(o + 12), rawSize: le32(o + 16),
                                    rawPointer: le32(o + 12), characteristics: le32(o + 36)))
        }
        return Info(machine: machine, sectionCount: count, entryRVA: entry,
                    imageBase: base, sections: sections)
    }
}
