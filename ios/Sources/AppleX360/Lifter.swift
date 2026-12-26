import Foundation

/// On-device lift analysis — Swift mirror of x360/pe.py discovery.
///
/// Function boundaries come from `.pdata`: 8-byte entries, both words
/// big-endian (guest order, unlike the little-endian PE headers).
/// Word 0 is the guest VA of the function start; word 1 packs
/// FunctionLength in bits 8...29 in instruction units, so
/// size = ((packed >> 8) & 0x3FFFFF) * 4.
///
/// Discovery + primary-opcode coverage; Translator.swift builds on
/// discover() to emit C. Unvalidated entries are counted as
/// skipped, never guessed.
enum Lifter {
    struct Report {
        let pdataEntries: Int
        let functions: Int
        let skipped: Int
        let instructions: Int
        let covered: Int
        var coveragePercent: Int {
            instructions > 0 ? covered * 100 / instructions : 0
        }
    }

    struct Function {
        let address: UInt32
        let size: Int
        let fileOffset: Int
        var end: UInt64 { UInt64(address) + UInt64(size) }
    }

    /// Primary opcodes the Python translator (x360/lift.py) knows.
    private static let knownOpcodes: Set<UInt32> = [
        7, 8, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
        56, 57, 58, 59, 60, 61, 62, 63,
    ]

    struct Discovery {
        let data: Data
        let functions: [Function]
        let entries: Int
        let skipped: Int
    }

    static func discover(url: URL, info: PeInfo.Info) -> Discovery? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        guard let pdata = info.sections.first(where: { $0.name == ".pdata" }) else {
            return Discovery(data: data, functions: [], entries: 0, skipped: 0)
        }

        func be32(_ offset: Int) -> UInt32 {
            UInt32(data[offset]) << 24 | UInt32(data[offset + 1]) << 16
                | UInt32(data[offset + 2]) << 8 | UInt32(data[offset + 3])
        }

        let codeSections = info.sections.filter { $0.isCode }
        let pdataStart = Int(pdata.rawPointer)
        let pdataEnd = min(pdataStart + Int(pdata.rawSize), data.count)
        var entries = 0
        var skipped = 0
        var seen: Set<UInt32> = []
        var functions: [Function] = []

        var offset = pdataStart
        while offset + 8 <= pdataEnd {
            entries += 1
            let begin = be32(offset)
            let packed = be32(offset + 4)
            offset += 8
            let size = Int((packed >> 8) & 0x3FFFFF) * 4

            if (begin == 0 && packed == 0) || size == 0 || begin % 4 != 0
                || seen.contains(begin) {
                skipped += 1
                continue
            }
            let rva = Int64(begin) - Int64(info.imageBase)
            guard rva >= 0 else { skipped += 1; continue }

            var fileOffset: Int? = nil
            for section in codeSections {
                let span = Int64(max(section.virtualSize, section.rawSize))
                let sectionStart = Int64(section.virtualAddress)
                guard rva >= sectionStart,
                      rva + Int64(size) <= sectionStart + span else { continue }
                let candidate = Int(section.rawPointer) + Int(rva - sectionStart)
                if candidate + size <= Int(section.rawPointer) + Int(section.rawSize),
                   candidate + size <= data.count {
                    fileOffset = candidate
                }
                break
            }
            guard let validOffset = fileOffset else {
                skipped += 1
                continue
            }
            seen.insert(begin)
            functions.append(Function(address: begin, size: size,
                                      fileOffset: validOffset))
        }

        functions.sort { $0.address < $1.address }
        var kept: [Function] = []
        for function in functions {
            if let last = kept.last, UInt64(function.address) < last.end {
                skipped += 1
                continue
            }
            kept.append(function)
        }

        return Discovery(data: data, functions: kept,
                         entries: entries, skipped: skipped)
    }

    static func analyze(url: URL, info: PeInfo.Info) -> Report? {
        guard let found = discover(url: url, info: info) else { return nil }
        let data = found.data
        let kept = found.functions
        func be32(_ offset: Int) -> UInt32 {
            UInt32(data[offset]) << 24 | UInt32(data[offset + 1]) << 16
                | UInt32(data[offset + 2]) << 8 | UInt32(data[offset + 3])
        }
        var instructions = 0
        var covered = 0
        for function in kept {
            var i = function.fileOffset
            let end = function.fileOffset + function.size
            while i + 4 <= end {
                instructions += 1
                if knownOpcodes.contains(be32(i) >> 26) { covered += 1 }
                i += 4
            }
        }

        return Report(pdataEntries: found.entries, functions: kept.count,
                      skipped: found.skipped, instructions: instructions,
                      covered: covered)
    }
}
