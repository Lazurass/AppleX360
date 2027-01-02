import Foundation

/// On-device GuestCode.dylib linker (docs/LINK.md Build B).
///
/// Links Documents/arm64.o (one __TEXT,__text section, only
/// ARM64_RELOC_BRANCH26 extern relocations) into a hand-written
/// MH_DYLIB at Documents/GuestCode.dylib with ZERO undefined
/// symbols: no LC_SYMTAB, no LC_DYLD_INFO/bind opcodes, no chained
/// fixups. Every BRANCH26 is patched in place while streaming the
/// ~122 MB text (internal targets directly; _ppc_call_indirect /
/// _ppc_trap to hook veneers; external _sub_* to per-symbol stubs
/// that tail-branch to the external hook veneer). The guest
/// dlopens Frameworks/GuestCode.dylib and fills three hook slots
/// via applex360_set_runtime_hooks — the template executable is
/// never edited, so it stays title-agnostic.
///
/// Fixed contract (guest runtime uses the same; docs/LINK.md):
/// native sub ABI void sub(ctx x0, base x1, uint32 target x2);
/// exports _applex360_title_info / _applex360_dispatch_table (in
/// __DATA) and _applex360_set_runtime_hooks (in __text) via an
/// LC_DYLD_EXPORTS_TRIE; hook order call_indirect, trap, external.
/// Linked means patched + parse-back verified ONLY — not
/// boot-proven, never playable by itself. Compile stays orange.
///
/// Python mirror: x360/link.py — same layout, same bytes for the
/// same object. Any failure removes the destination dylib so a
/// stale one from a previous build can never be packaged.
enum GuestLinker {
    struct Result {
        let dylibBytes: Int
        let dispatchCount: Int
        let externalStubs: Int
        let relocsPatched: Int
        let maxBranchDelta: Int
        let trampolines: Int
        let trampolineIslands: Int
        let rangeBodies: Int
    }

    enum Outcome {
        case linked(Result)
        case failed(String)
    }

    struct ImportRecord {
        let thunk: UInt32
        let ordinal: UInt32
        let name: String
        let library: String
        let isFunction: Bool
        // Descriptor (value) slot for function imports: guest
        // code loading a function pointer reads HERE, kernel
        // patches it to the thunk. 0 = none/variable.
        let valueAddress: UInt32
    }

    private struct Failure: Error {
        let reason: String
    }

    private static let page = 16384  // iOS arm64 page size
    private static let branchRange = 1 << 27
    private static let titleMagic: UInt32 = 0x4158_3336  // 'AX36'
    // Dispatch format version, mirrors AX360RT_TITLE_VERSION
    // (ax360rt.h) / TITLE_VERSION (x360/link.py). v1: dispatch
    // entry's second word was reserved/0. v2 (beta-99 range
    // dispatch): that word is endGuestAddr (body end, 0 =
    // wrapper). The guest runtime rejects any mismatch, so an
    // old/new runtime+dylib mix fails loudly at boot instead of
    // silently losing range dispatch.
    private static let titleVersion: UInt32 = 2
    private static let importsMagic: UInt32 = 0x4D49_5841  // 'AXIM' bytes LE

    private static func docsURL() -> URL? {
        FileManager.default.urls(for: .documentDirectory,
                                 in: .userDomainMask).first
    }

    /// Remove outputs from a previous build so packaging can never
    /// inject a stale dylib/imports for the wrong title or build.
    static func clearStaleOutputs() {
        guard let docs = docsURL() else { return }
        let fm = FileManager.default
        for name in ["GuestCode.dylib", ".GuestCode.dylib.tmp",
                     "imports.bin"] {
            try? fm.removeItem(at: docs.appendingPathComponent(name))
        }
    }

    // MARK: - little-endian helpers

    private static func le32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8
            | UInt32(bytes[offset + 2]) << 16
            | UInt32(bytes[offset + 3]) << 24
    }

    private static func le64(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
        UInt64(le32(bytes, offset))
            | UInt64(le32(bytes, offset + 4)) << 32
    }

    private static func append32(_ data: inout Data, _ value: UInt32) {
        data.append(contentsOf: [
            UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF),
            UInt8((value >> 16) & 0xFF), UInt8((value >> 24) & 0xFF),
        ])
    }

    private static func append64(_ data: inout Data, _ value: UInt64) {
        append32(&data, UInt32(value & 0xFFFF_FFFF))
        append32(&data, UInt32(value >> 32))
    }

    private static func appendName16(_ data: inout Data, _ name: String) {
        var bytes = Array(name.utf8.prefix(16))
        while bytes.count < 16 { bytes.append(0) }
        data.append(contentsOf: bytes)
    }

    private static func put32(_ data: inout Data, _ offset: Int,
                              _ value: UInt32) {
        for i in 0..<4 {
            data[offset + i] = UInt8((value >> (8 * i)) & 0xFF)
        }
    }

    private static func put64(_ data: inout Data, _ offset: Int,
                              _ value: UInt64) {
        put32(&data, offset, UInt32(value & 0xFFFF_FFFF))
        put32(&data, offset + 4, UInt32(value >> 32))
    }

    private static func align(_ value: Int, _ alignment: Int) -> Int {
        (value + alignment - 1) & ~(alignment - 1)
    }

    private static func uleb(_ value: UInt64) -> [UInt8] {
        var value = value
        var out: [UInt8] = []
        while true {
            var byte = UInt8(value & 0x7F)
            value >>= 7
            if value != 0 { byte |= 0x80 }
            out.append(byte)
            if value == 0 { return out }
        }
    }

    private static func readExact(_ handle: FileHandle, offset: Int,
                                  count: Int) throws -> Data {
        try handle.seek(toOffset: UInt64(offset))
        var data = Data()
        while data.count < count {
            // Cap each read at 1 MiB and drain per chunk: the
            // symtab/strtab/reloc reads accumulate into `data`,
            // and an uncapped read would transiently hold a
            // second whole copy plus its autoreleased
            // temporaries. Short-read error is unchanged.
            let chunk = try autoreleasepool { () throws -> Data in
                guard let chunk = try handle.read(
                    upToCount: min(1024 * 1024, count - data.count)),
                      !chunk.isEmpty else {
                    throw Failure(reason: "short read at \(offset)")
                }
                return chunk
            }
            data.append(chunk)
        }
        return data
    }

    // MARK: - instruction encodings

    private static func adrp(rd: UInt32, pc: Int, target: Int) -> UInt32 {
        let imm = ((target & ~0xFFF) - (pc & ~0xFFF)) / 4096
        let immU = UInt32(bitPattern: Int32(imm)) & 0x1F_FFFF
        return 0x9000_0000 | (immU & 3) << 29
            | ((immU >> 2) & 0x7_FFFF) << 5 | rd
    }

    private static func ldrImm(rt: UInt32, rn: UInt32,
                               offset: Int) -> UInt32 {
        0xF940_0000 | UInt32(offset / 8) << 10 | rn << 5 | rt
    }

    private static func strImm(rt: UInt32, rn: UInt32,
                               offset: Int) -> UInt32 {
        0xF900_0000 | UInt32(offset / 8) << 10 | rn << 5 | rt
    }

    private static func branchWord(delta: Int, link: Bool) throws
        -> UInt32 {
        guard delta % 4 == 0, delta >= -branchRange,
              delta <= branchRange - 4 else {
            throw Failure(
                reason: "branch delta \(delta) out of BL/B range "
                    + "±\(branchRange) — refusing to link")
        }
        let imm = UInt32(bitPattern: Int32(delta / 4)) & 0x3FF_FFFF
        return (link ? 0x9400_0000 : 0x1400_0000) | imm
    }

    /// Hook veneer: load slot -> x16, brk #0x360 if still null,
    /// br x16. Preserves x0-x3 and x30 (tail branch).
    private static func veneer(pc: Int, slot: Int) -> [UInt32] {
        [adrp(rd: 16, pc: pc, target: slot),
         ldrImm(rt: 16, rn: 16, offset: slot & 0xFFF),
         0xB400_0000 | 2 << 5 | 16,          // cbz x16, +8 (brk)
         0xD61F_0200,                        // br x16
         0xD420_0000 | 0x360 << 5]           // brk #0x360
    }

    /// Long-branch island entry: adrp/add x16, br x16, brk pad.
    /// Preserves x0-x3 and x30; x16 is AAPCS scratch (same as the
    /// hook veneers). ADRP reach +/-4GiB.
    private static func trampoline(pc: Int, target: Int) -> [UInt32] {
        [adrp(rd: 16, pc: pc, target: target),
         0x9100_0000 | UInt32(target & 0xFFF) << 10 | 16 << 5 | 16,
         0xD61F_0200,                        // br x16
         0xD420_0000 | 0x361 << 5]           // brk #0x361 (pad)
    }

    /// applex360_set_runtime_hooks(const void *hooks[3]): copy the
    /// 3 pointers into __DATA slots; null hooks pointer traps.
    private static func setter(pc: Int, slots: Int) -> [UInt32] {
        [0xB400_0000 | 9 << 5,               // cbz x0, brk at end
         adrp(rd: 16, pc: pc + 4, target: slots),
         0x9100_0000 | UInt32(slots & 0xFFF) << 10 | 16 << 5 | 16,
         0xA940_0801,                        // ldp x1, x2, [x0]
         strImm(rt: 1, rn: 16, offset: 0),
         strImm(rt: 2, rn: 16, offset: 8),
         ldrImm(rt: 1, rn: 0, offset: 16),
         strImm(rt: 1, rn: 16, offset: 16),
         0xD65F_03C0,                        // ret
         0xD420_0000 | 0x360 << 5]           // brk #0x360
    }

    /// Hand-written export trie for the 3 contract symbols (shared
    /// "_applex360_" prefix, then dispatch_table /
    /// set_runtime_hooks / title_info). Terminal: flags uleb 0,
    /// address uleb (vmaddr offset; __TEXT vmaddr is 0).
    private static func exportTrie(titleInfo: Int, dispatch: Int,
                                   setter: Int) -> Data {
        let leaves: [(label: String, address: Int)] = [
            ("dispatch_table", dispatch),
            ("set_runtime_hooks", setter),
            ("title_info", titleInfo),
        ]
        func leafBytes(_ address: Int) -> [UInt8] {
            let terminal = [UInt8(0)] + uleb(UInt64(address))
            return [UInt8(terminal.count)] + terminal + [0]
        }
        // Offsets depend on uleb sizes; iterate to a fixpoint.
        var leafOffsets = [0, 0, 0]
        var root = Data()
        var middle = Data()
        var leafData = Data()
        for _ in 0..<8 {
            middle = Data([0, UInt8(leaves.count)])
            for (i, leaf) in leaves.enumerated() {
                middle.append(contentsOf: Array(leaf.label.utf8))
                middle.append(0)
                middle.append(contentsOf: uleb(UInt64(leafOffsets[i])))
            }
            root = Data([0, 1])
            root.append(contentsOf: Array("_applex360_".utf8))
            root.append(0)
            root.append(contentsOf: uleb(UInt64(root.count + 1)))
            // root size above used a 1-byte uleb for the middle
            // offset; middle sits right after root, and root is
            // < 128 bytes, so that uleb is always 1 byte.
            leafData = Data()
            var nextOffsets: [Int] = []
            var pos = root.count + middle.count
            for leaf in leaves {
                nextOffsets.append(pos)
                let bytes = leafBytes(leaf.address)
                leafData.append(contentsOf: bytes)
                pos += bytes.count
            }
            if nextOffsets == leafOffsets { break }
            leafOffsets = nextOffsets
        }
        return root + middle + leafData
    }

    /// Resolve one symbol in an export trie; nil if absent.
    private static func trieLookup(_ trie: [UInt8],
                                   _ name: String) -> Int? {
        func readUleb(_ pos: inout Int) -> Int? {
            var result = 0
            var shift = 0
            while pos < trie.count {
                let byte = trie[pos]
                pos += 1
                result |= Int(byte & 0x7F) << shift
                if byte & 0x80 == 0 { return result }
                shift += 7
                if shift > 56 { return nil }
            }
            return nil
        }
        var pos = 0
        var remaining = Array(name.utf8)
        while true {
            guard let terminalSize = readUleb(&pos) else { return nil }
            let terminalAt = pos
            pos += terminalSize
            guard pos < trie.count else { return nil }
            let children = Int(trie[pos])
            pos += 1
            if remaining.isEmpty {
                if terminalSize == 0 { return nil }
                var p = terminalAt
                guard readUleb(&p) != nil else { return nil }  // flags
                return readUleb(&p)                             // address
            }
            var found: (labelCount: Int, offset: Int)? = nil
            for _ in 0..<children {
                var end = pos
                while end < trie.count && trie[end] != 0 { end += 1 }
                guard end < trie.count else { return nil }
                let label = Array(trie[pos..<end])
                var p = end + 1
                guard let childOff = readUleb(&p) else { return nil }
                pos = p
                if remaining.starts(with: label) {
                    found = (label.count, childOff)
                }
            }
            guard let hit = found else { return nil }
            remaining = Array(remaining.dropFirst(hit.labelCount))
            pos = hit.offset
        }
    }

    private static func subGuestAddr(_ name: String) -> UInt32? {
        guard name.count == 13, name.hasPrefix("_sub_") else {
            return nil
        }
        return UInt32(name.dropFirst(5), radix: 16)
    }

    // MARK: - link

    /// Link Documents/arm64.o -> Documents/GuestCode.dylib.
    /// Call OFF the main thread. On failure the destination is
    /// removed (never a stale/partial dylib).
    static func link(entry: UInt32, imageBase: UInt32) -> Outcome {
        let fm = FileManager.default
        guard let docs = docsURL() else {
            return .failed("no Documents directory")
        }
        let objectURL = docs.appendingPathComponent("arm64.o")
        let destURL = docs.appendingPathComponent("GuestCode.dylib")
        let tempURL = docs.appendingPathComponent(".GuestCode.dylib.tmp")
        try? fm.removeItem(at: destURL)
        try? fm.removeItem(at: tempURL)
        do {
            let result = try linkInner(objectURL: objectURL,
                                       tempURL: tempURL,
                                       entry: entry,
                                       imageBase: imageBase)
            try fm.moveItem(at: tempURL, to: destURL)
            try? fm.setAttributes([.posixPermissions: 0o755],
                                  ofItemAtPath: destURL.path)
            return .linked(result)
        } catch let failure as Failure {
            try? fm.removeItem(at: tempURL)
            try? fm.removeItem(at: destURL)
            return .failed(failure.reason)
        } catch {
            try? fm.removeItem(at: tempURL)
            try? fm.removeItem(at: destURL)
            return .failed(error.localizedDescription)
        }
    }

    private static func linkInner(objectURL: URL, tempURL: URL,
                                  entry: UInt32,
                                  imageBase: UInt32) throws -> Result {
        let fm = FileManager.default
        guard let fileSize = ((try? fm.attributesOfItem(
            atPath: objectURL.path))?[.size] as? NSNumber)?.intValue,
              fileSize >= 32 else {
            throw Failure(reason: "arm64.o missing or too small")
        }
        let reader = try FileHandle(forReadingFrom: objectURL)
        defer { try? reader.close() }

        // Mach header + load commands.
        let header = [UInt8](try readExact(reader, offset: 0, count: 32))
        guard le32(header, 0) == 0xFEED_FACF else {
            throw Failure(reason: "arm64.o bad magic")
        }
        guard le32(header, 4) == 0x0100_000C else {
            throw Failure(reason: "arm64.o is not arm64")
        }
        guard le32(header, 12) == 1 else {
            throw Failure(reason: "arm64.o is not MH_OBJECT")
        }
        let ncmds = Int(le32(header, 16))
        let sizeofcmds = Int(le32(header, 20))
        guard 32 + sizeofcmds <= fileSize else {
            throw Failure(reason: "arm64.o load commands overrun file")
        }
        let cmds = [UInt8](try readExact(reader, offset: 32,
                                         count: sizeofcmds))
        var textAddr = 0
        var textSize = 0
        var textOff = 0
        var relocOff = 0
        var relocCount = 0
        var textSect = 0
        var haveText = false
        var symtab: (off: Int, count: Int, strOff: Int, strSize: Int)?
        var sectIndex = 0
        var pos = 0
        for _ in 0..<ncmds {
            guard pos + 8 <= cmds.count else {
                throw Failure(reason: "arm64.o truncated load command")
            }
            let cmd = le32(cmds, pos)
            let cmdsize = Int(le32(cmds, pos + 4))
            guard cmdsize >= 8, pos + cmdsize <= cmds.count else {
                throw Failure(reason: "arm64.o bad load command size")
            }
            if cmd == 0x19 {  // LC_SEGMENT_64
                guard cmdsize >= 72 else {
                    throw Failure(reason: "arm64.o short LC_SEGMENT_64")
                }
                let nsects = Int(le32(cmds, pos + 64))
                guard cmdsize >= 72 + 80 * nsects else {
                    throw Failure(
                        reason: "arm64.o sections overrun command")
                }
                for i in 0..<nsects {
                    sectIndex += 1
                    let at = pos + 72 + 80 * i
                    let sectname = String(
                        bytes: cmds[at..<at + 16]
                            .prefix(while: { $0 != 0 }),
                        encoding: .utf8) ?? ""
                    let segname = String(
                        bytes: cmds[at + 16..<at + 32]
                            .prefix(while: { $0 != 0 }),
                        encoding: .utf8) ?? ""
                    let size = Int(le64(cmds, at + 40))
                    if sectname == "__text" && segname == "__TEXT" {
                        guard !haveText else {
                            throw Failure(
                                reason: "arm64.o has two __TEXT,__text")
                        }
                        haveText = true
                        textAddr = Int(le64(cmds, at + 32))
                        textSize = size
                        textOff = Int(le32(cmds, at + 48))
                        relocOff = Int(le32(cmds, at + 56))
                        relocCount = Int(le32(cmds, at + 60))
                        textSect = sectIndex
                    } else if size != 0 {
                        throw Failure(
                            reason: "arm64.o unexpected section "
                                + "\(segname),\(sectname); backend "
                                + "emits __text only")
                    }
                }
            } else if cmd == 0x2 {  // LC_SYMTAB
                guard cmdsize >= 24 else {
                    throw Failure(reason: "arm64.o short LC_SYMTAB")
                }
                symtab = (Int(le32(cmds, pos + 8)),
                          Int(le32(cmds, pos + 12)),
                          Int(le32(cmds, pos + 16)),
                          Int(le32(cmds, pos + 20)))
            }
            pos += cmdsize
        }
        guard haveText, let symtab else {
            throw Failure(
                reason: "arm64.o missing __text or LC_SYMTAB")
        }
        guard textSize > 0, textSize % 4 == 0,
              textOff + textSize <= fileSize else {
            throw Failure(reason: "arm64.o __text size/offset invalid")
        }
        guard relocCount == 0
                || relocOff + 8 * relocCount <= fileSize else {
            throw Failure(reason: "arm64.o relocations overrun file")
        }
        guard symtab.off + 16 * symtab.count <= fileSize,
              symtab.strOff + symtab.strSize <= fileSize else {
            throw Failure(reason: "arm64.o symtab/strtab overrun file")
        }

        // Symbols.
        let symBytes = [UInt8](try readExact(
            reader, offset: symtab.off, count: 16 * symtab.count))
        let strBytes = [UInt8](try readExact(
            reader, offset: symtab.strOff, count: symtab.strSize))
        var names: [String] = []
        names.reserveCapacity(symtab.count)
        var defined: [String: Int] = [:]
        var undefined: [String] = []
        var undefinedSet = Set<String>()
        for i in 0..<symtab.count {
            let at = 16 * i
            let strx = Int(le32(symBytes, at))
            let nType = symBytes[at + 4]
            let nSect = Int(symBytes[at + 5])
            let nValue = Int(le64(symBytes, at + 8))
            guard strx < strBytes.count else {
                throw Failure(
                    reason: "arm64.o symbol \(i) strx out of range")
            }
            var end = strx
            while end < strBytes.count && strBytes[end] != 0 { end += 1 }
            guard end < strBytes.count,
                  let name = String(bytes: strBytes[strx..<end],
                                    encoding: .utf8) else {
                throw Failure(
                    reason: "arm64.o symbol \(i) name invalid")
            }
            names.append(name)
            switch nType & 0x0E {
            case 0x0E:  // N_SECT
                guard nSect == textSect else {
                    throw Failure(
                        reason: "defined symbol \(name) not in __text")
                }
                let offset = nValue - textAddr
                guard offset >= 0, offset < textSize, offset % 4 == 0
                else {
                    throw Failure(
                        reason: "defined symbol \(name) outside __text")
                }
                if let existing = defined[name], existing != offset {
                    throw Failure(
                        reason: "duplicate defined symbol \(name)")
                }
                defined[name] = offset
            case 0x00:  // N_UNDF
                if undefinedSet.insert(name).inserted {
                    undefined.append(name)
                }
            default:
                throw Failure(
                    reason: "symbol \(name) unsupported n_type "
                        + "\(nType)")
            }
        }
        guard !defined.isEmpty else {
            throw Failure(reason: "arm64.o defines no symbols")
        }

        // Dispatch + external stubs.
        var dispatch: [UInt32: Int] = [:]
        var bodyEnds: [UInt32: UInt32] = [:]
        for (name, offset) in defined {
            if name.count == 25, name.hasPrefix("_subend_"),
               let start = UInt32(name.dropFirst(8).prefix(8),
                                  radix: 16),
               let end = UInt32(name.suffix(8), radix: 16),
               end > start {
                bodyEnds[start] = max(end, bodyEnds[start] ?? 0)
                continue
            }
            guard let guest = subGuestAddr(name) else { continue }
            if let existing = dispatch[guest], existing != offset {
                throw Failure(
                    reason: "dispatch guest \(guest) defined twice")
            }
            dispatch[guest] = offset
        }
        guard !dispatch.isEmpty else {
            throw Failure(
                reason: "arm64.o defines no _sub_ dispatch entries")
        }
        var externalSet = Set<UInt32>()
        for name in undefined {
            if name == "_ppc_call_indirect" || name == "_ppc_trap" {
                continue
            }
            guard let guest = subGuestAddr(name) else {
                throw Failure(
                    reason: "unknown undefined symbol \(name) — linker "
                        + "only provides _ppc_call_indirect, "
                        + "_ppc_trap and external _sub_* stubs")
            }
            externalSet.insert(guest)
        }
        let external = externalSet.sorted()
        let stubIndex = Dictionary(
            uniqueKeysWithValues: external.enumerated()
                .map { ($0.element, $0.offset) })

        // Relocations first (validated before layout): the
        // trampoline-island layout below needs every reloc target.
        let relocBytes = relocCount == 0 ? [UInt8]()
            : [UInt8](try readExact(reader, offset: relocOff,
                                    count: 8 * relocCount))
        var relocs: [(offset: Int, symbol: String)] = []
        relocs.reserveCapacity(relocCount)
        var seenOffsets = Set<Int>()
        for i in 0..<relocCount {
            let rAddress = Int(Int32(bitPattern: le32(relocBytes, 8 * i)))
            let rInfo = le32(relocBytes, 8 * i + 4)
            let symbolNum = Int(rInfo & 0xFF_FFFF)
            let pcrel = (rInfo >> 24) & 1
            let length = (rInfo >> 25) & 3
            let extern = (rInfo >> 27) & 1
            let rType = (rInfo >> 28) & 0xF
            guard rType == 2, extern == 1, pcrel == 1, length == 2
            else {
                throw Failure(
                    reason: "reloc \(i) is not extern BRANCH26 "
                        + "(type=\(rType) extern=\(extern) "
                        + "pcrel=\(pcrel) length=\(length))")
            }
            guard symbolNum < names.count else {
                throw Failure(
                    reason: "reloc \(i) symbol index out of range")
            }
            guard rAddress >= 0, rAddress + 4 <= textSize,
                  rAddress % 4 == 0 else {
                throw Failure(
                    reason: "reloc \(i) address outside __text")
            }
            guard seenOffsets.insert(rAddress).inserted else {
                throw Failure(
                    reason: "duplicate reloc at __text+\(rAddress)")
            }
            relocs.append((rAddress, names[symbolNum]))
        }

        // Long-branch trampoline islands (beta-100 regression,
        // mirrors x360/link.py): per-body interior jump tables
        // pushed Deadpool __text past BL/B +/-128MiB reach; the
        // old linker refused far relocs and packaging fell back
        // to export-only (no GuestCode.dylib). Islands insert at
        // defined-symbol boundaries only, so whole bodies shift
        // uniformly (intra-body branches + jump-table offsets
        // stay valid) and dispatch offsets remap via `mapped`.
        let idName = Array("@rpath/GuestCode.dylib".utf8) + [0]
        let idCmdsize = align(24 + idName.count, 8)
        let sizeofcmdsOut = 152 + 152 + 72 + idCmdsize + 24 + 24 + 16
        let textOutOff = align(32 + sizeofcmdsOut, 16)
        let boundaries = Array(Set(defined.values).union([textSize]))
            .sorted()
        var islands: [Int: [String]] = [:]  // boundary -> target keys
        var assignment: [Int: (boundary: Int, key: String)] = [:]
        func targetKey(_ symbol: String) throws -> String {
            if defined[symbol] != nil { return "def:" + symbol }
            if symbol == "_ppc_call_indirect"
                || symbol == "_ppc_trap" { return "hook:" + symbol }
            if let guest = subGuestAddr(symbol),
               stubIndex[guest] != nil { return "ext:" + symbol }
            throw Failure(
                reason: "reloc to unresolvable symbol \(symbol)")
        }
        // Prefix island bytes before each boundary, recomputed
        // per layout round (boundaries are body starts, ~55k).
        func layoutPrefix() -> (prefix: [Int], total: Int) {
            var prefix: [Int] = []
            var total = 0
            for boundary in boundaries {
                prefix.append(total)
                total += 16 * (islands[boundary]?.count ?? 0)
            }
            return (prefix, total)
        }
        func mapped(_ offset: Int, _ prefix: [Int]) -> Int {
            // First boundary > offset; island at exactly offset
            // sits before the symbol/site there and counts.
            var lo = 0
            var hi = boundaries.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if boundaries[mid] <= offset { lo = mid + 1 }
                else { hi = mid }
            }
            if lo == 0 { return offset }
            let boundary = boundaries[lo - 1]
            return offset + prefix[lo - 1]
                + 16 * (islands[boundary]?.count ?? 0)
        }
        func islandStart(_ boundary: Int, _ prefix: [Int]) -> Int {
            let index = boundaries.firstIndex(of: boundary) ?? 0
            return textOutOff + boundary + prefix[index]
        }
        func trampolineVM(_ boundary: Int, _ key: String,
                          _ prefix: [Int]) -> Int {
            let index = islands[boundary]?.firstIndex(of: key) ?? 0
            return islandStart(boundary, prefix) + 16 * index
        }
        var converged = false
        for _ in 0..<64 {
            let (prefix, totalIslands) = layoutPrefix()
            let veneerOff = textOutOff + textSize + totalIslands
            let stubOff = veneerOff + 100
            func targetVM(_ key: String) -> Int {
                let symbol = String(key.drop(while: { $0 != ":" }).dropFirst())
                if key.hasPrefix("def:") {
                    return textOutOff
                        + mapped(defined[symbol] ?? 0, prefix)
                }
                if key.hasPrefix("hook:") {
                    return veneerOff
                        + (symbol == "_ppc_trap" ? 20 : 0)
                }
                let guest = subGuestAddr(symbol) ?? 0
                return stubOff + 4 * (stubIndex[guest] ?? 0)
            }
            var changed = false
            for (i, reloc) in relocs.enumerated() {
                let key = try targetKey(reloc.symbol)
                let site = textOutOff + mapped(reloc.offset, prefix)
                let delta = targetVM(key) - site
                if delta >= -branchRange
                    && delta <= branchRange - 4 { continue }
                if let current = assignment[i] {
                    let tDelta = trampolineVM(
                        current.boundary, current.key, prefix) - site
                    if tDelta >= -branchRange
                        && tDelta <= branchRange - 4 { continue }
                }
                // Nearest defined-symbol boundary to the site.
                var lo = 0
                var hi = boundaries.count
                while lo < hi {
                    let mid = (lo + hi) / 2
                    if boundaries[mid] < reloc.offset { lo = mid + 1 }
                    else { hi = mid }
                }
                var candidates: [Int] = []
                if lo > 0 { candidates.append(boundaries[lo - 1]) }
                if lo < boundaries.count {
                    candidates.append(boundaries[lo])
                }
                let boundary = candidates.min {
                    (abs($0 - reloc.offset), $0)
                        < (abs($1 - reloc.offset), $1)
                } ?? textSize
                if islands[boundary]?.contains(key) != true {
                    islands[boundary, default: []].append(key)
                    changed = true
                }
                if assignment[i]?.boundary != boundary
                    || assignment[i]?.key != key {
                    assignment[i] = (boundary, key)
                    changed = true
                }
            }
            if !changed { converged = true; break }
        }
        guard converged else {
            throw Failure(
                reason: "trampoline island layout did not converge")
        }
        let (prefix, totalIslands) = layoutPrefix()
        let trampolineCount = islands.values
            .reduce(0) { $0 + $1.count }

        // Layout (mirrors x360/link.py exactly).
        let veneerOff = textOutOff + textSize + totalIslands
        let setterOff = veneerOff + 60
        let stubOff = setterOff + 40
        let textEnd = stubOff + 4 * external.count
        let textVmsize = align(textEnd, page)
        let dataVmaddr = textVmsize
        let dataSize = 48 + 16 * dispatch.count
        let dataVmsize = align(dataSize, page)
        let linkeditVmaddr = dataVmaddr + dataVmsize
        let trie = exportTrie(titleInfo: dataVmaddr + 24,
                              dispatch: dataVmaddr + 48,
                              setter: setterOff)
        let linkeditOff = dataVmaddr + dataVmsize
        let dylibSize = linkeditOff + trie.count

        // Preflight free space (temp dylib next to arm64.o).
        if let free = ((try? fm.attributesOfFileSystem(
            forPath: NSHomeDirectory()))?[.systemFreeSize]
            as? NSNumber)?.int64Value,
           free < Int64(dylibSize) + 16 * 1024 * 1024 {
            throw Failure(
                reason: "not enough free space for GuestCode.dylib "
                    + "(\(dylibSize) bytes, \(free) free)")
        }

        func finalTargetVM(_ key: String) -> Int {
            let symbol = String(key.drop(while: { $0 != ":" }).dropFirst())
            if key.hasPrefix("def:") {
                return textOutOff
                    + mapped(defined[symbol] ?? 0, prefix)
            }
            if key.hasPrefix("hook:") {
                return veneerOff + (symbol == "_ppc_trap" ? 20 : 0)
            }
            let guest = subGuestAddr(symbol) ?? 0
            return stubOff + 4 * (stubIndex[guest] ?? 0)
        }

        // Patch list (original offset, delta): direct when in
        // range, else via the assigned trampoline. Delta range
        // is proven here, before writing anything.
        var patches: [(offset: Int, delta: Int)] = []
        patches.reserveCapacity(relocCount)
        var maxDelta = 0
        for (i, reloc) in relocs.enumerated() {
            let key = try targetKey(reloc.symbol)
            let site = textOutOff + mapped(reloc.offset, prefix)
            var target = finalTargetVM(key)
            if target - site < -branchRange
                || target - site > branchRange - 4 {
                guard let current = assignment[i] else {
                    throw Failure(
                        reason: "reloc at __text+\(reloc.offset) to "
                            + "\(reloc.symbol): delta "
                            + "\(target - site) out of BL/B range "
                            + "and no trampoline island assigned "
                            + "— refusing to link")
                }
                target = trampolineVM(current.boundary,
                                      current.key, prefix)
            }
            let delta = target - site
            _ = try branchWord(delta: delta, link: false)
            maxDelta = max(maxDelta, abs(delta))
            patches.append((reloc.offset, delta))
        }
        patches.sort { $0.offset < $1.offset }

        // Header + load commands.
        var head = Data()
        append32(&head, 0xFEED_FACF)          // MH_MAGIC_64
        append32(&head, 0x0100_000C)          // CPU_TYPE_ARM64
        append32(&head, 0)                    // CPU_SUBTYPE_ARM64_ALL
        append32(&head, 6)                    // MH_DYLIB
        append32(&head, 7)                    // ncmds
        append32(&head, UInt32(sizeofcmdsOut))
        append32(&head, 0x85)  // NOUNDEFS | DYLDLINK | TWOLEVEL
        append32(&head, 0)
        // __TEXT (r-x), one __text section.
        append32(&head, 0x19); append32(&head, 152)
        appendName16(&head, "__TEXT")
        append64(&head, 0); append64(&head, UInt64(textVmsize))
        append64(&head, 0); append64(&head, UInt64(textVmsize))
        append32(&head, 5); append32(&head, 5)
        append32(&head, 1); append32(&head, 0)
        appendName16(&head, "__text"); appendName16(&head, "__TEXT")
        append64(&head, UInt64(textOutOff))
        append64(&head, UInt64(textEnd - textOutOff))
        append32(&head, UInt32(textOutOff)); append32(&head, 2)
        append32(&head, 0); append32(&head, 0)
        append32(&head, 0x8000_0400)
        append32(&head, 0); append32(&head, 0); append32(&head, 0)
        // __DATA (rw), one __data section.
        append32(&head, 0x19); append32(&head, 152)
        appendName16(&head, "__DATA")
        append64(&head, UInt64(dataVmaddr))
        append64(&head, UInt64(dataVmsize))
        append64(&head, UInt64(dataVmaddr))
        append64(&head, UInt64(dataVmsize))
        append32(&head, 3); append32(&head, 3)
        append32(&head, 1); append32(&head, 0)
        appendName16(&head, "__data"); appendName16(&head, "__DATA")
        append64(&head, UInt64(dataVmaddr))
        append64(&head, UInt64(dataSize))
        append32(&head, UInt32(dataVmaddr)); append32(&head, 3)
        append32(&head, 0); append32(&head, 0); append32(&head, 0)
        append32(&head, 0); append32(&head, 0); append32(&head, 0)
        // __LINKEDIT (r): export trie only.
        append32(&head, 0x19); append32(&head, 72)
        appendName16(&head, "__LINKEDIT")
        append64(&head, UInt64(linkeditVmaddr))
        append64(&head, UInt64(page))
        append64(&head, UInt64(linkeditOff))
        append64(&head, UInt64(trie.count))
        append32(&head, 1); append32(&head, 1)
        append32(&head, 0); append32(&head, 0)
        // LC_ID_DYLIB
        append32(&head, 0x0D); append32(&head, UInt32(idCmdsize))
        append32(&head, 24); append32(&head, 2)
        append32(&head, 0x1_0000); append32(&head, 0x1_0000)
        head.append(contentsOf: idName)
        while head.count < 32 + 152 + 152 + 72 + idCmdsize {
            head.append(0)
        }
        // LC_BUILD_VERSION iOS 17.
        append32(&head, 0x32); append32(&head, 24)
        append32(&head, 2)
        append32(&head, 17 << 16); append32(&head, 17 << 16)
        append32(&head, 0)
        // LC_UUID: deterministic per title.
        append32(&head, 0x1B); append32(&head, 24)
        append32(&head, titleMagic); append32(&head, entry)
        append32(&head, imageBase)
        append32(&head, UInt32(dispatch.count)
            ^ UInt32(external.count) << 16)
        // LC_DYLD_EXPORTS_TRIE (no LC_DYLD_INFO, no fixups).
        append32(&head, 0x8000_0033); append32(&head, 16)
        append32(&head, UInt32(linkeditOff))
        append32(&head, UInt32(trie.count))
        guard head.count == 32 + sizeofcmdsOut else {
            throw Failure(reason: "internal header size mismatch")
        }
        while head.count < textOutOff { head.append(0) }

        // Appended __text: veneers, setter, external stubs.
        var appended = Data()
        for i in 0..<3 {
            for word in veneer(pc: veneerOff + 20 * i,
                               slot: dataVmaddr + 8 * i) {
                append32(&appended, word)
            }
        }
        for word in setter(pc: setterOff, slots: dataVmaddr) {
            append32(&appended, word)
        }
        for i in 0..<external.count {
            append32(&appended, try branchWord(
                delta: (veneerOff + 40) - (stubOff + 4 * i),
                link: false))
        }

        // __DATA: null hook slots, title_info, sorted dispatch.
        var data = Data(count: dataVmsize)
        put32(&data, 24, titleMagic)
        put32(&data, 28, titleVersion)         // format version
        put32(&data, 32, entry)
        put32(&data, 36, imageBase)
        put32(&data, 40, UInt32(dispatch.count))
        put32(&data, 44, UInt32(external.count))
        for (i, guest) in dispatch.keys.sorted().enumerated() {
            let at = 48 + 16 * i
            put32(&data, at, guest)
            // Body end for runtime range dispatch (0 = wrapper).
            put32(&data, at + 4, bodyEnds[guest] ?? 0)
            put64(&data, at + 8,
                  UInt64(textOutOff + mapped(dispatch[guest] ?? 0, prefix)))
        }

        // Stream out: head, patched text, appended, pad, data, trie.
        fm.createFile(atPath: tempURL.path, contents: nil)
        let writer = try FileHandle(forWritingTo: tempURL)
        var written = 0
        func write(_ chunk: Data) throws {
            try writer.write(contentsOf: chunk)
            written += chunk.count
        }
        do {
            try write(head)
            // Stream island-inserted text segment by segment:
            // original [previous, boundary), then that boundary's
            // trampoline island. Patches carry original offsets.
            var patchIndex = 0
            var patched = 0
            var previous = 0
            for boundary in boundaries {
                var textPos = previous
                var remaining = boundary - previous
                if remaining > 0 {
                    try reader.seek(
                        toOffset: UInt64(textOff + previous))
                }
                while remaining > 0 {
                    // Per-chunk pool (jetsam): see beta-88 note.
                    let step = try autoreleasepool {
                        () throws -> (count: Int, patchIndex: Int,
                                      patched: Int) in
                        let want = min(1024 * 1024, remaining)
                        guard var chunk = try reader.read(
                            upToCount: want), chunk.count == want
                        else {
                            throw Failure(
                                reason: "short read streaming __text")
                        }
                        var nextPatchIndex = patchIndex
                        var nextPatched = patched
                        while nextPatchIndex < patches.count
                                && patches[nextPatchIndex].offset
                                    < textPos + chunk.count {
                            let patch = patches[nextPatchIndex]
                            let at = patch.offset - textPos
                            let old = UInt32(chunk[at])
                                | UInt32(chunk[at + 1]) << 8
                                | UInt32(chunk[at + 2]) << 16
                                | UInt32(chunk[at + 3]) << 24
                            guard old >> 26 == 0b000101
                                    || old >> 26 == 0b100101 else {
                                throw Failure(
                                    reason: "reloc at __text+"
                                        + "\(patch.offset) patches "
                                        + "non-branch word "
                                        + "\(String(old, radix: 16))")
                            }
                            let imm = UInt32(
                                bitPattern: Int32(patch.delta / 4))
                                & 0x3FF_FFFF
                            let newWord = (old & 0xFC00_0000) | imm
                            for i in 0..<4 {
                                chunk[at + i] = UInt8(
                                    (newWord >> (8 * i)) & 0xFF)
                            }
                            nextPatchIndex += 1
                            nextPatched += 1
                        }
                        try write(chunk)
                        return (chunk.count, nextPatchIndex,
                                nextPatched)
                    }
                    patchIndex = step.patchIndex
                    patched = step.patched
                    textPos += step.count
                    remaining -= step.count
                }
                if let keys = islands[boundary] {
                    var island = Data()
                    let islandBase = islandStart(boundary, prefix)
                    for (index, key) in keys.enumerated() {
                        let pc = islandBase + 16 * index
                        for word in trampoline(
                            pc: pc, target: finalTargetVM(key)) {
                            append32(&island, word)
                        }
                    }
                    try write(island)
                }
                previous = boundary
            }
            guard patched == relocCount else {
                throw Failure(
                    reason: "patched \(patched) of \(relocCount) relocs")
            }
            try write(appended)
            if written < textVmsize {
                try write(Data(count: textVmsize - written))
            }
            try write(data)
            try write(trie)
            try writer.close()
        } catch {
            try? writer.close()
            throw error
        }
        guard written == dylibSize else {
            throw Failure(
                reason: "dylib size \(written) != expected \(dylibSize)")
        }

        // Parse-back gate before this is presented as linked.
        let rangeBodies = try verify(url: tempURL, dispatchCount: dispatch.count,
                   externalCount: external.count, entry: entry,
                   imageBase: imageBase)
        return Result(dylibBytes: dylibSize,
                      dispatchCount: dispatch.count,
                      externalStubs: external.count,
                      relocsPatched: relocCount,
                      maxBranchDelta: maxDelta,
                      trampolines: trampolineCount,
                      trampolineIslands: islands.count,
                      rangeBodies: rangeBodies)
    }

    /// Parse the written dylib back: MH_DYLIB, segments/prots,
    /// zero undefined-symbol machinery, export trie resolves the
    /// 3 contract symbols, title_info + sorted dispatch + null
    /// hook slots. Dispatch endGuestAddr (format v2) must be 0
    /// (wrapper) or a 4-aligned address past its guestAddr.
    /// Throws Failure on any violation; returns the range-body
    /// count (rows with endGuestAddr > guestAddr).
    @discardableResult
    private static func verify(url: URL, dispatchCount: Int,
                               externalCount: Int, entry: UInt32,
                               imageBase: UInt32) throws -> Int {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let header = [UInt8](try readExact(handle, offset: 0, count: 32))
        guard le32(header, 0) == 0xFEED_FACF,
              le32(header, 12) == 6 else {  // MH_DYLIB
            throw Failure(reason: "parse-back: not an MH_DYLIB")
        }
        let ncmds = Int(le32(header, 16))
        let sizeofcmds = Int(le32(header, 20))
        let cmds = [UInt8](try readExact(handle, offset: 32,
                                         count: sizeofcmds))
        var segments: [String: (vmaddr: Int, vmsize: Int,
                                fileoff: Int, initprot: UInt32)] = [:]
        var trieRange: (off: Int, size: Int)?
        var pos = 0
        for _ in 0..<ncmds {
            guard pos + 8 <= cmds.count else {
                throw Failure(reason: "parse-back: truncated command")
            }
            let cmd = le32(cmds, pos)
            let cmdsize = Int(le32(cmds, pos + 4))
            guard cmdsize >= 8, pos + cmdsize <= cmds.count else {
                throw Failure(reason: "parse-back: bad command size")
            }
            if cmd == 0x2 || cmd == 0x22 || cmd == 0x8000_0022
                || cmd == 0x8000_0034 {
                throw Failure(
                    reason: "parse-back: undefined-symbol machinery "
                        + "cmd \(String(cmd, radix: 16)) present")
            }
            if cmd == 0x19 {
                let name = String(
                    bytes: cmds[pos + 8..<pos + 24]
                        .prefix(while: { $0 != 0 }),
                    encoding: .utf8) ?? ""
                segments[name] = (Int(le64(cmds, pos + 24)),
                                  Int(le64(cmds, pos + 32)),
                                  Int(le64(cmds, pos + 40)),
                                  le32(cmds, pos + 60))  // initprot
            } else if cmd == 0x8000_0033 {
                trieRange = (Int(le32(cmds, pos + 8)),
                             Int(le32(cmds, pos + 12)))
            }
            pos += cmdsize
        }
        guard let text = segments["__TEXT"], text.vmaddr == 0,
              text.initprot == 5,
              let dataSeg = segments["__DATA"], dataSeg.initprot == 3,
              segments["__LINKEDIT"] != nil,
              let trieRange else {
            throw Failure(reason: "parse-back: segment contract broken")
        }
        for seg in segments.values
        where seg.vmaddr % page != 0 || seg.vmsize % page != 0
            || seg.fileoff % page != 0 {
            throw Failure(reason: "parse-back: segment not 16K aligned")
        }
        let trie = [UInt8](try readExact(handle, offset: trieRange.off,
                                         count: trieRange.size))
        guard trieLookup(trie, "_applex360_title_info")
                == dataSeg.vmaddr + 24,
              trieLookup(trie, "_applex360_dispatch_table")
                == dataSeg.vmaddr + 48,
              let setterAddr = trieLookup(
                trie, "_applex360_set_runtime_hooks"),
              setterAddr < dataSeg.vmaddr else {
            throw Failure(reason: "parse-back: exports do not resolve")
        }
        let dataSize = 48 + 16 * dispatchCount
        let data = [UInt8](try readExact(handle,
                                         offset: dataSeg.fileoff,
                                         count: dataSize))
        guard le64(data, 0) == 0, le64(data, 8) == 0,
              le64(data, 16) == 0 else {
            throw Failure(reason: "parse-back: hook slots not null")
        }
        guard le32(data, 24) == titleMagic,
              le32(data, 28) == titleVersion,
              le32(data, 32) == entry, le32(data, 36) == imageBase,
              Int(le32(data, 40)) == dispatchCount,
              Int(le32(data, 44)) == externalCount else {
            throw Failure(reason: "parse-back: title_info mismatch")
        }
        var previous: UInt32 = 0
        var rangeBodies = 0
        for i in 0..<dispatchCount {
            let guest = le32(data, 48 + 16 * i)
            let end = le32(data, 48 + 16 * i + 4)
            let textOffset = Int(le64(data, 48 + 16 * i + 8))
            guard i == 0 || guest > previous,
                  textOffset >= 0, textOffset < text.vmsize else {
                throw Failure(
                    reason: "parse-back: dispatch not sorted/in range")
            }
            guard end == 0 || (end > guest && end % 4 == 0) else {
                throw Failure(
                    reason: "parse-back: dispatch row "
                        + "\(String(guest, radix: 16)) bad "
                        + "endGuestAddr \(String(end, radix: 16)) "
                        + "(must be 0 or 4-aligned past guestAddr)")
            }
            if end > guest { rangeBodies += 1 }
            previous = guest
        }
        return rangeBodies
    }

    // MARK: - imports.bin

    /// Write Documents/imports.bin in the guest runtime format
    /// (guest/README.md, parser ax360rt_runtime.c): 32-byte
    /// header {magic "AXIM", version=1, count, entrySize=32,
    /// stringTableOffset, stringTableSize, reserved, reserved},
    /// 32-byte entries {thunk, ordinal, flags(bit0=isFunction),
    /// libraryOffset, libraryLength, nameOffset, nameLength,
    /// reserved} sorted strictly by thunk (duplicates deduped,
    /// function/non-empty-name wins), then a NUL-terminated
    /// string table (offsets relative to table start). Returns
    /// the record count, nil on invalid input/write failure —
    /// never write a file the runtime would reject.
    static func writeImportsBin(records: [ImportRecord]) -> Int? {
        guard let docs = docsURL(), records.count <= 65536
        else { return nil }
        var byThunk: [UInt32: ImportRecord] = [:]
        for record in records {
            guard record.thunk != 0, !record.library.isEmpty,
                  record.library.utf8.allSatisfy(
                    { $0 >= 0x20 && $0 <= 0x7E }),
                  record.name.utf8.allSatisfy(
                    { $0 >= 0x20 && $0 <= 0x7E })
            else { return nil }
            if let existing = byThunk[record.thunk] {
                let better = (record.isFunction
                                && !existing.isFunction)
                    || (record.isFunction == existing.isFunction
                        && existing.name.isEmpty
                        && !record.name.isEmpty)
                if !better { continue }
            }
            byThunk[record.thunk] = record
        }
        let sorted = byThunk.values.sorted { $0.thunk < $1.thunk }
        var strings = Data()
        var offsets: [String: Int] = [:]
        func intern(_ text: String) -> Int {
            if let existing = offsets[text] { return existing }
            let offset = strings.count
            offsets[text] = offset
            strings.append(contentsOf: Array(text.utf8))
            strings.append(0)
            return offset
        }
        for record in sorted {
            _ = intern(record.library)
            _ = intern(record.name)
        }
        var out = Data()
        append32(&out, importsMagic)
        append32(&out, 1)
        append32(&out, UInt32(sorted.count))
        append32(&out, 32)
        append32(&out, UInt32(32 + 32 * sorted.count))
        append32(&out, UInt32(strings.count))
        append32(&out, 0)
        append32(&out, 0)
        for record in sorted {
            append32(&out, record.thunk)
            append32(&out, record.ordinal)
            append32(&out, record.isFunction ? 1 : 0)
            append32(&out, UInt32(offsets[record.library] ?? 0))
            append32(&out, UInt32(record.library.utf8.count))
            append32(&out, UInt32(offsets[record.name] ?? 0))
            append32(&out, UInt32(record.name.utf8.count))
            append32(&out, record.valueAddress)
        }
        out.append(strings)
        do {
            try out.write(to: docs.appendingPathComponent("imports.bin"),
                          options: .atomic)
            return sorted.count
        } catch {
            return nil
        }
    }
}
