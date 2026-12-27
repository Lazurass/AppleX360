import Foundation

/// HLE groundwork: XEX import-library parsing (optional header
/// 0x000103FF) + loud named stubs in Documents/hle.c.
///
/// Format (big-endian, per public XEX2 documentation):
///   opt header data: u32 section_size, u32 string_table_size,
///   u32 library_count, then string_table_size bytes of NUL-terminated
///   library names, each padded to a 4-byte boundary.
///   Then per library: u32 size, 20-byte next-import digest, u32 id,
///   u32 version, u32 version_min, u16 name_index, u16 count,
///   then count u32 guest slot addresses (descriptor+thunk pairs).
///   The first big-endian word at each thunk address in the decrypted
///   PE is the import record: type<<24 | lib<<16 | ordinal
///   (type 0 = variable, 1 = function).
///
/// Imports are by ordinal only — no name table is bundled or guessed,
/// so stubs are named hle_<library>_<ordinal>. Every stub logs loudly
/// and aborts; real HLE replaces them one by one. No fake returns.
/// Stubs are weak symbols (a real HLE definition wins at link time);
/// with weakStubs (bring-up only, default off) they log once and
/// return 0 instead of aborting — never a release claim.
enum Hle {
    struct Import {
        let library: String
        let ordinal: UInt32
        let type: UInt32          // 0 variable, 1 function, else unknown
        let thunkAddress: UInt32  // guest VA of thunk (fn) / slot (var)
        var valueAddress: UInt32 = 0  // descriptor slot for functions
        var isFunction: Bool { type == 1 }
        var stubName: String {
            "hle_\(Hle.sanitize(library))_\(ordinal)"
        }
    }

    struct Library {
        let name: String
        let id: UInt32
        let version: UInt32
        let minVersion: UInt32
        let imports: [Import]
    }

    struct Result {
        let libraries: [Library]
        let hleBytes: Int
        let hlePath: String
        var weakStubs: Bool = false
        var totalImports: Int { libraries.reduce(0) { $0 + $1.imports.count } }
        var functionImports: Int {
            libraries.reduce(0) { $0 + $1.imports.filter { $0.isFunction }.count }
        }
        var variableImports: Int { totalImports - functionImports }
        /// Guest thunk addresses hle.c defines sub_ wrappers for, so
        /// runtime.c must not also emit generic stubs for them.
        var functionThunkAddresses: Set<UInt32> {
            Set(libraries.flatMap { $0.imports.filter { $0.isFunction }
                .map { $0.thunkAddress } })
        }
    }

    static func sanitize(_ name: String) -> String {
        var out = String(name.map {
            $0.isLetter || $0.isNumber || $0 == "_" ? $0 : "_"
        })
        if out.isEmpty || out.first!.isNumber { out = "_" + out }
        return out
    }

    static func versionString(_ value: UInt32) -> String {
        // xex2_version bitfields after BE read: major:4 minor:4
        // build:16 qfe:8.
        let major = (value >> 28) & 0xF
        let minor = (value >> 24) & 0xF
        let build = (value >> 8) & 0xFFFF
        let qfe = value & 0xFF
        return "\(major).\(minor).\(build).\(qfe)"
    }

    /// Parse import libraries from the extracted XEX header, resolving
    /// ordinal/type from thunk records inside the decrypted PE.
    /// Returns [] when the header is absent or malformed (logged by
    /// caller via count) — never guesses.
    static func parseImports(xexURL: URL, peData: Data,
                             pe: PeInfo.Info) -> [Library] {
        guard let handle = try? FileHandle(forReadingFrom: xexURL),
              let head = try? handle.read(upToCount: 1024 * 1024) else {
            return []
        }
        try? handle.close()
        let bytes = [UInt8](head)
        func be32(_ offset: Int) -> UInt32 {
            guard offset >= 0, bytes.count >= offset + 4 else { return 0 }
            return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16
                | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
        }
        func be16(_ offset: Int) -> UInt16 {
            guard offset >= 0, bytes.count >= offset + 2 else { return 0 }
            return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        }
        guard bytes.count >= 24,
              Array(bytes[0..<4]) == Array("XEX2".utf8) else { return [] }
        let headerCount = min(Int(be32(20)), 256)
        var importOffset = 0
        for index in 0..<headerCount {
            let at = 24 + index * 8
            if be32(at) == 0x000103FF { importOffset = Int(be32(at + 4)) }
        }
        guard importOffset > 0, importOffset + 12 <= bytes.count else {
            return []
        }
        let sectionSize = Int(be32(importOffset))
        let stringTableSize = Int(be32(importOffset + 4))
        let libraryCount = Int(be32(importOffset + 8))
        guard sectionSize >= 12, stringTableSize >= 0,
              libraryCount >= 0, libraryCount <= 64,
              importOffset + sectionSize <= bytes.count,
              12 + stringTableSize <= sectionSize else { return [] }

        // String table: NUL-terminated names, each 4-byte padded.
        var names: [String] = []
        var cursor = importOffset + 12
        let stringEnd = cursor + stringTableSize
        while cursor < stringEnd, names.count < 64 {
            var end = cursor
            while end < stringEnd, bytes[end] != 0 { end += 1 }
            names.append(String(bytes: bytes[cursor..<end],
                                encoding: .ascii) ?? "?")
            var next = end + 1 - (importOffset + 12)
            if next % 4 != 0 { next += 4 - next % 4 }
            cursor = importOffset + 12 + next
        }

        let imageBase = UInt32(truncatingIfNeeded: pe.imageBase)
        func wordAt(_ offset: Int) -> UInt32? {
            guard offset >= 0, offset + 4 <= peData.count else { return nil }
            return UInt32(peData[offset]) << 24
                | UInt32(peData[offset + 1]) << 16
                | UInt32(peData[offset + 2]) << 8
                | UInt32(peData[offset + 3])
        }
        // basefile.pe is the loaded (flat) image, but PE section
        // rawPointer may differ from virtualAddress, and sections
        // overlap (.text contains BINK etc). Try flat RVA first,
        // then every containing section; prefer a plausible record
        // (type 0/1, ordinal < 4096). Deadpool beta-50 read thunk
        // slots through the wrong mapping: all type!=1, garbage
        // ordinals like 65528.
        func thunkRecord(_ thunkVA: UInt32) -> UInt32 {
            guard thunkVA >= imageBase else { return 0 }
            let rva = thunkVA - imageBase
            var candidates: [UInt32] = []
            if let w = wordAt(Int(rva)) { candidates.append(w) }
            for section in pe.sections {
                let start = section.virtualAddress
                let span = max(section.virtualSize, section.rawSize)
                guard rva >= start, rva + 4 <= start + span,
                      rva - start + 4 <= section.rawSize else { continue }
                if let w = wordAt(Int(section.rawPointer + (rva - start))) {
                    candidates.append(w)
                }
            }
            func plausible(_ w: UInt32) -> Bool {
                (w >> 24) <= 1 && (w & 0xFFFF) < 4096
            }
            return candidates.first(where: plausible)
                ?? candidates.first ?? 0
        }

        var libraries: [Library] = []
        var libraryOffset = importOffset + 12 + stringTableSize
        let sectionEnd = importOffset + sectionSize
        while libraryOffset + 0x28 <= sectionEnd,
              libraries.count < libraryCount {
            let size = Int(be32(libraryOffset))
            guard size >= 0x28, libraryOffset + size <= sectionEnd else {
                break
            }
            let id = be32(libraryOffset + 0x18)
            let version = be32(libraryOffset + 0x1C)
            let minVersion = be32(libraryOffset + 0x20)
            let nameIndex = Int(be16(libraryOffset + 0x24)) & 0xFF
            let count = Int(be16(libraryOffset + 0x26))
            let name = nameIndex < names.count ? names[nameIndex]
                                               : "lib\(nameIndex)"
            // Slots come in pairs for functions: a type-0
            // descriptor slot (value address) followed by a
            // type-1 thunk slot with the same ordinal (Xenia
            // SetupLibraryImports). Variables are a lone type-0
            // slot. count counts slots, not imports (Deadpool:
            // xam 192 slots, xboxkrnl 338 slots).
            var imports: [Import] = []
            var index = 0
            while index < count {
                let at = libraryOffset + 0x28 + index * 4
                guard at + 4 <= libraryOffset + size else { break }
                let slot = be32(at)
                let record = thunkRecord(slot)
                let type = record >> 24
                let ordinal = record & 0xFFFF
                if type == 0, index + 1 < count {
                    let nextAt = at + 4
                    if nextAt + 4 <= libraryOffset + size {
                        let nextSlot = be32(nextAt)
                        let next = thunkRecord(nextSlot)
                        if next >> 24 == 1,
                           next & 0xFFFF == ordinal {
                            imports.append(Import(
                                library: name, ordinal: ordinal,
                                type: 1, thunkAddress: nextSlot,
                                valueAddress: slot))
                            index += 2
                            continue
                        }
                    }
                }
                imports.append(Import(
                    library: name, ordinal: ordinal, type: type,
                    thunkAddress: slot,
                    valueAddress: type == 0 ? slot : 0))
                index += 1
            }
            libraries.append(Library(name: name, id: id, version: version,
                                     minVersion: minVersion,
                                     imports: imports))
            libraryOffset += size
        }
        return libraries
    }

    /// Write Documents/hle.c: one loud stub per import, named by
    /// library + ordinal, plus sub_<thunk> wrappers so lifted direct
    /// calls land in the named stub. Call OFF the main thread.
    static func generate(libraries: [Library],
                         weakStubs: Bool = false) -> Result? {
        guard let docs = FileManager.default.urls(
            for: .documentDirectory, in: .userDomainMask).first else {
            return nil
        }
        func hex(_ value: UInt32) -> String { String(format: "%08x", value) }
        var text = """
        /* Generated by AppleX360 Hle.swift — kernel/XAM import stubs.
         * Imports are by ordinal (no name table bundled or guessed).
         * Every stub logs loudly and aborts; real HLE replaces these
         * one by one. No fake returns, no fake game. */
        #include "lifted.h"

        #ifndef APPLEX360_WEAK_STUBS
        #define APPLEX360_WEAK_STUBS \(weakStubs ? 1 : 0)
        #endif

        typedef struct {
            const char *library;
            uint32_t ordinal;
            uint32_t type;        /* 0 variable, 1 function */
            uint32_t thunk;       /* guest thunk address */
            void (*fn)(PPCContext *ctx, uint8_t *base);
        } AppleX360HleImport;

        static void __attribute__((unused)) applex360_hle_fatal(
                                        const char *library,
                                        uint32_t ordinal, uint32_t thunk) {
            fprintf(stderr,
                    "[applex360] HLE stub hit: %s ordinal %u thunk=0x%08x"
                    " — not implemented yet\\n",
                    library, ordinal, thunk);
            abort();
        }

        """
        var seenStubs: Set<String> = []
        var seenThunks: Set<UInt32> = []
        for library in libraries {
            text += "/* \(sanitize(library.name)) "
                + "v\(versionString(library.version)) "
                + "min v\(versionString(library.minVersion)) "
                + "id=0x\(hex(library.id)) "
                + "imports=\(library.imports.count) */\n"
            for imp in library.imports {
                if imp.isFunction {
                    if seenStubs.insert(imp.stubName).inserted {
                        text += "__attribute__((weak)) void "
                            + "\(imp.stubName)(PPCContext *ctx, "
                            + "uint8_t *base) {\n"
                            + "#if APPLEX360_WEAK_STUBS\n"
                            + "    static int warned; (void)base;\n"
                            + "    if (!warned) { warned = 1; "
                            + "fprintf(stderr, \"[applex360] weak HLE stub "
                            + "\(imp.stubName) returning 0 "
                            + "(bring-up only)\\n\"); }\n"
                            + "    ctx->r[3] = 0;\n"
                            + "#else\n"
                            + "    (void)ctx; (void)base;\n"
                            + "    applex360_hle_fatal(\""
                            + "\(sanitize(imp.library))\", \(imp.ordinal)u, "
                            + "0x\(hex(imp.thunkAddress))u);\n"
                            + "#endif\n}\n"
                    }
                    if seenThunks.insert(imp.thunkAddress).inserted {
                        text += "__attribute__((weak)) void "
                            + "sub_\(hex(imp.thunkAddress))"
                            + "(PPCContext *ctx, uint8_t *base) {\n"
                            + "    \(imp.stubName)(ctx, base);\n}\n"
                    }
                } else {
                    // Variable import: loader must patch the guest slot
                    // with the export address; not done yet, loud in
                    // the table below instead of faking a value.
                    text += "/* variable import \(imp.stubName) "
                        + "thunk=0x\(hex(imp.thunkAddress)) "
                        + "type=\(imp.type) — slot patching not built */\n"
                }
            }
        }
        text += "\nconst AppleX360HleImport applex360_hle_imports[] = {\n"
        for library in libraries {
            for imp in library.imports {
                let fn = imp.isFunction ? imp.stubName : "NULL"
                text += "    { \"\(sanitize(imp.library))\", "
                    + "\(imp.ordinal)u, \(imp.type)u, "
                    + "0x\(hex(imp.thunkAddress))u, \(fn) },\n"
            }
        }
        text += """
        };
        const size_t applex360_hle_import_count =
            sizeof(applex360_hle_imports) / sizeof(applex360_hle_imports[0]);

        """
        let url = docs.appendingPathComponent("hle.c")
        let data = Data(text.utf8)
        guard (try? data.write(to: url)) != nil else { return nil }
        return Result(libraries: libraries, hleBytes: data.count,
                      hlePath: url.path, weakStubs: weakStubs)
    }
}

// rebuild
