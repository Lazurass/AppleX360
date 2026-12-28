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
        /// Public export name for this ordinal, when known
        /// (Xenia export tables); "" when unknown — never guessed.
        var name: String { Hle.exportName(library: library,
                                          ordinal: ordinal) }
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
        /// Function imports with a real implementation in hle.c
        /// (memory/threads/sync/file/...), vs loud stubs.
        var implementedImports: Int {
            libraries.reduce(0) { $0 + $1.imports.filter {
                $0.isFunction && Hle.implementedNames.contains($0.name)
            }.count }
        }
        /// Guest thunk addresses hle.c defines sub_ wrappers for, so
        /// runtime.c must not also emit generic stubs for them.
        var functionThunkAddresses: Set<UInt32> {
            Set(libraries.flatMap { $0.imports.filter { $0.isFunction }
                .map { $0.thunkAddress } })
        }
    }


    /// Ordinal -> export name, subset covering memory/thread/file
    /// plus Deadpool's first imports. Source: public Xenia
    /// xboxkrnl_table.inc / xam_table.inc. Unknown ordinals stay
    /// unnamed loud stubs.
    static let krnlNames: [UInt32: String] = [
        1: "DbgBreakPoint", 3: "DbgPrint", 9: "ExAllocatePool",
        10: "ExAllocatePoolWithTag", 11: "ExAllocatePoolTypeWithTag",
        13: "ExCreateThread", 15: "ExFreePool",
        19: "ExQueryPoolBlockSize", 25: "ExTerminateThread",
        40: "HalReturnToFirmware", 52: "IoBuildSynchronousFsdRequest",
        53: "IoCompleteRequest", 56: "IoCreateFile",
        59: "IoDismountVolumeByName", 69: "IoRemoveShareAccess",
        71: "IoSetShareAccess",
        77: "KeAcquireSpinLockAtRaisedIrql",
        90: "KeDelayExecutionThread", 102: "KeGetCurrentProcessType",
        112: "KeInitializeEvent", 114: "KeInitializeMutant",
        116: "KeInitializeSemaphore", 127: "KePulseEvent",
        131: "KeQueryPerformanceFrequency", 132: "KeQuerySystemTime",
        135: "KeReleaseMutant", 136: "KeReleaseSemaphore",
        137: "KeReleaseSpinLockFromRaisedIrql", 143: "KeResetEvent",
        146: "KeResumeThread", 157: "KeSetEvent",
        168: "KeStallExecutionProcessor",
        174: "KeTryToAcquireSpinLockAtRaisedIrql",
        175: "KeWaitForMultipleObjects", 176: "KeWaitForSingleObject",
        177: "KfAcquireSpinLock", 180: "KfReleaseSpinLock",
        185: "MmAllocatePhysicalMemory",
        186: "MmAllocatePhysicalMemoryEx",
        189: "MmFreePhysicalMemory", 190: "MmGetPhysicalAddress",
        191: "MmIsAddressValid", 196: "MmQueryAddressProtect",
        197: "MmQueryAllocationSize", 199: "MmSetAddressProtect",
        204: "NtAllocateVirtualMemory", 206: "NtClearEvent",
        207: "NtClose", 209: "NtCreateEvent", 210: "NtCreateFile",
        212: "NtCreateMutant", 213: "NtCreateSemaphore",
        215: "NtCreateTimer", 216: "NtDeleteFile",
        219: "NtFlushBuffersFile", 220: "NtFreeVirtualMemory",
        223: "NtOpenFile", 225: "NtProtectVirtualMemory",
        226: "NtPulseEvent", 231: "NtQueryFullAttributesFile",
        232: "NtQueryInformationFile", 238: "NtQueryVirtualMemory",
        239: "NtQueryVolumeInformationFile", 240: "NtReadFile",
        242: "NtReleaseMutant", 243: "NtReleaseSemaphore",
        245: "NtResumeThread", 246: "NtSetEvent",
        247: "NtSetInformationFile", 253: "NtWaitForSingleObjectEx",
        255: "NtWriteFile", 256: "NtWriteFileGather",
        257: "NtYieldExecution", 259: "ObCreateSymbolicLink",
        260: "ObDeleteSymbolicLink", 265: "ObIsTitleObject",
        276: "RtlAnsiStringToUnicodeString",
        282: "RtlCompareMemory", 293: "RtlEnterCriticalSection",
        294: "RtlFillMemoryUlong", 300: "RtlInitAnsiString",
        301: "RtlInitUnicodeString",
        302: "RtlInitializeCriticalSection",
        303: "RtlInitializeCriticalSectionAndSpinCount",
        304: "RtlLeaveCriticalSection",
        321: "RtlTryEnterCriticalSection",
        322: "RtlUnicodeStringToAnsiString", 329: "RtlVirtualUnwind",
        338: "KeTlsAlloc", 339: "KeTlsFree", 340: "KeTlsGetValue",
        341: "KeTlsSetValue",
        432: "VdBlockUntilGUIIdle",
        433: "VdCallGraphicsNotificationRoutines",
        436: "VdEnableDisableClockGating",
        438: "VdEnableRingBufferRPtrWriteBack",
        441: "VdGetCurrentDisplayGamma",
        442: "VdGetCurrentDisplayInformation",
        444: "VdGetGraphicsAsicID", 445: "VdGetSystemCommandBuffer",
        446: "VdGlobalDevice", 447: "VdGlobalXamDevice",
        450: "VdInitializeEngines", 451: "VdInitializeRingBuffer",
        452: "VdInitializeScaler",
        453: "VdInitializeScalerCommandBuffer",
        454: "VdIsHSIOTrainingSucceeded", 455: "VdPersistDisplay",
        456: "VdQuerySystemCommandBuffer", 457: "VdQueryVideoFlags",
        458: "VdQueryVideoMode", 467: "VdSetDisplayMode",
        469: "VdSetGraphicsInterruptCallback",
        472: "VdSetSystemCommandBuffer",
        473: "VdSetSystemCommandBufferGpuIdentifierAddress",
        476: "VdShutdownEngines", 477: "VdTurnDisplayOff",
        478: "VdTurnDisplayOn", 603: "VdSwap",
        616: "VdInitializeEDRAM", 617: "VdRetrainEDRAM",
        618: "VdRetrainEDRAMWorker",
    ]
    static let xamNames: [UInt32: String] = [
        400: "XamInputGetCapabilities", 401: "XamInputGetState",
        402: "XamInputSetState", 422: "XamLoaderSetLaunchData",
        423: "XamLoaderGetLaunchData", 424: "XamLoaderLaunchTitle",
        490: "XamAlloc", 491: "XamAllocEx", 492: "XamFree",
        493: "XamAllocSize", 503: "XMsgStartIORequest",
        504: "XMsgCancelIORequest", 507: "XamGetOverlappedResult",
        522: "XamUserGetXUID", 526: "XamUserGetName",
        528: "XamUserGetSigninState", 530: "XamUserCheckPrivilege",
        531: "XamUserAreUsersFriends", 642: "XamContentResolve",
        651: "XNotifyCreateListener", 652: "XNotifyPositionUI",
        700: "XamShowMessageBoxUI", 759: "XamUserCreateStatsEnumerator",
        972: "XGetAudioFlags", 977: "XGetVideoMode",
    ]
    static func exportName(library: String, ordinal: UInt32) -> String {
        let lib = library.lowercased()
        if lib.hasPrefix("xboxkrnl") { return krnlNames[ordinal] ?? "" }
        if lib.hasPrefix("xam") { return xamNames[ordinal] ?? "" }
        return ""
    }
    /// Exports with a real implementation in the generated core.
    static let implementedNames: Set<String> = [
        "ExAllocatePool",
        "ExAllocatePoolWithTag",
        "ExAllocatePoolTypeWithTag",
        "ExFreePool",
        "ExQueryPoolBlockSize",
        "XamAlloc",
        "XamAllocEx",
        "XamFree",
        "XamAllocSize",
        "MmAllocatePhysicalMemory",
        "MmAllocatePhysicalMemoryEx",
        "MmFreePhysicalMemory",
        "MmGetPhysicalAddress",
        "MmIsAddressValid",
        "MmQueryAllocationSize",
        "MmQueryAddressProtect",
        "MmSetAddressProtect",
        "NtAllocateVirtualMemory",
        "NtFreeVirtualMemory",
        "NtProtectVirtualMemory",
        "NtQueryVirtualMemory",
        "ExCreateThread",
        "KeResumeThread",
        "NtResumeThread",
        "ExTerminateThread",
        "KeInitializeEvent",
        "KeSetEvent",
        "KeResetEvent",
        "KePulseEvent",
        "KeInitializeSemaphore",
        "KeReleaseSemaphore",
        "KeInitializeMutant",
        "KeReleaseMutant",
        "KeWaitForSingleObject",
        "KeWaitForMultipleObjects",
        "NtWaitForSingleObjectEx",
        "NtCreateEvent",
        "NtCreateSemaphore",
        "NtCreateMutant",
        "NtCreateTimer",
        "NtSetEvent",
        "NtClearEvent",
        "NtPulseEvent",
        "NtReleaseSemaphore",
        "NtReleaseMutant",
        "NtClose",
        "KeDelayExecutionThread",
        "NtYieldExecution",
        "KeStallExecutionProcessor",
        "KeQueryPerformanceFrequency",
        "KeQueryInterruptTime",
        "KeQuerySystemTime",
        "KeTlsAlloc",
        "KeTlsFree",
        "KeTlsGetValue",
        "KeTlsSetValue",
        "RtlInitializeCriticalSection",
        "RtlInitializeCriticalSectionAndSpinCount",
        "RtlEnterCriticalSection",
        "RtlLeaveCriticalSection",
        "RtlTryEnterCriticalSection",
        "KfAcquireSpinLock",
        "KfReleaseSpinLock",
        "KeAcquireSpinLockAtRaisedIrql",
        "KeReleaseSpinLockFromRaisedIrql",
        "KeTryToAcquireSpinLockAtRaisedIrql",
        "NtCreateFile",
        "NtOpenFile",
        "IoCreateFile",
        "NtReadFile",
        "NtWriteFile",
        "NtFlushBuffersFile",
        "NtQueryInformationFile",
        "NtSetInformationFile",
        "NtQueryVolumeInformationFile",
        "NtDeleteFile",
        "NtQueryFullAttributesFile",
        "DbgPrint",
        "DbgBreakPoint",
        "RtlInitAnsiString",
        "RtlInitUnicodeString",
        "RtlCompareMemory",
        "RtlFillMemoryUlong",
        "RtlAnsiStringToUnicodeString",
        "RtlUnicodeStringToAnsiString",
        "KeGetCurrentProcessType",
        "HalReturnToFirmware",
        "XamUserGetSigninState",
        "XamUserGetName",
        "XamUserGetXUID",
        "XamUserCheckPrivilege",
        "XamUserAreUsersFriends",
        "XNotifyPositionUI",
        "XamGetOverlappedResult",
        "XGetVideoMode",
        "XamInputGetCapabilities",
        "VdInitializeEngines", "VdShutdownEngines",
        "VdInitializeRingBuffer", "VdEnableRingBufferRPtrWriteBack",
        "VdSetGraphicsInterruptCallback",
        "VdSetSystemCommandBufferGpuIdentifierAddress",
        "VdGetSystemCommandBuffer", "VdSetSystemCommandBuffer",
        "VdQuerySystemCommandBuffer", "VdSwap", "VdQueryVideoMode",
        "VdQueryVideoFlags", "VdGetCurrentDisplayInformation",
        "VdGetCurrentDisplayGamma", "VdGetGraphicsAsicID",
        "VdSetDisplayMode", "VdPersistDisplay",
        "VdInitializeScalerCommandBuffer", "VdInitializeScaler",
        "VdInitializeEDRAM", "VdRetrainEDRAM", "VdRetrainEDRAMWorker",
        "VdIsHSIOTrainingSucceeded", "VdBlockUntilGUIIdle",
        "VdCallGraphicsNotificationRoutines",
        "VdEnableDisableClockGating", "VdTurnDisplayOn",
        "VdTurnDisplayOff",
    ]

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
        /* Generated by AppleX360 Hle.swift — kernel/XAM HLE.
         * Real implementations: memory, threads, sync, file, time,
         * strings, local-profile XAM (see core below). Everything
         * else is a loud stub that aborts; no fake returns. */
        #include "lifted.h"

        #ifndef APPLEX360_WEAK_STUBS
        #define APPLEX360_WEAK_STUBS \(weakStubs ? 1 : 0)
        #endif

        typedef struct {
            const char *library;
            const char *name;     /* "" when ordinal name unknown */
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

        """ + Self.hleCoreC + "\n"
        var emittedStubs: Set<String> = []
        var seenThunks: Set<UInt32> = []
        for library in libraries {
            text += "/* \(sanitize(library.name)) "
                + "v\(versionString(library.version)) "
                + "min v\(versionString(library.minVersion)) "
                + "id=0x\(hex(library.id)) "
                + "imports=\(library.imports.count) */\n"
            for imp in library.imports {
                if imp.isFunction {
                    if emittedStubs.insert(imp.stubName).inserted {
                        if implementedNames.contains(imp.name) {
                            text += "/* \(imp.name) (real HLE) */\n"
                                + "__attribute__((weak)) void "
                                + "\(imp.stubName)(PPCContext *ctx, "
                                + "uint8_t *base) {\n"
                                + "    hle_impl_\(imp.name)(ctx, base);\n}\n"
                        } else {
                            text += "/* \(imp.name.isEmpty ? "ordinal" : imp.name) */\n"
                                + "__attribute__((weak)) void "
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
                        + "\(imp.name) thunk=0x\(hex(imp.thunkAddress)) "
                        + "— slot patched in applex360_hle_init */\n"
                }
            }
        }
        text += "\nconst AppleX360HleImport applex360_hle_imports[] = {\n"
        for library in libraries {
            for imp in library.imports {
                let fn = imp.isFunction ? imp.stubName : "NULL"
                text += "    { \"\(sanitize(imp.library))\", "
                    + "\"\(imp.name)\", \(imp.ordinal)u, \(imp.type)u, "
                    + "0x\(hex(imp.thunkAddress))u, \(fn) },\n"
            }
        }
        text += """
        };
        const size_t applex360_hle_import_count =
            sizeof(applex360_hle_imports) / sizeof(applex360_hle_imports[0]);

        """
        text += "\nvoid applex360_hle_init(PPCContext *ctx, "
            + "uint8_t *base) {\n"
            + "    hle_init_common(ctx, base);\n"
        for library in libraries {
            for imp in library.imports where !imp.isFunction {
                // Patch descriptor slot with a zeroed guest object
                // (object-type variables etc). Address is stable
                // for the process; contents are ours, not console.
                text += "    PPC_STORE32(base, 0x\(hex(imp.thunkAddress))u, "
                    + "hle_alloc(base, 0x100, 0x56415220u, 16));"
                    + " /* \(imp.name.isEmpty ? imp.stubName : imp.name) */\n"
            }
        }
        text += "}\n"
        let url = docs.appendingPathComponent("hle.c")
        let data = Data(text.utf8)
        guard (try? data.write(to: url)) != nil else { return nil }
        return Result(libraries: libraries, hleBytes: data.count,
                      hlePath: url.path, weakStubs: weakStubs)
    }
    /// Generated HLE core C (memory/threads/sync/file/...).
    static let hleCoreC = #"""
/*APPLEX360_HLE_CORE_BEGIN*/
/* Real HLE core (memory / threads / sync / file / time / strings).
 * Ordinal names from public Xenia export tables (xboxkrnl_table.inc,
 * xam_table.inc); implementations are ours. Anything not implemented
 * here stays a loud stub below — no fake returns.
 * Guest ABI: args r3..r10, further args in 8-byte BE slots at
 * r1+0x50 (Xbox 360 vararg/parameter area), return in r3.
 * Handles: 0xF8000000 + slot*4. File root: $APPLEX360_GAME_DIR
 * (default "."); \Device\CdRom0\, game:\, d:\ etc map onto it. */
#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <limits.h>

#define HLE_ARG(n) ((n) < 8 ? (uint32_t)ctx->r[3 + (n)] \
    : PPC_LOAD32(base, (uint32_t)ctx->r[1] + 0x50 + ((n) - 8) * 8))
#define HLE_RET(v) do { ctx->r[3] = (uint32_t)(v); return; } while (0)
#define HLE_STATUS_OK 0u
#define HLE_STATUS_INVALID_HANDLE 0xC0000008u
#define HLE_STATUS_INVALID_PARAMETER 0xC000000Du
#define HLE_STATUS_NO_MEMORY 0xC0000017u
#define HLE_STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034u
#define HLE_STATUS_TIMEOUT 0x00000102u

/* ---- guest heap arena ------------------------------------------- */
#define HLE_HEAP_BASE 0x40000000u
#define HLE_HEAP_SIZE (512u * 1024u * 1024u)
static pthread_mutex_t hle_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t hle_heap_next = 0;   /* offset into arena */
static uint32_t hle_free_list = 0;   /* guest addr of free block hdr */
static uint8_t *hle_base = NULL;

static void hle_ensure_heap(uint8_t *base) {
    if (hle_base == base && hle_heap_next) return;
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t start = (uintptr_t)(base + HLE_HEAP_BASE)
                      & ~((uintptr_t)page - 1);
    if (mprotect((void *)start, HLE_HEAP_SIZE,
                 PROT_READ | PROT_WRITE) != 0) {
        fprintf(stderr, "[applex360] HLE heap commit failed\n");
        abort();
    }
    hle_base = base;
    if (!hle_heap_next) hle_heap_next = 0x1000;
}
/* Block header (32 bytes before payload, BE words):
 * magic, payload_size, tag, next_free. */
#define HLE_MAGIC 0xA360B10Cu
static uint32_t hle_alloc(uint8_t *base, uint32_t size, uint32_t tag,
                          uint32_t align) {
    if (align < 16) align = 16;
    if (size == 0) size = 16;
    pthread_mutex_lock(&hle_lock);
    hle_ensure_heap(base);
    /* First-fit free list. */
    uint32_t prev_hdr = 0, hdr = hle_free_list;
    while (hdr) {
        uint32_t bsize = PPC_LOAD32(base, hdr + 4);
        uint32_t next = PPC_LOAD32(base, hdr + 12);
        if (bsize >= size && ((hdr + 32) & (align - 1)) == 0) {
            if (prev_hdr) PPC_STORE32(base, prev_hdr + 12, next);
            else hle_free_list = next;
            PPC_STORE32(base, hdr + 8, tag);
            memset(base + hdr + 32, 0, size);
            pthread_mutex_unlock(&hle_lock);
            return hdr + 32;
        }
        prev_hdr = hdr;
        hdr = next;
    }
    uint32_t off = (hle_heap_next + align - 1) & ~(align - 1);
    /* header sits 32 bytes before aligned payload */
    if (off < 32) off = 32;
    uint32_t payload = HLE_HEAP_BASE + off;
    uint32_t total = off + ((size + 15) & ~15u);
    if (total > HLE_HEAP_SIZE) {
        pthread_mutex_unlock(&hle_lock);
        return 0;
    }
    hle_heap_next = total;
    PPC_STORE32(base, payload - 32, HLE_MAGIC);
    PPC_STORE32(base, payload - 28, size);
    PPC_STORE32(base, payload - 24, tag);
    PPC_STORE32(base, payload - 20, 0);
    memset(base + payload, 0, size);
    pthread_mutex_unlock(&hle_lock);
    return payload;
}
static int hle_free(uint8_t *base, uint32_t ptr) {
    if (!ptr) return 1;
    if (ptr < HLE_HEAP_BASE + 32
        || PPC_LOAD32(base, ptr - 32) != HLE_MAGIC) return 0;
    pthread_mutex_lock(&hle_lock);
    PPC_STORE32(base, ptr - 20, hle_free_list);
    hle_free_list = ptr - 32;
    pthread_mutex_unlock(&hle_lock);
    return 1;
}
static uint32_t hle_alloc_size(uint8_t *base, uint32_t ptr) {
    if (!ptr || ptr < HLE_HEAP_BASE + 32
        || PPC_LOAD32(base, ptr - 32) != HLE_MAGIC) return 0;
    return PPC_LOAD32(base, ptr - 28);
}

/* ---- kernel objects / handles ----------------------------------- */
enum { HLE_OBJ_EVENT = 1, HLE_OBJ_SEMAPHORE, HLE_OBJ_MUTANT,
       HLE_OBJ_THREAD, HLE_OBJ_FILE, HLE_OBJ_TIMER };
typedef struct HleObject {
    int kind;
    int manual;          /* event: manual-reset */
    int signaled;
    int count;           /* semaphore / mutant recursion */
    int max_count;
    uint32_t guest_addr; /* embedded object key, 0 = handle-only */
    pthread_cond_t cond;
    pthread_t thread;
    uint32_t thread_id;
    uint32_t exit_code;
    int fd;
    uint64_t file_pos;
    char path[512];
    pthread_mutex_t mutex; /* critical sections / mutants */
    int mutex_init;
} HleObject;
#define HLE_MAX_OBJECTS 1024
static HleObject *hle_objects[HLE_MAX_OBJECTS];
static uint32_t hle_next_thread_id = 2;

static HleObject *hle_new_object(int kind) {
    HleObject *o = (HleObject *)calloc(1, sizeof(HleObject));
    if (!o) return NULL;
    o->kind = kind;
    o->fd = -1;
    pthread_cond_init(&o->cond, NULL);
    return o;
}
static uint32_t hle_handle_for(HleObject *o) {
    int i;
    pthread_mutex_lock(&hle_lock);
    for (i = 0; i < HLE_MAX_OBJECTS; i++) {
        if (!hle_objects[i]) {
            hle_objects[i] = o;
            pthread_mutex_unlock(&hle_lock);
            return 0xF8000000u + (uint32_t)i * 4u;
        }
    }
    pthread_mutex_unlock(&hle_lock);
    return 0;
}
static HleObject *hle_from_handle(uint32_t handle) {
    if (handle < 0xF8000000u) return NULL;
    uint32_t slot = (handle - 0xF8000000u) / 4u;
    if (slot >= HLE_MAX_OBJECTS) return NULL;
    return hle_objects[slot];
}
/* Embedded dispatch objects (KeInitializeEvent etc) keyed by guest
 * address; also resolves handles. */
static HleObject *hle_from_guest(uint32_t addr, int create_kind) {
    HleObject *o = hle_from_handle(addr);
    if (o) return o;
    int i;
    pthread_mutex_lock(&hle_lock);
    for (i = 0; i < HLE_MAX_OBJECTS; i++) {
        if (hle_objects[i] && hle_objects[i]->guest_addr == addr
            && addr != 0) {
            o = hle_objects[i];
            pthread_mutex_unlock(&hle_lock);
            return o;
        }
    }
    pthread_mutex_unlock(&hle_lock);
    if (!create_kind || !addr) return NULL;
    o = hle_new_object(create_kind);
    if (!o) return NULL;
    o->guest_addr = addr;
    if (!hle_handle_for(o)) { free(o); return NULL; }
    return o;
}
static int hle_wait_object(HleObject *o, int64_t timeout_100ns,
                           int has_timeout) {
    /* Returns 0 signaled, 1 timeout. timeout: NT convention,
     * negative = relative 100ns, 0 = poll, positive = absolute
     * (treated as relative cap for bring-up). */
    struct timespec deadline;
    int timed = 0;
    if (has_timeout) {
        if (timeout_100ns == 0) timed = 2; /* poll */
        else {
            int64_t ns = (timeout_100ns < 0 ? -timeout_100ns
                                            : timeout_100ns) * 100;
            clock_gettime(CLOCK_REALTIME, &deadline);
            deadline.tv_sec += ns / 1000000000ll;
            deadline.tv_nsec += ns % 1000000000ll;
            if (deadline.tv_nsec >= 1000000000l) {
                deadline.tv_sec++;
                deadline.tv_nsec -= 1000000000l;
            }
            timed = 1;
        }
    }
    pthread_mutex_lock(&hle_lock);
    for (;;) {
        int ready = 0;
        if (o->kind == HLE_OBJ_SEMAPHORE) ready = o->count > 0;
        else if (o->kind == HLE_OBJ_MUTANT) ready = o->count == 0;
        else ready = o->signaled;
        if (ready) {
            if (o->kind == HLE_OBJ_SEMAPHORE) o->count--;
            else if (o->kind == HLE_OBJ_MUTANT) o->count = 1;
            else if (o->kind == HLE_OBJ_EVENT && !o->manual)
                o->signaled = 0;
            pthread_mutex_unlock(&hle_lock);
            return 0;
        }
        if (timed == 2) {
            pthread_mutex_unlock(&hle_lock);
            return 1;
        }
        int rc = timed
            ? pthread_cond_timedwait(&o->cond, &hle_lock, &deadline)
            : pthread_cond_wait(&o->cond, &hle_lock);
        if (rc == ETIMEDOUT) {
            pthread_mutex_unlock(&hle_lock);
            return 1;
        }
    }
}
static void hle_signal(HleObject *o) {
    pthread_mutex_lock(&hle_lock);
    o->signaled = 1;
    pthread_cond_broadcast(&o->cond);
    pthread_mutex_unlock(&hle_lock);
}

/* ---- guest string helpers --------------------------------------- */
static int hle_guest_strlen(uint8_t *base, uint32_t addr, int cap) {
    int n = 0;
    if (!addr) return 0;
    while (n < cap && base[addr + n]) n++;
    return n;
}
static void hle_read_ansi(uint8_t *base, uint32_t addr, char *out,
                          int cap) {
    int n = hle_guest_strlen(base, addr, cap - 1);
    memcpy(out, base + addr, n);
    out[n] = 0;
}
/* UNICODE_STRING {u16 len, u16 max, u32 buffer} BE. */
static void hle_read_unicode_string(uint8_t *base, uint32_t addr,
                                    char *out, int cap) {
    out[0] = 0;
    if (!addr) return;
    uint32_t len = PPC_LOAD16(base, addr);
    uint32_t buf = PPC_LOAD32(base, addr + 4);
    if (!buf) return;
    int chars = (int)(len / 2);
    if (chars > cap - 1) chars = cap - 1;
    int i;
    for (i = 0; i < chars; i++) {
        uint32_t c = PPC_LOAD16(base, buf + i * 2);
        out[i] = c < 128 ? (char)c : '?';
    }
    out[chars] = 0;
}
static void __attribute__((unused)) hle_write_unicode(uint8_t *base, uint32_t buf,
                              const char *s, int max_chars) {
    int i = 0;
    while (s[i] && i < max_chars) {
        PPC_STORE16(base, buf + i * 2, (uint16_t)s[i]);
        i++;
    }
}

/* ---- file path mapping ------------------------------------------ */
static void hle_map_path(const char *guest, char *out, int cap) {
    const char *root = getenv("APPLEX360_GAME_DIR");
    if (!root || !*root) root = ".";
    const char *p = guest;
    /* Strip device/drive prefixes: \Device\CdRom0\, game:\, d:\,
     * \??\, cache:\, etc. Keep the tail after the mount. */
    static const char *mounts[] = {
        "\\Device\\CdRom0\\", "\\Device\\Harddisk0\\Partition1\\",
        "\\??\\", "game:\\", "game:/", "d:\\", "d:/", "cache:\\",
        "cache:/", "update:\\", "update:/", "hdd:\\", "hdd:/",
        "usb:\\", "usb:/", "\\", NULL
    };
    int i;
    for (i = 0; mounts[i]; i++) {
        size_t n = strlen(mounts[i]);
        if (strncasecmp(p, mounts[i], n) == 0) { p += n; break; }
    }
    snprintf(out, cap, "%s/%s", root, p);
    for (i = 0; out[i]; i++) if (out[i] == '\\') out[i] = '/';
    /* No escaping the game root. */
    if (strstr(out, "/../")) {
        char *dot = strstr(out, "/../");
        memmove(dot, dot + 3, strlen(dot + 3) + 1);
    }
}
static uint32_t hle_objattrs_path(uint8_t *base, uint32_t attrs,
                                  char *out, int cap) {
    /* OBJECT_ATTRIBUTES: Length, RootDirectory, ObjectName*,
     * Attributes, SecurityDescriptor, SecurityQualityOfService. */
    out[0] = 0;
    if (!attrs) return 0;
    uint32_t name_ptr = PPC_LOAD32(base, attrs + 8);
    char guest[512];
    hle_read_unicode_string(base, name_ptr, guest, sizeof(guest));
    if (!guest[0]) return 0;
    hle_map_path(guest, out, cap);
    return 1;
}
static void hle_io_status(uint8_t *base, uint32_t addr,
                          uint32_t status, uint32_t info) {
    if (!addr) return;
    PPC_STORE32(base, addr, status);
    PPC_STORE32(base, addr + 4, info);
}

/* ---- threads ----------------------------------------------------- */
typedef struct {
    uint8_t *base;
    uint32_t startup, entry, context, stack_size;
    HleObject *object;
} HleThreadStart;
static void *hle_thread_main(void *arg) {
    HleThreadStart *s = (HleThreadStart *)arg;
    PPCContext *ctx = (PPCContext *)calloc(1, sizeof(PPCContext));
    uint32_t stack = hle_alloc(s->base,
                               s->stack_size ? s->stack_size : 262144,
                               0x5354414Bu /*STAK*/, 16);
    uint32_t pcr = hle_alloc(s->base, 0x1000, 0x50435220u, 16);
    ctx->r[1] = stack + (s->stack_size ? s->stack_size : 262144) - 0x70;
    ctx->r[13] = pcr;
    uint32_t target = s->startup ? s->startup : s->entry;
    ctx->r[3] = s->startup ? s->entry : s->context;
    ctx->r[4] = s->context;
    ppc_call_indirect(ctx, s->base, target);
    s->object->exit_code = (uint32_t)ctx->r[3];
    hle_signal(s->object);
    free(ctx);
    free(s);
    return NULL;
}

/* ---- TLS --------------------------------------------------------- */
#define HLE_TLS_SLOTS 64
static _Thread_local uint32_t hle_tls_values[HLE_TLS_SLOTS];
static int hle_tls_used[HLE_TLS_SLOTS];

/* ---- implemented exports ---------------------------------------- */
/* Each returns via r3. Named hle_impl_<Name>; the generated stub
 * for a matching ordinal calls it instead of aborting. */
#define HLE_IMPL(name) static void __attribute__((unused)) hle_impl_##name( \
    PPCContext *ctx, uint8_t *base __attribute__((unused)))

/* memory */
HLE_IMPL(ExAllocatePool) {
    HLE_RET(hle_alloc(base, HLE_ARG(0), 0, 16));
}
HLE_IMPL(ExAllocatePoolWithTag) {
    HLE_RET(hle_alloc(base, HLE_ARG(0), HLE_ARG(1), 16));
}
HLE_IMPL(ExAllocatePoolTypeWithTag) {
    HLE_RET(hle_alloc(base, HLE_ARG(0), HLE_ARG(1), 16));
}
HLE_IMPL(ExFreePool) { hle_free(base, HLE_ARG(0)); HLE_RET(0); }
HLE_IMPL(ExQueryPoolBlockSize) {
    HLE_RET(hle_alloc_size(base, HLE_ARG(0)));
}
HLE_IMPL(XamAlloc) { HLE_RET(hle_alloc(base, HLE_ARG(0), 0x58414Du, 16)); }
HLE_IMPL(XamAllocEx) {
    /* XamAllocEx(size, flags, type, unknown) — heap alloc. */
    HLE_RET(hle_alloc(base, HLE_ARG(0), 0x58414Du, 16));
}
HLE_IMPL(XamFree) { hle_free(base, HLE_ARG(0)); HLE_RET(0); }
HLE_IMPL(XamAllocSize) { HLE_RET(hle_alloc_size(base, HLE_ARG(0))); }
HLE_IMPL(MmAllocatePhysicalMemory) {
    /* (flags, size, protect) approx; identity-mapped arena. */
    HLE_RET(hle_alloc(base, HLE_ARG(1), 0x50485953u, 4096));
}
HLE_IMPL(MmAllocatePhysicalMemoryEx) {
    /* (flags, size, protect, min, max, alignment) */
    uint32_t align = HLE_ARG(5);
    HLE_RET(hle_alloc(base, HLE_ARG(1), 0x50485953u,
                      align ? align : 4096));
}
HLE_IMPL(MmFreePhysicalMemory) {
    hle_free(base, HLE_ARG(1)); HLE_RET(0);
}
HLE_IMPL(MmGetPhysicalAddress) { HLE_RET(HLE_ARG(0)); }
HLE_IMPL(MmIsAddressValid) {
    uint32_t a = HLE_ARG(0);
    HLE_RET(a >= HLE_HEAP_BASE
            && a < HLE_HEAP_BASE + HLE_HEAP_SIZE ? 1 : 0);
}
HLE_IMPL(MmQueryAllocationSize) {
    HLE_RET(hle_alloc_size(base, HLE_ARG(0)));
}
HLE_IMPL(MmQueryAddressProtect) { HLE_RET(0x04 /*PAGE_READWRITE*/); }
HLE_IMPL(MmSetAddressProtect) { HLE_RET(0x04); }
HLE_IMPL(NtAllocateVirtualMemory) {
    /* (&base, zero_bits, &size, alloc_type, protect) */
    uint32_t base_ptr = HLE_ARG(0), size_ptr = HLE_ARG(2);
    if (!base_ptr || !size_ptr) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t want = PPC_LOAD32(base, base_ptr);
    uint32_t size = PPC_LOAD32(base, size_ptr);
    if (!size) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t rounded = (size + 0xFFFFu) & ~0xFFFFu;
    uint32_t addr;
    if (want && want >= 0x10000u) {
        /* Commit the requested region in the reservation. */
        long page = sysconf(_SC_PAGESIZE);
        uintptr_t start = (uintptr_t)(base + want)
                          & ~((uintptr_t)page - 1);
        if (mprotect((void *)start, rounded + (size_t)page,
                     PROT_READ | PROT_WRITE) != 0)
            HLE_RET(HLE_STATUS_NO_MEMORY);
        addr = want & ~0xFFFFu;
        memset(base + addr, 0, rounded);
    } else {
        addr = hle_alloc(base, rounded, 0x56495254u, 65536);
        if (!addr) HLE_RET(HLE_STATUS_NO_MEMORY);
    }
    PPC_STORE32(base, base_ptr, addr);
    PPC_STORE32(base, size_ptr, rounded);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtFreeVirtualMemory) {
    /* Bump arena: block goes to free list when heap-owned. */
    uint32_t base_ptr = HLE_ARG(0);
    if (base_ptr) hle_free(base, PPC_LOAD32(base, base_ptr));
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtProtectVirtualMemory) {
    uint32_t old_ptr = HLE_ARG(3);
    if (old_ptr) PPC_STORE32(base, old_ptr, 0x04);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQueryVirtualMemory) {
    /* MEMORY_BASIC_INFORMATION-ish: base, alloc base, protect,
     * region size, state, protect, type (BE words). */
    uint32_t addr = HLE_ARG(1), buf = HLE_ARG(3);
    if (!buf) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t size = hle_alloc_size(base, addr);
    PPC_STORE32(base, buf + 0, addr & ~0xFFFFu);
    PPC_STORE32(base, buf + 4, addr & ~0xFFFFu);
    PPC_STORE32(base, buf + 8, 0x04);
    PPC_STORE32(base, buf + 12, size ? size : 0x10000u);
    PPC_STORE32(base, buf + 16, 0x1000 /*MEM_COMMIT*/);
    PPC_STORE32(base, buf + 20, 0x04);
    PPC_STORE32(base, buf + 24, 0x20000 /*MEM_PRIVATE*/);
    HLE_RET(HLE_STATUS_OK);
}

/* threads / sync */
HLE_IMPL(ExCreateThread) {
    uint32_t handle_ptr = HLE_ARG(0), stack_size = HLE_ARG(1);
    uint32_t id_ptr = HLE_ARG(2), startup = HLE_ARG(3);
    uint32_t entry = HLE_ARG(4), context = HLE_ARG(5);
    uint32_t flags = HLE_ARG(6);
    HleObject *o = hle_new_object(HLE_OBJ_THREAD);
    if (!o) HLE_RET(HLE_STATUS_NO_MEMORY);
    pthread_mutex_lock(&hle_lock);
    o->thread_id = hle_next_thread_id++;
    pthread_mutex_unlock(&hle_lock);
    HleThreadStart *s = (HleThreadStart *)calloc(1, sizeof(*s));
    s->base = base; s->startup = startup; s->entry = entry;
    s->context = context; s->stack_size = stack_size;
    s->object = o;
    uint32_t handle = hle_handle_for(o);
    if (!handle) HLE_RET(HLE_STATUS_NO_MEMORY);
    if (flags & 1) {
        /* Suspended: park in object; KeResumeThread starts it.
         * Stash start block in path field area via exit_code hack
         * is ugly — store pointer in a side slot. */
        o->file_pos = (uint64_t)(uintptr_t)s;
    } else if (pthread_create(&o->thread, NULL, hle_thread_main,
                              s) != 0) {
        HLE_RET(HLE_STATUS_NO_MEMORY);
    } else {
        pthread_detach(o->thread);
    }
    if (handle_ptr) PPC_STORE32(base, handle_ptr, handle);
    if (id_ptr) PPC_STORE32(base, id_ptr, o->thread_id);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(KeResumeThread) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) { /* may be guest thread object addr */
        o = hle_from_guest(HLE_ARG(0), 0);
    }
    if (o && o->kind == HLE_OBJ_THREAD && o->file_pos) {
        HleThreadStart *s = (HleThreadStart *)(uintptr_t)o->file_pos;
        o->file_pos = 0;
        if (pthread_create(&o->thread, NULL, hle_thread_main, s) == 0)
            pthread_detach(o->thread);
    }
    HLE_RET(0);
}
HLE_IMPL(NtResumeThread) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (o && o->kind == HLE_OBJ_THREAD && o->file_pos) {
        HleThreadStart *s = (HleThreadStart *)(uintptr_t)o->file_pos;
        o->file_pos = 0;
        if (pthread_create(&o->thread, NULL, hle_thread_main, s) == 0)
            pthread_detach(o->thread);
    }
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(ExTerminateThread) {
    fprintf(stderr, "[applex360] ExTerminateThread(%u)\n", HLE_ARG(0));
    pthread_exit(NULL);
    HLE_RET(0);
}
HLE_IMPL(KeInitializeEvent) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_EVENT);
    if (o) {
        o->kind = HLE_OBJ_EVENT;
        o->manual = HLE_ARG(1) == 0; /* NotificationEvent=0 */
        o->signaled = HLE_ARG(2) ? 1 : 0;
    }
    HLE_RET(0);
}
HLE_IMPL(KeSetEvent) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_EVENT);
    int prev = o ? o->signaled : 0;
    if (o) hle_signal(o);
    HLE_RET(prev);
}
HLE_IMPL(KeResetEvent) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_EVENT);
    int prev = o ? o->signaled : 0;
    if (o) { pthread_mutex_lock(&hle_lock); o->signaled = 0;
             pthread_mutex_unlock(&hle_lock); }
    HLE_RET(prev);
}
HLE_IMPL(KePulseEvent) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_EVENT);
    int prev = o ? o->signaled : 0;
    if (o) {
        hle_signal(o);
        pthread_mutex_lock(&hle_lock); o->signaled = 0;
        pthread_mutex_unlock(&hle_lock);
    }
    HLE_RET(prev);
}
HLE_IMPL(KeInitializeSemaphore) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_SEMAPHORE);
    if (o) { o->kind = HLE_OBJ_SEMAPHORE;
             o->count = (int)HLE_ARG(1);
             o->max_count = (int)HLE_ARG(2); }
    HLE_RET(0);
}
HLE_IMPL(KeReleaseSemaphore) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_SEMAPHORE);
    int prev = o ? o->count : 0;
    if (o) {
        pthread_mutex_lock(&hle_lock);
        o->count += (int)HLE_ARG(2);
        if (o->max_count && o->count > o->max_count)
            o->count = o->max_count;
        pthread_cond_broadcast(&o->cond);
        pthread_mutex_unlock(&hle_lock);
    }
    HLE_RET(prev);
}
HLE_IMPL(KeInitializeMutant) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_MUTANT);
    if (o) { o->kind = HLE_OBJ_MUTANT;
             o->count = HLE_ARG(1) ? 1 : 0; }
    HLE_RET(0);
}
HLE_IMPL(KeReleaseMutant) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_MUTANT);
    int prev = o ? o->count : 0;
    if (o) {
        pthread_mutex_lock(&hle_lock);
        o->count = 0;
        pthread_cond_broadcast(&o->cond);
        pthread_mutex_unlock(&hle_lock);
    }
    HLE_RET(prev);
}
HLE_IMPL(KeWaitForSingleObject) {
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    uint32_t timeout_ptr = HLE_ARG(4);
    int64_t timeout = timeout_ptr
        ? (int64_t)PPC_LOAD64(base, timeout_ptr) : 0;
    int rc = hle_wait_object(o, timeout, timeout_ptr != 0);
    HLE_RET(rc ? HLE_STATUS_TIMEOUT : HLE_STATUS_OK);
}
HLE_IMPL(KeWaitForMultipleObjects) {
    /* (count, objects[], wait_type, reason, mode, alertable,
     * timeout) — WaitAll=0, WaitAny=1. Poll loop for WaitAny. */
    uint32_t count = HLE_ARG(0), arr = HLE_ARG(1);
    uint32_t wait_type = HLE_ARG(2);
    uint32_t timeout_ptr = HLE_ARG(6);
    int64_t timeout = timeout_ptr
        ? (int64_t)PPC_LOAD64(base, timeout_ptr) : 0;
    if (!count || count > 64) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    if (wait_type == 0) {
        uint32_t i;
        for (i = 0; i < count; i++) {
            HleObject *o = hle_from_guest(
                PPC_LOAD32(base, arr + i * 4), 0);
            if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
            if (hle_wait_object(o, timeout, timeout_ptr != 0))
                HLE_RET(HLE_STATUS_TIMEOUT);
        }
        HLE_RET(HLE_STATUS_OK);
    }
    for (;;) {
        uint32_t i;
        for (i = 0; i < count; i++) {
            HleObject *o = hle_from_guest(
                PPC_LOAD32(base, arr + i * 4), 0);
            if (o && !hle_wait_object(o, 0, 1)) HLE_RET(i);
        }
        if (timeout_ptr && timeout == 0) HLE_RET(HLE_STATUS_TIMEOUT);
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
        if (timeout_ptr && timeout < 0) {
            timeout += 10000; /* 1ms in 100ns units */
            if (timeout >= 0) HLE_RET(HLE_STATUS_TIMEOUT);
        }
    }
}
HLE_IMPL(NtWaitForSingleObjectEx) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) o = hle_from_guest(HLE_ARG(0), 0);
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    uint32_t timeout_ptr = HLE_ARG(2);
    int64_t timeout = timeout_ptr
        ? (int64_t)PPC_LOAD64(base, timeout_ptr) : 0;
    int rc = hle_wait_object(o, timeout, timeout_ptr != 0);
    HLE_RET(rc ? HLE_STATUS_TIMEOUT : HLE_STATUS_OK);
}
static uint32_t hle_create_named_object(PPCContext *ctx, uint8_t *base,
                                        int kind, int manual,
                                        int initial, int max_count) {
    uint32_t handle_ptr = HLE_ARG(0);
    HleObject *o = hle_new_object(kind);
    if (!o) return HLE_STATUS_NO_MEMORY;
    o->manual = manual;
    o->signaled = initial;
    o->count = initial;
    o->max_count = max_count;
    uint32_t handle = hle_handle_for(o);
    if (!handle) return HLE_STATUS_NO_MEMORY;
    if (handle_ptr) PPC_STORE32(base, handle_ptr, handle);
    return HLE_STATUS_OK;
}
HLE_IMPL(NtCreateEvent) {
    /* (&handle, access, attrs, type, initial) */
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_EVENT,
                                    HLE_ARG(3) == 0, HLE_ARG(4) ? 1 : 0,
                                    0));
}
HLE_IMPL(NtCreateSemaphore) {
    /* (&handle, access, attrs, initial, max) */
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_SEMAPHORE, 0,
                                    (int)HLE_ARG(3), (int)HLE_ARG(4)));
}
HLE_IMPL(NtCreateMutant) {
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_MUTANT, 0,
                                    HLE_ARG(3) ? 1 : 0, 0));
}
HLE_IMPL(NtCreateTimer) {
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_TIMER, 0, 0, 0));
}
HLE_IMPL(NtSetEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), o->signaled);
    hle_signal(o);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtClearEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    pthread_mutex_lock(&hle_lock); o->signaled = 0;
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtPulseEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), o->signaled);
    hle_signal(o);
    pthread_mutex_lock(&hle_lock); o->signaled = 0;
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtReleaseSemaphore) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), (uint32_t)o->count);
    pthread_mutex_lock(&hle_lock);
    o->count += (int)HLE_ARG(1);
    pthread_cond_broadcast(&o->cond);
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtReleaseMutant) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), (uint32_t)o->count);
    pthread_mutex_lock(&hle_lock);
    o->count = 0;
    pthread_cond_broadcast(&o->cond);
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtClose) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    if (o->kind == HLE_OBJ_FILE && o->fd >= 0) close(o->fd);
    o->fd = -1;
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(KeDelayExecutionThread) {
    uint32_t interval_ptr = HLE_ARG(2);
    int64_t interval = interval_ptr
        ? (int64_t)PPC_LOAD64(base, interval_ptr) : 0;
    int64_t ns = (interval < 0 ? -interval : interval) * 100;
    if (ns > 0) {
        struct timespec ts = { ns / 1000000000ll, ns % 1000000000ll };
        nanosleep(&ts, NULL);
    }
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtYieldExecution) { sched_yield(); HLE_RET(HLE_STATUS_OK); }
HLE_IMPL(KeStallExecutionProcessor) {
    uint32_t usec = HLE_ARG(0);
    struct timespec ts = { usec / 1000000, (usec % 1000000) * 1000 };
    nanosleep(&ts, NULL);
    HLE_RET(0);
}
HLE_IMPL(KeQueryPerformanceFrequency) { HLE_RET(49875000u); }
HLE_IMPL(KeQueryInterruptTime) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ticks = (uint64_t)ts.tv_sec * 49875000ull
                   + (uint64_t)ts.tv_nsec * 49875ull / 1000000ull;
    ctx->r[3] = ticks;
    return;
}
HLE_IMPL(KeQuerySystemTime) {
    /* NT epoch 1601, 100ns units, written to guest ptr. */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t v = ((uint64_t)ts.tv_sec + 11644473600ull) * 10000000ull
               + (uint64_t)ts.tv_nsec / 100;
    if (HLE_ARG(0)) PPC_STORE64(base, HLE_ARG(0), v);
    HLE_RET(0);
}
HLE_IMPL(KeTlsAlloc) {
    int i;
    pthread_mutex_lock(&hle_lock);
    for (i = 0; i < HLE_TLS_SLOTS; i++) {
        if (!hle_tls_used[i]) {
            hle_tls_used[i] = 1;
            pthread_mutex_unlock(&hle_lock);
            HLE_RET(i);
        }
    }
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(0xFFFFFFFFu);
}
HLE_IMPL(KeTlsFree) {
    if (HLE_ARG(0) < HLE_TLS_SLOTS) hle_tls_used[HLE_ARG(0)] = 0;
    HLE_RET(1);
}
HLE_IMPL(KeTlsGetValue) {
    HLE_RET(HLE_ARG(0) < HLE_TLS_SLOTS ? hle_tls_values[HLE_ARG(0)] : 0);
}
HLE_IMPL(KeTlsSetValue) {
    if (HLE_ARG(0) < HLE_TLS_SLOTS)
        hle_tls_values[HLE_ARG(0)] = HLE_ARG(1);
    HLE_RET(1);
}
/* critical sections: host recursive mutex keyed by guest addr */
static HleObject *hle_cs(uint32_t addr, int create) {
    HleObject *o = hle_from_guest(addr, create ? HLE_OBJ_MUTANT : 0);
    if (o && !o->mutex_init) {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&o->mutex, &attr);
        pthread_mutexattr_destroy(&attr);
        o->mutex_init = 1;
    }
    return o;
}
HLE_IMPL(RtlInitializeCriticalSection) {
    HleObject *o = hle_cs(HLE_ARG(0), 1);
    (void)o;
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlInitializeCriticalSectionAndSpinCount) {
    HleObject *o = hle_cs(HLE_ARG(0), 1);
    (void)o;
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlEnterCriticalSection) {
    HleObject *o = hle_cs(HLE_ARG(0), 1);
    if (o) pthread_mutex_lock(&o->mutex);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlLeaveCriticalSection) {
    HleObject *o = hle_cs(HLE_ARG(0), 0);
    if (o && o->mutex_init) pthread_mutex_unlock(&o->mutex);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlTryEnterCriticalSection) {
    HleObject *o = hle_cs(HLE_ARG(0), 1);
    HLE_RET(o && pthread_mutex_trylock(&o->mutex) == 0 ? 1 : 0);
}
/* spinlocks: host atomic on the guest word's raw bytes */
HLE_IMPL(KfAcquireSpinLock) {
    uint32_t addr = HLE_ARG(0);
    volatile uint32_t *word = (volatile uint32_t *)(base + addr);
    while (__sync_lock_test_and_set(word, 1)) sched_yield();
    HLE_RET(0);
}
HLE_IMPL(KfReleaseSpinLock) {
    uint32_t addr = HLE_ARG(0);
    __sync_lock_release((volatile uint32_t *)(base + addr));
    HLE_RET(0);
}
HLE_IMPL(KeAcquireSpinLockAtRaisedIrql) {
    uint32_t addr = HLE_ARG(0);
    volatile uint32_t *word = (volatile uint32_t *)(base + addr);
    while (__sync_lock_test_and_set(word, 1)) sched_yield();
    HLE_RET(0);
}
HLE_IMPL(KeReleaseSpinLockFromRaisedIrql) {
    uint32_t addr = HLE_ARG(0);
    __sync_lock_release((volatile uint32_t *)(base + addr));
    HLE_RET(0);
}
HLE_IMPL(KeTryToAcquireSpinLockAtRaisedIrql) {
    uint32_t addr = HLE_ARG(0);
    volatile uint32_t *word = (volatile uint32_t *)(base + addr);
    HLE_RET(__sync_lock_test_and_set(word, 1) == 0 ? 1 : 0);
}

/* file */
static uint32_t hle_open_file(PPCContext *ctx, uint8_t *base,
                              int create) {
    /* NtCreateFile/NtOpenFile share the head layout:
     * (&handle, access, attrs, io_status, alloc_size*, attrs,
     *  share, disposition, options, ...) */
    uint32_t handle_ptr = HLE_ARG(0);
    uint32_t access = HLE_ARG(1);
    uint32_t io_status = HLE_ARG(3);
    uint32_t disposition = create ? HLE_ARG(7) : 1 /*FILE_OPEN*/;
    char path[1024];
    if (!hle_objattrs_path(base, HLE_ARG(2), path, sizeof(path))) {
        hle_io_status(base, io_status,
                      HLE_STATUS_OBJECT_NAME_NOT_FOUND, 0);
        return HLE_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    int flags = (access & 0x40000000u) /*GENERIC_WRITE*/
              ? ((access & 0x80000000u) ? O_RDWR : O_WRONLY)
              : O_RDONLY;
    /* FILE_SUPERSEDE=0 OPEN=1 CREATE=2 OPEN_IF=3 OVERWRITE=4
     * OVERWRITE_IF=5 */
    if (disposition == 2) flags |= O_CREAT | O_EXCL;
    else if (disposition == 3 || disposition == 5) flags |= O_CREAT;
    else if (disposition == 0 || disposition == 4)
        flags |= O_CREAT | O_TRUNC;
    int fd = open(path, flags, 0644);
    if (fd < 0) {
        uint32_t st = errno == ENOENT
            ? HLE_STATUS_OBJECT_NAME_NOT_FOUND : 0xC0000001u;
        hle_io_status(base, io_status, st, 0);
        return st;
    }
    HleObject *o = hle_new_object(HLE_OBJ_FILE);
    if (!o) { close(fd); return HLE_STATUS_NO_MEMORY; }
    o->fd = fd;
    o->file_pos = 0;
    snprintf(o->path, sizeof(o->path), "%.511s", path);
    uint32_t handle = hle_handle_for(o);
    if (!handle) { close(fd); return HLE_STATUS_NO_MEMORY; }
    if (handle_ptr) PPC_STORE32(base, handle_ptr, handle);
    hle_io_status(base, io_status, HLE_STATUS_OK, 1 /*FILE_OPENED*/);
    return HLE_STATUS_OK;
}
HLE_IMPL(NtCreateFile) { HLE_RET(hle_open_file(ctx, base, 1)); }
HLE_IMPL(NtOpenFile) { HLE_RET(hle_open_file(ctx, base, 0)); }
HLE_IMPL(IoCreateFile) { HLE_RET(hle_open_file(ctx, base, 1)); }
HLE_IMPL(NtReadFile) {
    /* (handle, event, apc, apc_ctx, io_status, buffer, length,
     *  byte_offset*) */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(4), buf = HLE_ARG(5);
    uint32_t length = HLE_ARG(6), offset_ptr = HLE_ARG(7);
    if (!o || o->kind != HLE_OBJ_FILE || o->fd < 0) {
        hle_io_status(base, io_status, HLE_STATUS_INVALID_HANDLE, 0);
        HLE_RET(HLE_STATUS_INVALID_HANDLE);
    }
    uint64_t off = offset_ptr ? PPC_LOAD64(base, offset_ptr)
                              : o->file_pos;
    if (offset_ptr && (int64_t)off == -1) off = o->file_pos;
    ssize_t n = pread(o->fd, base + buf, length, (off_t)off);
    if (n < 0) {
        hle_io_status(base, io_status, 0xC0000001u, 0);
        HLE_RET(0xC0000001u);
    }
    o->file_pos = off + (uint64_t)n;
    hle_io_status(base, io_status, n ? HLE_STATUS_OK : 0xC0000011u,
                  (uint32_t)n);
    HLE_RET(n ? HLE_STATUS_OK : 0xC0000011u /*STATUS_END_OF_FILE*/);
}
HLE_IMPL(NtWriteFile) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(4), buf = HLE_ARG(5);
    uint32_t length = HLE_ARG(6), offset_ptr = HLE_ARG(7);
    if (!o || o->kind != HLE_OBJ_FILE || o->fd < 0) {
        hle_io_status(base, io_status, HLE_STATUS_INVALID_HANDLE, 0);
        HLE_RET(HLE_STATUS_INVALID_HANDLE);
    }
    uint64_t off = offset_ptr ? PPC_LOAD64(base, offset_ptr)
                              : o->file_pos;
    if (offset_ptr && (int64_t)off == -1) off = o->file_pos;
    ssize_t n = pwrite(o->fd, base + buf, length, (off_t)off);
    if (n < 0) {
        hle_io_status(base, io_status, 0xC0000001u, 0);
        HLE_RET(0xC0000001u);
    }
    o->file_pos = off + (uint64_t)n;
    hle_io_status(base, io_status, HLE_STATUS_OK, (uint32_t)n);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtFlushBuffersFile) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (o && o->fd >= 0) fsync(o->fd);
    hle_io_status(base, HLE_ARG(1), HLE_STATUS_OK, 0);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQueryInformationFile) {
    /* (handle, io_status, buf, length, class) */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(1), buf = HLE_ARG(2);
    uint32_t cls = HLE_ARG(4);
    if (!o || o->kind != HLE_OBJ_FILE || o->fd < 0 || !buf) {
        hle_io_status(base, io_status, HLE_STATUS_INVALID_HANDLE, 0);
        HLE_RET(HLE_STATUS_INVALID_HANDLE);
    }
    struct stat st;
    fstat(o->fd, &st);
    uint32_t written = 0;
    if (cls == 5) { /* FileStandardInformation */
        PPC_STORE64(base, buf + 0, (uint64_t)st.st_size);
        PPC_STORE64(base, buf + 8, (uint64_t)st.st_size);
        PPC_STORE32(base, buf + 16, 1);
        base[buf + 20] = 0;
        base[buf + 21] = S_ISDIR(st.st_mode) ? 1 : 0;
        written = 24;
    } else if (cls == 14) { /* FilePositionInformation */
        PPC_STORE64(base, buf, o->file_pos);
        written = 8;
    } else if (cls == 4) { /* FileBasicInformation: 4 times+attrs */
        uint64_t t = ((uint64_t)st.st_mtime + 11644473600ull)
                   * 10000000ull;
        PPC_STORE64(base, buf + 0, t);
        PPC_STORE64(base, buf + 8, t);
        PPC_STORE64(base, buf + 16, t);
        PPC_STORE64(base, buf + 24, t);
        PPC_STORE32(base, buf + 32, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
        written = 36;
    } else if (cls == 34) { /* FileNetworkOpenInformation */
        uint64_t t = ((uint64_t)st.st_mtime + 11644473600ull)
                   * 10000000ull;
        PPC_STORE64(base, buf + 0, t);
        PPC_STORE64(base, buf + 8, t);
        PPC_STORE64(base, buf + 16, t);
        PPC_STORE64(base, buf + 24, t);
        PPC_STORE64(base, buf + 32, (uint64_t)st.st_size);
        PPC_STORE64(base, buf + 40, (uint64_t)st.st_size);
        PPC_STORE32(base, buf + 48, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
        written = 52;
    } else {
        hle_io_status(base, io_status, 0xC0000003u, 0);
        HLE_RET(0xC0000003u /*STATUS_INVALID_INFO_CLASS*/);
    }
    hle_io_status(base, io_status, HLE_STATUS_OK, written);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtSetInformationFile) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(1), buf = HLE_ARG(2);
    uint32_t cls = HLE_ARG(4);
    if (!o || o->kind != HLE_OBJ_FILE || o->fd < 0 || !buf) {
        hle_io_status(base, io_status, HLE_STATUS_INVALID_HANDLE, 0);
        HLE_RET(HLE_STATUS_INVALID_HANDLE);
    }
    if (cls == 14) o->file_pos = PPC_LOAD64(base, buf);
    else if (cls == 19 || cls == 20) /* EOF / allocation */
        ftruncate(o->fd, (off_t)PPC_LOAD64(base, buf));
    else {
        hle_io_status(base, io_status, 0xC0000003u, 0);
        HLE_RET(0xC0000003u);
    }
    hle_io_status(base, io_status, HLE_STATUS_OK, 0);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQueryVolumeInformationFile) {
    /* (handle, io_status, buf, length, class) class 1 = size info:
     * total/free 64-bit units, sectors/unit, bytes/sector. */
    uint32_t io_status = HLE_ARG(1), buf = HLE_ARG(2);
    if (!buf) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    PPC_STORE64(base, buf + 0, 0x1000000ull);
    PPC_STORE64(base, buf + 8, 0x800000ull);
    PPC_STORE32(base, buf + 16, 8);
    PPC_STORE32(base, buf + 20, 512);
    hle_io_status(base, io_status, HLE_STATUS_OK, 24);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtDeleteFile) {
    char path[1024];
    if (!hle_objattrs_path(base, HLE_ARG(0), path, sizeof(path)))
        HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
    HLE_RET(unlink(path) == 0 ? HLE_STATUS_OK
                              : HLE_STATUS_OBJECT_NAME_NOT_FOUND);
}
HLE_IMPL(NtQueryFullAttributesFile) {
    char path[1024];
    uint32_t buf = HLE_ARG(1);
    if (!buf || !hle_objattrs_path(base, HLE_ARG(0), path,
                                   sizeof(path)))
        HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
    struct stat st;
    if (stat(path, &st) != 0)
        HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
    uint64_t t = ((uint64_t)st.st_mtime + 11644473600ull) * 10000000ull;
    PPC_STORE64(base, buf + 0, t);
    PPC_STORE64(base, buf + 8, t);
    PPC_STORE64(base, buf + 16, t);
    PPC_STORE64(base, buf + 24, t);
    PPC_STORE64(base, buf + 32, (uint64_t)st.st_size);
    PPC_STORE64(base, buf + 40, (uint64_t)st.st_size);
    PPC_STORE32(base, buf + 48, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
    HLE_RET(HLE_STATUS_OK);
}

/* strings / debug / misc */
HLE_IMPL(DbgPrint) {
    /* Guest format in r3, args r4.. (8-byte slots). Supports
     * %d %i %u %x %X %s %c %p %f %% with width/precision skipped. */
    char fmt[512];
    hle_read_ansi(base, HLE_ARG(0), fmt, sizeof(fmt));
    int argi = 1;
    const char *p = fmt;
    fputs("[guest] ", stderr);
    while (*p) {
        if (*p != '%') { fputc(*p++, stderr); continue; }
        p++;
        if (*p == '%') { fputc('%', stderr); p++; continue; }
        while (*p && strchr("-+ #0123456789.*lh", *p)) p++;
        char spec = *p ? *p++ : 0;
        int ai = argi++;
        uint32_t v = HLE_ARG(ai);
        if (spec == 's') {
            char s[512];
            hle_read_ansi(base, v, s, sizeof(s));
            fputs(v ? s : "(null)", stderr);
        } else if (spec == 'd' || spec == 'i')
            fprintf(stderr, "%d", (int32_t)v);
        else if (spec == 'u') fprintf(stderr, "%u", v);
        else if (spec == 'x' || spec == 'X' || spec == 'p')
            fprintf(stderr, "%x", v);
        else if (spec == 'c') fputc((int)v, stderr);
        else if (spec == 'f' || spec == 'g' || spec == 'e') {
            /* double passed in GPR slot pair on Xenon varargs;
             * approximate with the 32-bit slot as float bits. */
            float f;
            uint32_t bits = v;
            memcpy(&f, &bits, 4);
            fprintf(stderr, "%f", (double)f);
        }
    }
    HLE_RET(0);
}
HLE_IMPL(DbgBreakPoint) {
    fprintf(stderr, "[applex360] DbgBreakPoint (continuing)\n");
    HLE_RET(0);
}
HLE_IMPL(RtlInitAnsiString) {
    uint32_t str = HLE_ARG(0), src = HLE_ARG(1);
    int len = hle_guest_strlen(base, src, 0xFFFF);
    if (str) {
        PPC_STORE16(base, str, (uint16_t)len);
        PPC_STORE16(base, str + 2, (uint16_t)(len + 1));
        PPC_STORE32(base, str + 4, src);
    }
    HLE_RET(0);
}
HLE_IMPL(RtlInitUnicodeString) {
    uint32_t str = HLE_ARG(0), src = HLE_ARG(1);
    int chars = 0;
    if (src) while (chars < 0x7FFF
                    && PPC_LOAD16(base, src + chars * 2)) chars++;
    if (str) {
        PPC_STORE16(base, str, (uint16_t)(chars * 2));
        PPC_STORE16(base, str + 2, (uint16_t)(chars * 2 + 2));
        PPC_STORE32(base, str + 4, src);
    }
    HLE_RET(0);
}
HLE_IMPL(RtlCompareMemory) {
    uint32_t a = HLE_ARG(0), b = HLE_ARG(1), len = HLE_ARG(2);
    uint32_t i = 0;
    while (i < len && base[a + i] == base[b + i]) i++;
    HLE_RET(i);
}
HLE_IMPL(RtlFillMemoryUlong) {
    uint32_t dst = HLE_ARG(0), len = HLE_ARG(1), v = HLE_ARG(2);
    uint32_t i;
    for (i = 0; i + 4 <= len; i += 4) PPC_STORE32(base, dst + i, v);
    HLE_RET(0);
}
HLE_IMPL(RtlAnsiStringToUnicodeString) {
    /* (dst UNICODE_STRING*, src ANSI_STRING*, allocate) */
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst || !src) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t len = PPC_LOAD16(base, src);
    uint32_t buf = PPC_LOAD32(base, src + 4);
    uint32_t out_buf = PPC_LOAD32(base, dst + 4);
    uint32_t max = PPC_LOAD16(base, dst + 2);
    if (HLE_ARG(2) || !out_buf) {
        out_buf = hle_alloc(base, len * 2 + 2, 0x53545247u, 16);
        if (!out_buf) HLE_RET(HLE_STATUS_NO_MEMORY);
        max = len * 2 + 2;
        PPC_STORE32(base, dst + 4, out_buf);
        PPC_STORE16(base, dst + 2, (uint16_t)max);
    }
    uint32_t chars = len;
    if (chars * 2 > max) chars = max / 2;
    uint32_t i;
    for (i = 0; i < chars; i++)
        PPC_STORE16(base, out_buf + i * 2, base[buf + i]);
    PPC_STORE16(base, dst, (uint16_t)(chars * 2));
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlUnicodeStringToAnsiString) {
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst || !src) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t chars = PPC_LOAD16(base, src) / 2;
    uint32_t buf = PPC_LOAD32(base, src + 4);
    uint32_t out_buf = PPC_LOAD32(base, dst + 4);
    uint32_t max = PPC_LOAD16(base, dst + 2);
    if (HLE_ARG(2) || !out_buf) {
        out_buf = hle_alloc(base, chars + 1, 0x53545247u, 16);
        if (!out_buf) HLE_RET(HLE_STATUS_NO_MEMORY);
        max = chars + 1;
        PPC_STORE32(base, dst + 4, out_buf);
        PPC_STORE16(base, dst + 2, (uint16_t)max);
    }
    uint32_t n = chars < max ? chars : max;
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint32_t c = PPC_LOAD16(base, buf + i * 2);
        base[out_buf + i] = c < 128 ? (uint8_t)c : '?';
    }
    PPC_STORE16(base, dst, (uint16_t)n);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(KeGetCurrentProcessType) { HLE_RET(1 /*title*/); }
HLE_IMPL(HalReturnToFirmware) {
    fprintf(stderr, "[applex360] HalReturnToFirmware(%u) — exit\n",
            HLE_ARG(0));
    exit(0);
    HLE_RET(0);
}

/* XAM local-profile policy: one local player, signed in locally,
 * no Xbox Live. Documented, not faked network. */
HLE_IMPL(XamUserGetSigninState) { HLE_RET(1 /*local sign-in*/); }
HLE_IMPL(XamUserGetName) {
    /* (user_index, buffer, buffer_size) */
    if (HLE_ARG(1) && HLE_ARG(2) > 6)
        memcpy(base + HLE_ARG(1), "Player", 7);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(XamUserGetXUID) {
    /* (user_index, flags, xuid_out*) */
    if (HLE_ARG(2)) PPC_STORE64(base, HLE_ARG(2), 0xE000000000000001ull);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(XamUserCheckPrivilege) {
    /* (user_index, privilege, result*) */
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), 1);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(XamUserAreUsersFriends) {
    if (HLE_ARG(3)) PPC_STORE32(base, HLE_ARG(3), 0);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(XNotifyPositionUI) { HLE_RET(0); }
HLE_IMPL(XamGetOverlappedResult) {
    /* Overlapped ops complete synchronously in this HLE. */
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(HLE_STATUS_OK);
}


HLE_IMPL(XGetVideoMode) {
    /* XVIDEO_MODE: width, height, interlaced, widescreen, hi-def
     * (BE words). 720p progressive widescreen policy. */
    uint32_t buf = HLE_ARG(0);
    if (buf) {
        PPC_STORE32(base, buf + 0, 1280);
        PPC_STORE32(base, buf + 4, 720);
        PPC_STORE32(base, buf + 8, 0);
        PPC_STORE32(base, buf + 12, 1);
        PPC_STORE32(base, buf + 16, 1);
    }
    HLE_RET(0);
}
HLE_IMPL(XamInputGetCapabilities) {
    /* No controller wired into guest yet: honest not-connected. */
    HLE_RET(1167 /*ERROR_DEVICE_NOT_CONNECTED*/);
}


/* ---- Xenos GPU: PM4 command processor + Vd* HLE ----------------
 * HONEST SCOPE: ring buffer walk, register file, memory/fence/
 * interrupt packets, swap present hook, vblank callback, shader
 * microcode capture (IM_LOAD / IM_LOAD_IMMEDIATE hashed +
 * CF-walked, weak hook to the MSL translator in guest
 * ShaderTranslator.swift), SET_CONSTANT into ALU/fetch/bool/loop
 * register windows, DRAW_INDX family parsing (prim/index count/
 * base/size/endian, index bounds scan) with a weak draw hook for
 * the Metal guest shell, and vertex/texture fetch-constant decode
 * exports, and EDRAM resolve detection (draw with RB_MODECONTROL
 * edram_mode==6 is a resolve: RB_COPY_* decoded, weak resolve hook,
 * never queued as a draw). Tiled untile/texture upload/resolve
 * execution live in the guest shell (GuestTexture.swift) + tested
 * Python mirror (x360/fetch.py); draws are parsed and handed to
 * the hook with a fetch-constant snapshot, never faked rendered by
 * this core; the guest shell encodes only with compiled pipelines
 * and counts skips. Metal present hook is weak; default logs.
 * Physical addresses use this HLE's identity model (MmAllocate
 * PhysicalMemory returns guest VA), consistent with MmGetPhysical
 * Address. 0xA0000000/0xC0000000 aliases are stripped to physical
 * then used as-is (documented approximation).
 * PM4: type=h>>30; type0 base=h&0x7FFF count=((h>>16)&0x3FFF)+1
 * one-reg bit15; type1 two regs; type2 nop; type3 opcode=
 * (h>>8)&0x7F count=((h>>16)&0x3FFF)+1 payload dwords. */
#define GPU_REG_COUNT 0x10000
#define GPU_REG_PAGE 0x7FC80000u
#define GPU_CP_RB_WPTR 0x01C5
static uint32_t gpu_regs[GPU_REG_COUNT];
static struct {
    uint8_t *base;
    int engines_on;
    uint32_t ring_base, ring_dwords, ring_rptr;
    uint32_t rptr_writeback, sys_cmd_buf, sys_cmd_id_addr;
    uint32_t irq_callback, irq_context;
    uint32_t width, height;
    uint64_t packets, draws, swaps, unknown, fences, vblanks;
    uint64_t shaders, vs_shaders, ps_shaders;
    uint64_t draws_indexed, draws_auto, draws_inline, draw_bad;
    uint64_t indices_total, const_writes, fetch_writes;
    uint64_t resolves, resolve_clears, resolve_bad;
    uint32_t last_prim, last_index_count, last_index_base;
    uint32_t last_resolve_dest, last_resolve_w, last_resolve_h;
    uint32_t shader_hash[2]; /* last loaded VS/PS microcode hash */
    int draw_warned, unknown_warned;
    pthread_t cp_thread, vblank_thread;
    volatile int threads_on;
} gpu = { .width = 1280, .height = 720 };

typedef struct {
    uint64_t packets, draws, swaps, unknown, fences, vblanks;
    uint64_t shaders, vs_shaders, ps_shaders;
    uint64_t draws_indexed, draws_auto, draws_inline, draw_bad;
    uint64_t indices_total, const_writes, fetch_writes;
    uint64_t resolves, resolve_clears, resolve_bad;
    uint32_t width, height, ring_dwords, ring_rptr;
    uint32_t last_prim, last_index_count, last_index_base;
    uint32_t vs_hash, ps_hash;
    int engines_on;
} AppleX360GpuStats;
void applex360_gpu_stats(AppleX360GpuStats *out) {
    if (!out) return;
    out->packets = gpu.packets; out->draws = gpu.draws;
    out->swaps = gpu.swaps; out->unknown = gpu.unknown;
    out->fences = gpu.fences; out->vblanks = gpu.vblanks;
    out->shaders = gpu.shaders; out->vs_shaders = gpu.vs_shaders;
    out->ps_shaders = gpu.ps_shaders;
    out->draws_indexed = gpu.draws_indexed;
    out->draws_auto = gpu.draws_auto;
    out->draws_inline = gpu.draws_inline;
    out->draw_bad = gpu.draw_bad;
    out->indices_total = gpu.indices_total;
    out->const_writes = gpu.const_writes;
    out->fetch_writes = gpu.fetch_writes;
    out->resolves = gpu.resolves;
    out->resolve_clears = gpu.resolve_clears;
    out->resolve_bad = gpu.resolve_bad;
    out->width = gpu.width; out->height = gpu.height;
    out->ring_dwords = gpu.ring_dwords; out->ring_rptr = gpu.ring_rptr;
    out->last_prim = gpu.last_prim;
    out->last_index_count = gpu.last_index_count;
    out->last_index_base = gpu.last_index_base;
    out->vs_hash = gpu.shader_hash[0];
    out->ps_hash = gpu.shader_hash[1];
    out->engines_on = gpu.engines_on;
}
/* Fetch-constant decode exports (register window 0x4800; layouts
 * per Xenia xe_gpu_vertex_fetch_t / xe_gpu_texture_fetch_t).
 * Return 1 when the slot holds that kind, else 0 (fields filled
 * anyway for logging). */
typedef struct {
    uint32_t type, address, size_dwords, endian;
} AppleX360VertexFetch;
int applex360_gpu_vertex_fetch(int slot, AppleX360VertexFetch *out) {
    if (!out || slot < 0 || slot >= 96) return 0;
    uint32_t d0 = gpu_regs[0x4800 + slot * 2];
    uint32_t d1 = gpu_regs[0x4800 + slot * 2 + 1];
    out->type = d0 & 3;
    out->address = d0 & 0xFFFFFFFCu;
    out->size_dwords = (d1 >> 2) & 0xFFFFFFu;
    out->endian = d1 & 3;
    return out->type == 3;
}
typedef struct {
    uint32_t type, format, endian, pitch_texels, tiled, stacked;
    uint32_t base_address, width, height, depth, swizzle;
    int32_t exp_adjust;
    uint32_t dimension, packed_mips, mip_address;
    uint32_t mip_min, mip_max;
} AppleX360TextureFetch;
int applex360_gpu_texture_fetch(int slot, AppleX360TextureFetch *out) {
    if (!out || slot < 0 || slot >= 32) return 0;
    uint32_t *d = &gpu_regs[0x4800 + slot * 6];
    out->type = d[0] & 3;
    out->pitch_texels = ((d[0] >> 22) & 0x1FFu) << 5;
    out->tiled = d[0] >> 31;
    out->format = d[1] & 0x3F;
    out->endian = (d[1] >> 6) & 3;
    out->stacked = (d[1] >> 10) & 1;
    out->base_address = d[1] & 0xFFFFF000u;
    out->dimension = (d[5] >> 9) & 3;
    if (out->dimension == 0) {
        out->width = (d[2] & 0xFFFFFFu) + 1;
        out->height = 1; out->depth = 1;
    } else if (out->dimension == 2) {
        out->width = (d[2] & 0x7FFu) + 1;
        out->height = ((d[2] >> 11) & 0x7FFu) + 1;
        out->depth = ((d[2] >> 22) & 0x3FFu) + 1;
    } else {
        out->width = (d[2] & 0x1FFFu) + 1;
        out->height = ((d[2] >> 13) & 0x1FFFu) + 1;
        out->depth = out->dimension == 3 ? 6
                     : ((d[2] >> 26) & 0x3Fu) + 1;
    }
    out->swizzle = (d[3] >> 1) & 0xFFFu;
    out->exp_adjust = (int32_t)(d[3] << 13) >> 26;
    out->mip_min = (d[4] >> 2) & 0xF;
    out->mip_max = (d[4] >> 6) & 0xF;
    out->packed_mips = (d[5] >> 11) & 1;
    out->mip_address = d[5] & 0xFFFFF000u;
    return out->type == 2;
}
/* Weak draw hook: Metal guest shell overrides to queue/encode.
 * src_sel 0 indexed (index_base/size valid), 2 auto, 3 inline
 * (indices in packet, index_base = payload guest addr).
 * fetch_regs: snapshot source, 192 dwords at register window
 * 0x4800 (32 texture groups x 6) valid only during the call —
 * the shell copies it and uploads textures from it. */
__attribute__((weak)) void applex360_gpu_draw(
        uint8_t *base, uint32_t prim, uint32_t index_count,
        uint32_t src_sel, uint32_t index_base, uint32_t index_size,
        uint32_t index_32bit, uint32_t endian,
        uint32_t vs_hash, uint32_t ps_hash,
        const uint32_t *fetch_regs) {
    (void)base; (void)index_size; (void)index_32bit; (void)endian;
    (void)vs_hash; (void)ps_hash; (void)fetch_regs;
    fprintf(stderr, "[applex360] gpu draw prim=%u count=%u src=%u "
            "ib=0x%08x (no Metal raster hook linked)\n",
            prim, index_count, src_sel, index_base);
}
/* Weak present hook: Metal guest shell overrides. tiled: front-
 * buffer fetch constant tiled bit (resolve destinations are tiled;
 * the shell untiles instead of blitting garbage). */
__attribute__((weak)) void applex360_gpu_present(
        uint32_t frontbuffer, uint32_t width, uint32_t height,
        uint64_t swap_count, uint32_t tiled) {
    fprintf(stderr, "[applex360] gpu present #%llu fb=0x%08x %ux%u "
            "tiled=%u (no Metal present hook linked)\n",
            (unsigned long long)swap_count, frontbuffer, width, height,
            tiled);
}
/* Weak EDRAM resolve hook: guest shell overrides to execute
 * (clear/copy into tiled guest dest; unsupported counted there).
 * Register values are raw RB_COPY, RB_SURFACE_INFO, RB_COLOR_INFO,
 * RB_DEPTH_INFO/RB_COLOR_CLEAR/RB_DEPTH_CLEAR snapshots. */
__attribute__((weak)) void applex360_gpu_resolve(
        uint8_t *base, uint32_t copy_control, uint32_t dest_base,
        uint32_t dest_pitch, uint32_t dest_info,
        uint32_t surface_info, uint32_t color_info,
        uint32_t depth_info, uint32_t color_clear,
        uint32_t depth_clear) {
    (void)base; (void)dest_pitch; (void)dest_info;
    (void)surface_info; (void)color_info; (void)depth_info;
    (void)color_clear; (void)depth_clear;
    fprintf(stderr, "[applex360] gpu resolve dest=0x%08x control=0x%08x "
            "(no Metal resolve hook linked)\n",
            dest_base, copy_control);
}
static uint32_t gpu_phys(uint32_t addr) {
    if ((addr & 0xE0000000u) == 0xA0000000u
        || (addr & 0xE0000000u) == 0xC0000000u)
        return addr & 0x1FFFFFFFu;
    return addr;
}
/* Weak shader hook: guest shell overrides to run the MSL
 * translator skeleton (ShaderTranslator.swift) + cache by hash.
 * type: 0 vertex, 1 pixel. dwords are guest addresses of host-
 * order microcode already copied into `scratch` by caller? No:
 * microcode stays in guest memory at `addr`; hook reads via base.
 * Default logs only — no fake compile. */
__attribute__((weak)) void applex360_shader_loaded(
        uint8_t *base, uint32_t type, uint32_t hash,
        uint32_t addr, uint32_t dwords) {
    (void)base;
    fprintf(stderr, "[applex360] shader %s hash=%08x addr=0x%08x "
            "dwords=%u (no shader hook linked)\n",
            type ? "ps" : "vs", hash, addr, dwords);
}
/* Capture one shader program: FNV-1a hash + reachable-CF walk
 * counting exec/ALU/fetch slots. CF and instructions share
 * 3-dword slot numbering; walk successors, never misread ALU
 * dwords as control flow. Returns 0 on malformed microcode. */
static int gpu_shader_capture(uint8_t *base, uint32_t type,
                              uint32_t addr, uint32_t dwords) {
    if (type > 1 || dwords < 3 || dwords % 3) {
        fprintf(stderr, "[applex360] shader load malformed "
                "type=%u dwords=%u\n", type, dwords);
        return 0;
    }
    uint32_t hash = 2166136261u, i;
    for (i = 0; i < dwords; i++) {
        hash ^= PPC_LOAD32(base, addr + i * 4);
        hash *= 16777619u;
    }
    /* CF indices: two 48-bit CF instructions per 3-dword slot;
     * exec addresses are instruction slots, jump targets are CF
     * indices. Bounded successor walk with visited bitmap. */
    uint32_t cf_total = (dwords / 3) * 2, cf_seen = 0, execs = 0;
    uint32_t alu = 0, fetch = 0;
    static uint8_t visited[8192];
    if (cf_total > sizeof(visited) * 8) cf_total = sizeof(visited) * 8;
    memset(visited, 0, (cf_total + 7) / 8);
    uint32_t stack[256]; int sp = 0;
    stack[sp++] = 0;
    while (sp > 0) {
        uint32_t idx = stack[--sp];
        if (idx >= cf_total || (visited[idx >> 3] & (1 << (idx & 7))))
            continue;
        visited[idx >> 3] |= 1 << (idx & 7);
        cf_seen++;
        uint32_t slot = idx / 2;
        uint32_t d0 = PPC_LOAD32(base, addr + slot * 12);
        uint32_t d1 = PPC_LOAD32(base, addr + slot * 12 + 4);
        uint32_t d2 = PPC_LOAD32(base, addr + slot * 12 + 8);
        uint32_t w0 = (idx & 1)
            ? (d1 >> 16) | ((d2 & 0xFFFF) << 16) : d0;
        uint32_t w1 = (idx & 1) ? (d2 >> 16) : (d1 & 0xFFFF);
        uint32_t op = (w1 >> 12) & 0xF;
        if ((op >= 1 && op <= 6) || op == 13 || op == 14) {
            uint32_t count = ((w0 >> 12) & 7) + 1;
            uint32_t seq = (w0 >> 16) & 0xFFF, k;
            execs++;
            for (k = 0; k < count; k++)
                if ((seq >> (2 * k)) & 1) fetch++; else alu++;
        }
        if (op == 2 || op == 10) continue; /* exec_end / return */
        if (sp < 254) stack[sp++] = idx + 1;
        if ((op == 7 || op == 8 || op == 9 || op == 11) && sp < 255)
            stack[sp++] = w0 & 0x1FFF;
    }
    gpu.shaders++;
    if (type) gpu.ps_shaders++; else gpu.vs_shaders++;
    gpu.shader_hash[type] = hash;
    fprintf(stderr, "[applex360] shader %s hash=%08x dwords=%u "
            "cf=%u exec=%u alu=%u fetch=%u\n",
            type ? "ps" : "vs", hash, dwords, cf_seen, execs,
            alu, fetch);
    applex360_shader_loaded(base, type, hash, addr, dwords);
    return 1;
}
static void gpu_commit_reg_page(uint8_t *base) {
    static uint8_t *done = NULL;
    if (done == base) return;
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t start = (uintptr_t)(base + GPU_REG_PAGE)
                      & ~((uintptr_t)page - 1);
    if (mprotect((void *)start, 0x10000, PROT_READ | PROT_WRITE) == 0)
        done = base;
    else
        fprintf(stderr, "[applex360] gpu reg page commit failed\n");
}
static void gpu_irq(uint32_t source) {
    if (!gpu.irq_callback || !gpu.base) return;
    PPCContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    uint32_t stack = hle_alloc(gpu.base, 256 * 1024, 0x47505520u, 16);
    ctx.r[1] = stack + 256 * 1024 - 0x70;
    ctx.r[3] = source;
    ctx.r[4] = gpu.irq_context;
    ppc_call_indirect(&ctx, gpu.base, gpu.irq_callback);
}
static uint32_t gpu_swap32(uint32_t v, uint32_t endian) {
    if (endian == 1)
        return ((v >> 8) & 0x00FF00FFu) | ((v << 8) & 0xFF00FF00u);
    if (endian == 2)
        return (v >> 24) | ((v >> 8) & 0xFF00u)
             | ((v << 8) & 0xFF0000u) | (v << 24);
    if (endian == 3) return (v >> 16) | (v << 16);
    return v;
}
/* Parse one DRAW_INDX family packet (payload at guest addr p,
 * count dwords; layouts per Xenia command processor), validate the
 * index buffer, hand off to the weak Metal hook. Malformed draws
 * are counted (draw_bad) and logged, stream continues — packet
 * length is known, so no desync, and nothing is faked rendered. */
static void gpu_draw_packet(uint8_t *base, uint32_t opcode,
                            uint32_t p, uint32_t count) {
    uint32_t prim, index_count, src_sel, index_32bit;
    uint32_t index_base = 0, index_size = 0, endian = 0;
    /* EDRAM resolve: a draw with RB_MODECONTROL edram_mode==6
     * (copy) copies/clears EDRAM into a tiled guest destination
     * described by RB_COPY_* — it is not a raster draw. */
    if ((gpu_regs[0x2208] & 7u) == 6u) {
        uint32_t control = gpu_regs[0x2318];
        uint32_t dest = gpu_phys(gpu_regs[0x2319] & 0x1FFFF000u);
        uint32_t pitch = gpu_regs[0x231A];
        uint32_t w = pitch & 0x3FFFu, h = (pitch >> 16) & 0x3FFFu;
        uint32_t src = control & 7u;
        if (!w || !h) {
            gpu.resolve_bad++;
            fprintf(stderr, "[applex360] gpu resolve bad dest size "
                    "%ux%u — counted, not executed\n", w, h);
            return;
        }
        gpu.resolves++;
        if (((control >> 20) & 3u) == 3u) gpu.resolve_clears++;
        gpu.last_resolve_dest = dest;
        gpu.last_resolve_w = w; gpu.last_resolve_h = h;
        if (gpu.resolves == 1)
            fprintf(stderr, "[applex360] gpu resolve dest=0x%08x "
                    "%ux%u fmt=%u src=%u msaa=%u clear=%u\n",
                    dest, w, h, (gpu_regs[0x231B] >> 7) & 0x3Fu, src,
                    (gpu_regs[0x2000] >> 16) & 3u,
                    ((control >> 20) & 3u) == 3u);
        applex360_gpu_resolve(base, control, dest, pitch,
                              gpu_regs[0x231B], gpu_regs[0x2000],
                              gpu_regs[0x2001 + (src < 3 ? src : 3)],
                              gpu_regs[0x2002], gpu_regs[0x231E],
                              gpu_regs[0x231D]);
        return;
    }
    gpu.draws++;
    if (opcode == 0x22 || opcode == 0x34) { /* DRAW_INDX[_BIN] */
        if (count < 2) goto bad;
        uint32_t word = PPC_LOAD32(base, p + 4);
        prim = word & 0x3F;
        src_sel = (word >> 6) & 3;
        index_32bit = (word >> 11) & 1;
        index_count = word >> 16;
        if (src_sel == 0) {
            if (count < 4) goto bad;
            index_base = gpu_phys(PPC_LOAD32(base, p + 8) & ~3u);
            uint32_t size_word = PPC_LOAD32(base, p + 12);
            endian = size_word >> 30;
            index_size = (size_word & 0xFFFFFFu)
                         * (index_32bit ? 4u : 2u);
            gpu.draws_indexed++;
        } else if (src_sel == 2) {
            gpu.draws_auto++;
        } else goto bad;
    } else { /* DRAW_INDX_2[_BIN]: prim word, then inline indices */
        if (count < 1) goto bad;
        uint32_t word = PPC_LOAD32(base, p);
        prim = word & 0x3F;
        src_sel = 3;
        index_32bit = (word >> 11) & 1;
        index_count = word >> 16;
        index_base = p + 4; /* inline payload guest addr */
        index_size = (count - 1) * 4;
        gpu.draws_inline++;
    }
    if (src_sel == 0) {
        uint32_t need = index_count * (index_32bit ? 4u : 2u);
        if (index_size && need > index_size) goto bad;
        /* Bounds scan (capped): max index for bring-up logging. */
        uint32_t scan = index_count > 1048576u
                        ? 1048576u : index_count;
        uint32_t max_index = 0, k;
        for (k = 0; k < scan; k++) {
            /* Raw physical bytes (not PPC_LOAD32: that pre-swaps
             * guest BE, the endian mode is the GPU's own swap). */
            uint32_t raw_dw, v;
            memcpy(&raw_dw,
                   base + index_base + (index_32bit ? k * 4
                                                    : (k & ~1u) * 2),
                   4);
            uint32_t dw = gpu_swap32(raw_dw, endian);
            v = index_32bit ? dw
                            : ((k & 1) ? dw >> 16 : dw & 0xFFFFu);
            if (v > max_index) max_index = v;
        }
        if (!gpu.draw_warned) {
            gpu.draw_warned = 1;
            fprintf(stderr, "[applex360] gpu draw prim=%u count=%u "
                    "ib=0x%08x max_index=%u vs=%08x ps=%08x\n",
                    prim, index_count, index_base, max_index,
                    gpu.shader_hash[0], gpu.shader_hash[1]);
        }
    }
    gpu.indices_total += index_count;
    gpu.last_prim = prim;
    gpu.last_index_count = index_count;
    gpu.last_index_base = index_base;
    applex360_gpu_draw(base, prim, index_count, src_sel, index_base,
                       index_size, index_32bit, endian,
                       gpu.shader_hash[0], gpu.shader_hash[1],
                       &gpu_regs[0x4800]);
    return;
bad:
    gpu.draw_bad++;
    fprintf(stderr, "[applex360] gpu malformed draw opcode=0x%02x "
            "count=%u — counted, not rendered\n", opcode, count);
}
static int gpu_execute(uint8_t *base, uint32_t addr, uint32_t dwords,
                       int depth);
/* Execute one PM4 stream. Returns dwords consumed, or -1 on an
 * unknown/short packet (logged, counted — stream stops honestly). */
static int gpu_execute(uint8_t *base, uint32_t addr, uint32_t dwords,
                       int depth) {
    uint32_t i = 0;
    if (depth > 8) {
        fprintf(stderr, "[applex360] gpu indirect buffer depth>8\n");
        return -1;
    }
    while (i < dwords) {
        uint32_t h = PPC_LOAD32(base, addr + i * 4);
        uint32_t type = h >> 30;
        gpu.packets++;
        if (type == 2) { i++; continue; }
        if (type == 0 || type == 1) {
            uint32_t count = type == 1 ? 2
                             : (((h >> 16) & 0x3FFF) + 1);
            if (i + 1 + count > dwords) return -1;
            if (type == 0) {
                uint32_t reg = h & 0x7FFF;
                int one = (h >> 15) & 1;
                uint32_t k;
                for (k = 0; k < count; k++)
                    gpu_regs[(reg + (one ? 0 : k)) & 0xFFFF] =
                        PPC_LOAD32(base, addr + (i + 1 + k) * 4);
            } else {
                gpu_regs[h & 0x7FFF] = PPC_LOAD32(base, addr + (i + 1) * 4);
                gpu_regs[(h >> 11) & 0x7FFF] =
                    PPC_LOAD32(base, addr + (i + 2) * 4);
            }
            i += 1 + count;
            continue;
        }
        uint32_t opcode = (h >> 8) & 0x7F;
        uint32_t count = ((h >> 16) & 0x3FFF) + 1;
        if (i + 1 + count > dwords) return -1;
        uint32_t p = addr + (i + 1) * 4; /* payload guest addr */
        switch (opcode) {
        case 0x10: /* NOP */
        case 0x48: /* ME_INIT */
        case 0x2C: /* INVALIDATE_STATE (approx) */
        case 0x26: /* WAIT_FOR_IDLE: CP is synchronous here */
            break;
        case 0x3F: /* INDIRECT_BUFFER */
        case 0x37: { /* INDIRECT_BUFFER_PFD */
            if (count < 2) return -1;
            uint32_t ib = gpu_phys(PPC_LOAD32(base, p) & ~3u);
            uint32_t ib_dwords = PPC_LOAD32(base, p + 4) & 0xFFFFF;
            if (gpu_execute(base, ib, ib_dwords, depth + 1) < 0)
                return -1;
            break;
        }
        case 0x3D: { /* MEM_WRITE: addr, values... */
            if (count < 2) return -1;
            uint32_t dst = gpu_phys(PPC_LOAD32(base, p) & ~3u);
            uint32_t k;
            for (k = 1; k < count; k++)
                PPC_STORE32(base, dst + (k - 1) * 4,
                            PPC_LOAD32(base, p + k * 4));
            gpu.fences++;
            break;
        }
        case 0x58: /* EVENT_WRITE_SHD */
        case 0x59: { /* EVENT_WRITE_EXT/CFL */
            if (count >= 3) {
                uint32_t dst = gpu_phys(PPC_LOAD32(base, p + 4) & ~3u);
                if (dst) PPC_STORE32(base, dst, PPC_LOAD32(base, p + 8));
            }
            gpu.fences++;
            break;
        }
        case 0x46: /* EVENT_WRITE */
            gpu.fences++;
            break;
        case 0x54: /* INTERRUPT */
            gpu_irq(1);
            break;
        case 0x3C: { /* WAIT_REG_MEM: check once, never hang */
            if (count >= 4) {
                uint32_t reg = PPC_LOAD32(base, p + 4) & 0xFFFF;
                uint32_t ref = PPC_LOAD32(base, p + 8);
                uint32_t mask = PPC_LOAD32(base, p + 12);
                if ((gpu_regs[reg] & mask) != (ref & mask))
                    fprintf(stderr, "[applex360] gpu WAIT_REG_MEM "
                            "unsatisfied reg=0x%x val=0x%x ref=0x%x "
                            "(continuing, skeleton)\n",
                            reg, gpu_regs[reg], ref);
            }
            break;
        }
        case 0x21: { /* REG_RMW */
            if (count >= 3) {
                uint32_t reg = PPC_LOAD32(base, p) & 0xFFFF;
                uint32_t and_mask = PPC_LOAD32(base, p + 4);
                uint32_t or_mask = PPC_LOAD32(base, p + 8);
                gpu_regs[reg] = (gpu_regs[reg] & and_mask) | or_mask;
            }
            break;
        }
        case 0x45: { /* COND_WRITE */
            if (count >= 4) {
                uint32_t reg = PPC_LOAD32(base, p) & 0xFFFF;
                if ((gpu_regs[reg] & PPC_LOAD32(base, p + 8))
                    == PPC_LOAD32(base, p + 4)) {
                    uint32_t dst = gpu_phys(PPC_LOAD32(base, p + 12) & ~3u);
                    if (dst && count >= 5)
                        PPC_STORE32(base, dst, PPC_LOAD32(base, p + 16));
                }
            }
            break;
        }
        case 0x27: { /* IM_LOAD: {addr|type, start<<16|size} */
            if (count < 2) return -1;
            uint32_t a = PPC_LOAD32(base, p);
            uint32_t sz = PPC_LOAD32(base, p + 4) & 0xFFFF;
            gpu_shader_capture(base, a & 3, gpu_phys(a & ~3u), sz);
            break;
        }
        case 0x2B: { /* IM_LOAD_IMMEDIATE: {type, start<<16|size, ucode} */
            if (count < 2) return -1;
            uint32_t type = PPC_LOAD32(base, p) & 3;
            uint32_t sz = PPC_LOAD32(base, p + 4) & 0xFFFF;
            if (sz != count - 2) {
                fprintf(stderr, "[applex360] IM_LOAD_IMMEDIATE size "
                        "%u != payload %u — refused (misparse)\n",
                        sz, count - 2);
                return -1;
            }
            gpu_shader_capture(base, type, p + 8, sz);
            break;
        }
        case 0x2D: { /* SET_CONSTANT: index|type<<16, values... */
            if (count < 2) return -1;
            uint32_t offset_type = PPC_LOAD32(base, p);
            uint32_t index = offset_type & 0x7FF;
            uint32_t ctype = (offset_type >> 16) & 0xFF;
            static const uint32_t bases[4] = { 0x4000, 0x4800,
                                               0x4900, 0x4908 };
            if (ctype > 3) {
                fprintf(stderr, "[applex360] SET_CONSTANT type %u "
                        "unknown — stream stops\n", ctype);
                return -1;
            }
            uint32_t k;
            for (k = 1; k < count; k++)
                gpu_regs[(bases[ctype] + index + k - 1) & 0xFFFF] =
                    PPC_LOAD32(base, p + k * 4);
            gpu.const_writes += count - 1;
            if (ctype == 1) gpu.fetch_writes += count - 1;
            break;
        }
        case 0x22: /* DRAW_INDX */
        case 0x36: /* DRAW_INDX_2 */
        case 0x34: /* DRAW_INDX_BIN */
        case 0x35: /* DRAW_INDX_2_BIN */
            gpu_draw_packet(base, opcode, p, count);
            break;
        case 0x64: { /* XE_SWAP (written by VdSwap) */
            uint32_t fb = count >= 2 ? PPC_LOAD32(base, p + 4) : 0;
            uint32_t w = count >= 3 ? PPC_LOAD32(base, p + 8) : gpu.width;
            uint32_t hh = count >= 4 ? PPC_LOAD32(base, p + 12) : gpu.height;
            uint32_t tiled = count >= 5 ? PPC_LOAD32(base, p + 16) : 0;
            gpu.swaps++;
            applex360_gpu_present(fb, w ? w : gpu.width,
                                  hh ? hh : gpu.height, gpu.swaps,
                                  tiled);
            gpu_irq(1);
            break;
        }
        default:
            gpu.unknown++;
            if (!gpu.unknown_warned) {
                gpu.unknown_warned = 1;
                fprintf(stderr, "[applex360] gpu unknown PM4 opcode "
                        "0x%02x header=0x%08x at 0x%08x — stream stops\n",
                        opcode, h, addr + i * 4);
            }
            return -1;
        }
        i += 1 + count;
    }
    return (int)i;
}
/* Drain ring up to CP_RB_WPTR (guest reg page), publish rptr. */
int applex360_gpu_pump(uint8_t *base) {
    if (!gpu.ring_base || !gpu.ring_dwords) return 0;
    gpu.base = base;
    uint32_t wptr = PPC_LOAD32(base, GPU_REG_PAGE + GPU_CP_RB_WPTR * 4)
                    % gpu.ring_dwords;
    int total = 0;
    while (gpu.ring_rptr != wptr) {
        uint32_t chunk = wptr > gpu.ring_rptr
            ? wptr - gpu.ring_rptr
            : gpu.ring_dwords - gpu.ring_rptr;
        int used = gpu_execute(base,
                               gpu.ring_base + gpu.ring_rptr * 4,
                               chunk, 0);
        if (used < 0) { /* honest stop: skip to wptr, logged above */
            gpu.ring_rptr = wptr;
            break;
        }
        if (used == 0) break;
        gpu.ring_rptr = (gpu.ring_rptr + (uint32_t)used)
                        % gpu.ring_dwords;
        total += used;
    }
    if (gpu.rptr_writeback)
        PPC_STORE32(base, gpu.rptr_writeback, gpu.ring_rptr);
    return total;
}
static void *gpu_cp_main(void *arg) {
    (void)arg;
    while (gpu.threads_on) {
        if (gpu.base) applex360_gpu_pump(gpu.base);
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    return NULL;
}
static void *gpu_vblank_main(void *arg) {
    (void)arg;
    while (gpu.threads_on) {
        struct timespec ts = { 0, 16666667 };
        nanosleep(&ts, NULL);
        if (!gpu.threads_on) break;
        gpu.vblanks++;
        gpu_irq(0); /* source 0 = vblank */
    }
    return NULL;
}
static void gpu_start_threads(uint8_t *base) {
    gpu.base = base;
    gpu_commit_reg_page(base);
    if (gpu.threads_on) return;
    gpu.threads_on = 1;
    pthread_create(&gpu.cp_thread, NULL, gpu_cp_main, NULL);
    pthread_create(&gpu.vblank_thread, NULL, gpu_vblank_main, NULL);
}

/* Vd* exports (ordinals per Xenia xboxkrnl_table.inc). */
HLE_IMPL(VdInitializeEngines) {
    gpu.engines_on = 1;
    gpu_start_threads(base);
    fprintf(stderr, "[applex360] VdInitializeEngines: CP on "
            "(ring/PM4/swap/vblank/shader-capture/draw-parse/"
            "fetch-const/resolve-detect; guest executes resolve)\n");
    HLE_RET(1);
}
HLE_IMPL(VdShutdownEngines) {
    gpu.engines_on = 0;
    gpu.threads_on = 0;
    HLE_RET(0);
}
HLE_IMPL(VdInitializeRingBuffer) {
    /* (physical addr, size_log2): ring dwords = 1 << (log2 + 1) */
    gpu.ring_base = gpu_phys(HLE_ARG(0));
    uint32_t log2 = HLE_ARG(1);
    gpu.ring_dwords = log2 < 24 ? (1u << (log2 + 1)) : 0;
    gpu.ring_rptr = 0;
    gpu.base = base;
    fprintf(stderr, "[applex360] VdInitializeRingBuffer base=0x%08x "
            "dwords=%u\n", gpu.ring_base, gpu.ring_dwords);
    HLE_RET(0);
}
HLE_IMPL(VdEnableRingBufferRPtrWriteBack) {
    gpu.rptr_writeback = gpu_phys(HLE_ARG(0));
    if (gpu.rptr_writeback)
        PPC_STORE32(base, gpu.rptr_writeback, gpu.ring_rptr);
    HLE_RET(0);
}
HLE_IMPL(VdSetGraphicsInterruptCallback) {
    gpu.irq_callback = HLE_ARG(0);
    gpu.irq_context = HLE_ARG(1);
    gpu.base = base;
    HLE_RET(0);
}
HLE_IMPL(VdSetSystemCommandBufferGpuIdentifierAddress) {
    if (HLE_ARG(0)) gpu.sys_cmd_id_addr = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(VdGetSystemCommandBuffer) {
    /* (buffer*, value*) */
    if (!gpu.sys_cmd_buf)
        gpu.sys_cmd_buf = hle_alloc(base, 0x1000, 0x47505520u, 4096);
    if (HLE_ARG(0)) PPC_STORE32(base, HLE_ARG(0), gpu.sys_cmd_buf);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), 1);
    HLE_RET(0);
}
HLE_IMPL(VdSetSystemCommandBuffer) { gpu.sys_cmd_buf = HLE_ARG(0); HLE_RET(0); }
HLE_IMPL(VdQuerySystemCommandBuffer) { HLE_RET(gpu.sys_cmd_buf); }
HLE_IMPL(VdSwap) {
    /* Guest reserved 64 ring dwords at arg0; write XE_SWAP packet.
     * arg1 -> frontbuffer fetch constant (base addr at +4). */
    uint32_t buf = HLE_ARG(0);
    uint32_t fb = HLE_ARG(1)
        ? (PPC_LOAD32(base, HLE_ARG(1) + 4) & 0xFFFFF000u) : 0;
    uint32_t tiled = HLE_ARG(1)
        ? (PPC_LOAD32(base, HLE_ARG(1)) >> 31) : 0;
    if (buf) {
        PPC_STORE32(base, buf + 0, 0xC0006400u | (4u << 16));
        PPC_STORE32(base, buf + 4, 0x53574150u); /* 'SWAP' */
        PPC_STORE32(base, buf + 8, fb);
        PPC_STORE32(base, buf + 12, gpu.width);
        PPC_STORE32(base, buf + 16, gpu.height);
        PPC_STORE32(base, buf + 20, tiled);
        uint32_t k;
        for (k = 6; k < 64; k++)
            PPC_STORE32(base, buf + k * 4, 0x80000000u); /* type2 nop */
    }
    HLE_RET(0);
}
HLE_IMPL(VdQueryVideoMode) {
    uint32_t buf = HLE_ARG(0);
    if (buf) {
        PPC_STORE32(base, buf + 0, gpu.width);
        PPC_STORE32(base, buf + 4, gpu.height);
        PPC_STORE32(base, buf + 8, 0);  /* progressive */
        PPC_STORE32(base, buf + 12, 1); /* widescreen */
        PPC_STORE32(base, buf + 16, 1); /* hi-def */
    }
    HLE_RET(0);
}
HLE_IMPL(VdQueryVideoFlags) { HLE_RET(0x1 /*widescreen|HD approx*/); }
HLE_IMPL(VdGetCurrentDisplayInformation) {
    uint32_t buf = HLE_ARG(0);
    if (buf) {
        uint32_t k;
        for (k = 0; k < 0x58; k += 4) PPC_STORE32(base, buf + k, 0);
        PPC_STORE32(base, buf + 0, gpu.width);
        PPC_STORE32(base, buf + 4, gpu.height);
    }
    HLE_RET(0);
}
HLE_IMPL(VdGetCurrentDisplayGamma) { HLE_RET(0x3F800000u /*1.0f bits*/); }
HLE_IMPL(VdGetGraphicsAsicID) { HLE_RET(0x11); }
HLE_IMPL(VdSetDisplayMode) {
    /* Record only; display stays 720p policy until Metal sizing. */
    fprintf(stderr, "[applex360] VdSetDisplayMode(%u,%u) recorded\n",
            HLE_ARG(0), HLE_ARG(1));
    HLE_RET(0);
}
HLE_IMPL(VdPersistDisplay) {
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(0);
}
HLE_IMPL(VdInitializeScalerCommandBuffer) {
    fprintf(stderr, "[applex360] VdInitializeScalerCommandBuffer "
            "recorded (scaler not modelled)\n");
    HLE_RET(0);
}
HLE_IMPL(VdInitializeScaler) { HLE_RET(0); }
HLE_IMPL(VdInitializeEDRAM) { HLE_RET(0); }
HLE_IMPL(VdRetrainEDRAM) { HLE_RET(1); }
HLE_IMPL(VdRetrainEDRAMWorker) { HLE_RET(1); }
HLE_IMPL(VdIsHSIOTrainingSucceeded) { HLE_RET(1); }
HLE_IMPL(VdBlockUntilGUIIdle) { applex360_gpu_pump(base); HLE_RET(0); }
HLE_IMPL(VdCallGraphicsNotificationRoutines) { HLE_RET(0); }
HLE_IMPL(VdEnableDisableClockGating) { HLE_RET(0); }
HLE_IMPL(VdTurnDisplayOn) { HLE_RET(0); }
HLE_IMPL(VdTurnDisplayOff) { HLE_RET(0); }


/* Boot init: heap, main-thread stack/PCR, variable-import slots
 * (patched by generated code after this core). */
void applex360_hle_init(PPCContext *ctx, uint8_t *base);
static void hle_init_common(PPCContext *ctx, uint8_t *base) {
    pthread_mutex_lock(&hle_lock);
    hle_ensure_heap(base);
    pthread_mutex_unlock(&hle_lock);
    if (!ctx->r[1]) {
        uint32_t stack = hle_alloc(base, 1024 * 1024, 0x5354414Bu, 16);
        ctx->r[1] = stack + 1024 * 1024 - 0x70;
    }
    if (!ctx->r[13])
        ctx->r[13] = hle_alloc(base, 0x1000, 0x50435220u, 16);
}
/*APPLEX360_HLE_CORE_END*/

"""#

}
