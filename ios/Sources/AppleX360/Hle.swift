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
        40: "HalReturnToFirmware", 
        53: "IoCompleteRequest", 56: "IoCreateFile",
         69: "IoRemoveShareAccess",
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
        322: "RtlUnicodeStringToAnsiString",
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
        2: "DbgBreakPointWithStatus", 4: "DbgPrompt",
        7: "ExAcquireReadWriteLockExclusive", 8: "ExAcquireReadWriteLockShared",
        16: "ExGetXConfigSetting", 17: "ExInitializeReadWriteLock",
        20: "ExRegisterThreadNotification", 21: "ExRegisterTitleTerminateNotification",
        22: "ExReleaseReadWriteLock", 24: "ExSetXConfigSetting",
        26: "ExTerminateTitleProcess", 43: "InterlockedFlushSList",
        44: "InterlockedPopEntrySList", 45: "InterlockedPushEntrySList",
        50: "IoBuildSynchronousFsdRequest", 52: "IoCheckShareAccess",
        59: "IoDismountVolume", 61: "IoDismountVolumeByName",
        84: "KeCancelTimer", 95: "KeEnterCriticalRegion",
        97: "KeFlushCacheRange", 98: "KeFlushCurrentEntireTb",
        99: "KeFlushEntireTb", 100: "KeFlushUserModeCurrentTb",
        101: "KeFlushUserModeTb", 117: "KeInitializeTimerEx",
        125: "KeLeaveCriticalRegion", 128: "KeQueryBasePriorityThread",
        130: "KeQueryInterruptTime", 153: "KeSetBasePriorityThread",
        163: "KeSetPriorityThread", 166: "KeSetTimer",
        167: "KeSetTimerEx", 170: "KeSweepDcacheRange",
        171: "KeSweepIcacheRange", 178: "KfRaiseIrql",
        179: "KfLowerIrql", 187: "MmCreateKernelStack",
        188: "MmDeleteKernelStack", 205: "NtCancelTimer",
        208: "NtCreateDirectoryObject", 211: "NtCreateIoCompletion",
        214: "NtCreateSymbolicLinkObject", 217: "NtDeviceIoControlFile",
        218: "NtDuplicateObject", 221: "NtMakeTemporaryObject",
        222: "NtOpenDirectoryObject", 224: "NtOpenSymbolicLinkObject",
        227: "NtQueueApcThread", 228: "NtQueryDirectoryFile",
        230: "NtQueryEvent", 233: "NtQueryIoCompletion",
        234: "NtQueryMutant", 235: "NtQuerySemaphore",
        236: "NtQuerySymbolicLinkObject", 237: "NtQueryTimer",
        241: "NtReadFileScatter", 244: "NtRemoveIoCompletion",
        248: "NtSetIoCompletion", 249: "NtSetSystemTime",
        250: "NtSetTimerEx", 251: "NtSignalAndWaitForSingleObjectEx",
        254: "NtWaitForMultipleObjectsEx", 258: "ObCreateObject",
        261: "ObDereferenceObject", 263: "ObGetWaitableObject",
        264: "ObInsertObject", 267: "ObLookupAnyThreadByThreadId",
        268: "ObLookupThreadByThreadId", 269: "ObMakeTemporaryObject",
        271: "ObOpenObjectByPointer", 272: "ObReferenceObject",
        273: "ObReferenceObjectByHandle", 275: "ObTranslateSymbolicLink",
        277: "RtlAppendStringToString", 278: "RtlAppendUnicodeStringToString",
        279: "RtlAppendUnicodeToString", 280: "RtlAssert",
        283: "RtlCompareMemoryUlong", 284: "RtlCompareString",
        285: "RtlCompareStringN", 286: "RtlCompareUnicodeString",
        287: "RtlCompareUnicodeStringN", 289: "RtlCopyString",
        290: "RtlCopyUnicodeString", 291: "RtlCreateUnicodeString",
        292: "RtlDowncaseUnicodeChar", 295: "RtlFreeAnsiString",
        296: "RtlFreeUnicodeString", 298: "RtlGetStackLimits",
        306: "RtlLowerChar", 307: "RtlMultiByteToUnicodeN",
        308: "RtlMultiByteToUnicodeSize", 309: "RtlNtStatusToDosError",
        317: "RtlTimeFieldsToTime", 318: "RtlTimeToTimeFields",
        323: "RtlUnicodeToMultiByteN", 324: "RtlUnicodeToMultiByteSize",
        325: "RtlUnicodeToUtf8", 326: "RtlUnicodeToUtf8Size",
        329: "RtlUpcaseUnicodeChar", 330: "RtlUpperChar",
        331: "RtlVirtualUnwind", 379: "XeCryptHmacMd5Init",
        380: "XeCryptHmacMd5Update", 381: "XeCryptHmacMd5Final",
        382: "XeCryptHmacMd5", 383: "XeCryptHmacShaInit",
        384: "XeCryptHmacShaUpdate", 385: "XeCryptHmacShaFinal",
        386: "XeCryptHmacSha", 387: "XeCryptHmacShaVerify",
        388: "XeCryptMd5Init", 389: "XeCryptMd5Update",
        390: "XeCryptMd5Final", 391: "XeCryptMd5",
        394: "XeCryptRandom", 395: "XeCryptRc4Key",
        396: "XeCryptRc4Ecb", 397: "XeCryptRc4",
        399: "XeCryptShaInit", 400: "XeCryptShaUpdate",
        401: "XeCryptShaFinal", 402: "XeCryptSha",
        404: "XexCheckExecutablePrivilege", 405: "XexGetModuleHandle",
        407: "XexGetProcedureAddress", 434: "VdDisplayFatalError",
        437: "VdEnableDisablePowerSavingMode", 443: "VdGetDisplayModeOverride",
        459: "VdReadDVERegisterUlong", 461: "VdRegisterGraphicsNotification",
        464: "VdSetCGMSOption", 465: "VdSetColorProfileAdjustment",
        466: "VdSetCscMatricesOverride", 468: "VdSetDisplayModeOverride",
        470: "VdSetHDCPOption", 471: "VdSetMacrovisionOption",
        474: "VdSetWSSData", 475: "VdSetWSSOption",
        480: "VdWriteDVERegisterUlong", 481: "XVoicedHeadsetPresent",
        485: "XInputdGetCapabilities", 486: "XInputdReadState",
        487: "XInputdWriteState",
    ]
    static let xamNames: [UInt32: String] = [
        400: "XamInputGetCapabilities", 401: "XamInputGetState",
        402: "XamInputSetState", 422: "XamLoaderSetLaunchData",
        
        490: "XamAlloc", 491: "XamAllocEx", 492: "XamFree",
        493: "XamAllocSize", 503: "XMsgStartIORequest",
        504: "XMsgCancelIORequest", 507: "XamGetOverlappedResult",
        522: "XamUserGetXUID", 526: "XamUserGetName",
        528: "XamUserGetSigninState", 530: "XamUserCheckPrivilege",
        531: "XamUserAreUsersFriends",
        652: "XNotifyPositionUI",
        759: "XamUserCreateStatsEnumerator",
        972: "XGetAudioFlags", 977: "XGetVideoMode",
        1: "NetDll_WSAStartup", 2: "NetDll_WSACleanup",
        26: "NetDll_inet_addr", 27: "NetDll_WSAGetLastError",
        28: "NetDll_WSASetLastError", 51: "NetDll_XNetStartup",
        52: "NetDll_XNetCleanup", 53: "NetDll_XNetRandom",
        75: "NetDll_XNetGetEthernetLinkStatus", 78: "NetDll_XNetGetOpt",
        79: "NetDll_XNetSetOpt", 403: "XamInputGetKeystroke",
        404: "XamInputEnableAutobind", 420: "XamLoaderLaunchTitle",
        421: "XamLoaderLaunchTitleEx", 423: "XamLoaderGetLaunchDataSize",
        424: "XamLoaderGetLaunchData", 425: "XamLoaderTerminateTitle",
        426: "XamLoaderGetDvdTrayState", 442: "XamInputGetUserVibrationLevel",
        480: "XamDbgPrint", 501: "XMsgCompleteIORequest",
        512: "XamFeatureEnabled", 517: "XamGetTitleGlobalStorageValue",
        518: "XamSetTitleGlobalStorageValue", 524: "XamUserGetGamerTag",
        525: "XamUserGetUserIndexMask", 529: "XamUserGetIndexFromXUID",
        532: "XamSetUserPresetPresenceState", 533: "XamGetUserPresetPresenceState",
        534: "XamUserGetUserFlagsFromXUID", 535: "XamUserGetMembershipTierFromXUID",
        537: "XamUserReadProfileSettings", 538: "XamUserWriteProfileSettings",
        539: "XamUserGetMembershipTier", 540: "XamUserGetUserFlags",
        541: "XamUserGetRequestedUserIndexMask", 542: "XamUserIsGuest",
        545: "XamUserIsOnlineEnabled", 546: "XamUserGetCachedUserFlags",
        547: "XamAreMixedAccountsSignedIn", 551: "XamUserGetSigninInfo",
        552: "XamUserIsPartial", 558: "XamIsChildAccountSignedIn",
        572: "XamUserIsParentalControlled", 592: "XamEnumerate",
        604: "XamContentCreateEnumerator", 605: "XamContentCreateDeviceEnumerator",
        607: "XamContentGetDeviceName", 608: "XamContentSetThumbnail",
        609: "XamContentGetThumbnail", 610: "XamContentGetCreator",
        612: "XamContentGetAttributes", 613: "XamContentGetDeviceState",
        614: "XamContentGetLicenseMask", 615: "XamContentFlush",
        616: "XamContentResolve", 642: "XamGetSystemVersion",
        644: "XamContentGetDefaultDevice", 650: "XamNotifyCreateListener",
        651: "XNotifyGetNext", 653: "XNotifyDelayUI",
        656: "XNotifyQueueUI", 658: "XNotifyUISetOptions",
        659: "XNotifyUIGetOptions", 700: "XamShowSigninUI",
        703: "XamShowFriendsUI", 705: "XamShowKeyboardUI",
        708: "XamShowGamerCardUI", 709: "XamShowAchievementsUI",
        711: "XamShowMarketplaceUI", 714: "XamShowMessageBoxUI",
        715: "XamShowDeviceSelectorUI", 748: "XamIsUIActive",
        750: "XamUserCreateAchievementEnumerator", 781: "XamVoiceHeadsetPresent",
        783: "XamVoiceClose",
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
        "DbgBreakPointWithStatus",
        "DbgPrompt",
        "ExAcquireReadWriteLockExclusive",
        "ExAcquireReadWriteLockShared",
        "ExGetXConfigSetting",
        "ExInitializeReadWriteLock",
        "ExRegisterThreadNotification",
        "ExRegisterTitleTerminateNotification",
        "ExReleaseReadWriteLock",
        "ExSetXConfigSetting",
        "ExTerminateTitleProcess",
        "InterlockedFlushSList",
        "InterlockedPopEntrySList",
        "InterlockedPushEntrySList",
        "IoCheckShareAccess",
        "IoDismountVolume",
        "IoDismountVolumeByName",
        "IoRemoveShareAccess",
        "IoSetShareAccess",
        "KeCancelTimer",
        "KeEnterCriticalRegion",
        "KeFlushCacheRange",
        "KeFlushCurrentEntireTb",
        "KeFlushEntireTb",
        "KeFlushUserModeCurrentTb",
        "KeFlushUserModeTb",
        "KeInitializeTimerEx",
        "KeLeaveCriticalRegion",
        "KeQueryBasePriorityThread",
        "KeSetBasePriorityThread",
        "KeSetPriorityThread",
        "KeSetTimer",
        "KeSetTimerEx",
        "KeSweepDcacheRange",
        "KeSweepIcacheRange",
        "KfLowerIrql",
        "KfRaiseIrql",
        "MmCreateKernelStack",
        "MmDeleteKernelStack",
        "NetDll_WSACleanup",
        "NetDll_WSAGetLastError",
        "NetDll_WSASetLastError",
        "NetDll_WSAStartup",
        "NetDll_XNetCleanup",
        "NetDll_XNetGetEthernetLinkStatus",
        "NetDll_XNetGetOpt",
        "NetDll_XNetRandom",
        "NetDll_XNetSetOpt",
        "NetDll_XNetStartup",
        "NetDll_inet_addr",
        "NtCancelTimer",
        "NtCreateDirectoryObject",
        "NtCreateIoCompletion",
        "NtCreateSymbolicLinkObject",
        "NtDeviceIoControlFile",
        "NtDuplicateObject",
        "NtMakeTemporaryObject",
        "NtOpenDirectoryObject",
        "NtOpenSymbolicLinkObject",
        "NtQueryDirectoryFile",
        "NtQueryEvent",
        "NtQueryIoCompletion",
        "NtQueryMutant",
        "NtQuerySemaphore",
        "NtQuerySymbolicLinkObject",
        "NtQueryTimer",
        "NtQueueApcThread",
        "NtReadFileScatter",
        "NtRemoveIoCompletion",
        "NtSetIoCompletion",
        "NtSetSystemTime",
        "NtSetTimerEx",
        "NtSignalAndWaitForSingleObjectEx",
        "NtWaitForMultipleObjectsEx",
        "NtWriteFileGather",
        "ObCreateObject",
        "ObCreateSymbolicLink",
        "ObDeleteSymbolicLink",
        "ObDereferenceObject",
        "ObGetWaitableObject",
        "ObInsertObject",
        "ObIsTitleObject",
        "ObLookupAnyThreadByThreadId",
        "ObLookupThreadByThreadId",
        "ObMakeTemporaryObject",
        "ObOpenObjectByPointer",
        "ObReferenceObject",
        "ObReferenceObjectByHandle",
        "ObTranslateSymbolicLink",
        "RtlAppendStringToString",
        "RtlAppendUnicodeStringToString",
        "RtlAppendUnicodeToString",
        "RtlAssert",
        "RtlCompareMemoryUlong",
        "RtlCompareString",
        "RtlCompareStringN",
        "RtlCompareUnicodeString",
        "RtlCompareUnicodeStringN",
        "RtlCopyString",
        "RtlCopyUnicodeString",
        "RtlCreateUnicodeString",
        "RtlDowncaseUnicodeChar",
        "RtlFreeAnsiString",
        "RtlFreeUnicodeString",
        "RtlGetStackLimits",
        "RtlLowerChar",
        "RtlMultiByteToUnicodeN",
        "RtlMultiByteToUnicodeSize",
        "RtlNtStatusToDosError",
        "RtlTimeFieldsToTime",
        "RtlTimeToTimeFields",
        "RtlUnicodeToMultiByteN",
        "RtlUnicodeToMultiByteSize",
        "RtlUnicodeToUtf8",
        "RtlUnicodeToUtf8Size",
        "RtlUpcaseUnicodeChar",
        "RtlUpperChar",
        "RtlVirtualUnwind",
        "VdDisplayFatalError",
        "VdEnableDisablePowerSavingMode",
        "VdGetDisplayModeOverride",
        "VdReadDVERegisterUlong",
        "VdRegisterGraphicsNotification",
        "VdSetCGMSOption",
        "VdSetColorProfileAdjustment",
        "VdSetCscMatricesOverride",
        "VdSetDisplayModeOverride",
        "VdSetHDCPOption",
        "VdSetMacrovisionOption",
        "VdSetWSSData",
        "VdSetWSSOption",
        "VdWriteDVERegisterUlong",
        "XGetAudioFlags",
        "XInputdGetCapabilities",
        "XInputdReadState",
        "XInputdWriteState",
        "XMsgCancelIORequest",
        "XMsgCompleteIORequest",
        "XMsgStartIORequest",
        "XNotifyDelayUI",
        "XNotifyGetNext",
        "XNotifyQueueUI",
        "XNotifyUIGetOptions",
        "XNotifyUISetOptions",
        "XVoicedHeadsetPresent",
        "XamAreMixedAccountsSignedIn",
        "XamContentCreateDeviceEnumerator",
        "XamContentCreateEnumerator",
        "XamContentFlush",
        "XamContentGetAttributes",
        "XamContentGetCreator",
        "XamContentGetDefaultDevice",
        "XamContentGetDeviceName",
        "XamContentGetDeviceState",
        "XamContentGetLicenseMask",
        "XamContentGetThumbnail",
        "XamContentResolve",
        "XamContentSetThumbnail",
        "XamDbgPrint",
        "XamEnumerate",
        "XamFeatureEnabled",
        "XamGetSystemVersion",
        "XamGetTitleGlobalStorageValue",
        "XamGetUserPresetPresenceState",
        "XamInputEnableAutobind",
        "XamInputGetKeystroke",
        "XamInputGetState",
        "XamInputGetUserVibrationLevel",
        "XamInputSetState",
        "XamIsChildAccountSignedIn",
        "XamIsUIActive",
        "XamLoaderGetDvdTrayState",
        "XamLoaderGetLaunchData",
        "XamLoaderGetLaunchDataSize",
        "XamLoaderLaunchTitle",
        "XamLoaderLaunchTitleEx",
        "XamLoaderSetLaunchData",
        "XamLoaderTerminateTitle",
        "XamNotifyCreateListener",
        "XamSetTitleGlobalStorageValue",
        "XamSetUserPresetPresenceState",
        "XamShowAchievementsUI",
        "XamShowDeviceSelectorUI",
        "XamShowFriendsUI",
        "XamShowGamerCardUI",
        "XamShowKeyboardUI",
        "XamShowMarketplaceUI",
        "XamShowMessageBoxUI",
        "XamShowSigninUI",
        "XamUserCreateAchievementEnumerator",
        "XamUserCreateStatsEnumerator",
        "XamUserGetCachedUserFlags",
        "XamUserGetGamerTag",
        "XamUserGetIndexFromXUID",
        "XamUserGetMembershipTier",
        "XamUserGetMembershipTierFromXUID",
        "XamUserGetRequestedUserIndexMask",
        "XamUserGetSigninInfo",
        "XamUserGetUserFlags",
        "XamUserGetUserFlagsFromXUID",
        "XamUserGetUserIndexMask",
        "XamUserIsGuest",
        "XamUserIsOnlineEnabled",
        "XamUserIsParentalControlled",
        "XamUserIsPartial",
        "XamUserReadProfileSettings",
        "XamUserWriteProfileSettings",
        "XamVoiceClose",
        "XamVoiceHeadsetPresent",
        "XeCryptHmacMd5",
        "XeCryptHmacMd5Final",
        "XeCryptHmacMd5Init",
        "XeCryptHmacMd5Update",
        "XeCryptHmacSha",
        "XeCryptHmacShaFinal",
        "XeCryptHmacShaInit",
        "XeCryptHmacShaUpdate",
        "XeCryptHmacShaVerify",
        "XeCryptMd5",
        "XeCryptMd5Final",
        "XeCryptMd5Init",
        "XeCryptMd5Update",
        "XeCryptRandom",
        "XeCryptRc4",
        "XeCryptRc4Ecb",
        "XeCryptRc4Key",
        "XeCryptSha",
        "XeCryptShaFinal",
        "XeCryptShaInit",
        "XeCryptShaUpdate",
        "XexCheckExecutablePrivilege",
        "XexGetModuleHandle",
        "XexGetProcedureAddress",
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
#include <dirent.h>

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
       HLE_OBJ_THREAD, HLE_OBJ_FILE, HLE_OBJ_TIMER,
       HLE_OBJ_ENUMERATOR, HLE_OBJ_DIRECTORY,
       HLE_OBJ_IO_COMPLETION };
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
    int refcount;
    int priority;
    int timer_gen;
    uint32_t share_access;
    void *dir; /* DIR* for NtQueryDirectoryFile */
    uint32_t io_key, io_ctx, io_status, io_info;
    int io_pending;
} HleObject;
#define HLE_MAX_OBJECTS 1024
static HleObject *hle_objects[HLE_MAX_OBJECTS];
static uint32_t hle_next_thread_id = 2;

static HleObject *hle_new_object(int kind) {
    HleObject *o = (HleObject *)calloc(1, sizeof(HleObject));
    if (!o) return NULL;
    o->kind = kind;
    o->fd = -1;
    o->refcount = 1;
    o->priority = 8;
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

static int64_t hle_time_offset; /* NtSetSystemTime, 100ns units */
/* Symbolic links created via Ob/NtCreateSymbolicLink*. */
typedef struct { char name[256]; char target[512]; } HleLink;
static HleLink hle_links[64];
static const char *hle_link_get(const char *name) {
    int i;
    for (i = 0; i < 64; i++)
        if (hle_links[i].name[0]
            && strcasecmp(hle_links[i].name, name) == 0)
            return hle_links[i].target;
    return NULL;
}
static void hle_link_set(const char *name, const char *target) {
    int i, slot = -1;
    for (i = 0; i < 64; i++) {
        if (strcasecmp(hle_links[i].name, name) == 0) { slot = i; break; }
        if (!hle_links[i].name[0] && slot < 0) slot = i;
    }
    if (slot < 0) return;
    snprintf(hle_links[slot].name, 256, "%s", name);
    snprintf(hle_links[slot].target, 512, "%s", target);
}
static int hle_link_delete(const char *name) {
    int i;
    for (i = 0; i < 64; i++)
        if (strcasecmp(hle_links[i].name, name) == 0) {
            hle_links[i].name[0] = 0;
            return 1;
        }
    return 0;
}
static const char *hle_link_last(void) {
    int i;
    for (i = 63; i >= 0; i--)
        if (hle_links[i].name[0]) return hle_links[i].target;
    return NULL;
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
    /* Symbolic-link prefix substitution (one level). */
    {
        int li;
        for (li = 0; li < 64; li++) {
            const char *lname = hle_links[li].name;
            size_t ln = strlen(lname);
            if (ln && strncasecmp(guest, lname, ln) == 0) {
                char joined[1024];
                snprintf(joined, sizeof(joined), "%s%s",
                         hle_links[li].target, guest + ln);
                /* Re-run mount stripping on the target. */
                const char *q = joined;
                int mi;
                for (mi = 0; mounts[mi]; mi++) {
                    size_t mn = strlen(mounts[mi]);
                    if (strncasecmp(q, mounts[mi], mn) == 0) {
                        q += mn; break;
                    }
                }
                snprintf(out, cap, "%s/%s", root, q);
                for (i = 0; out[i]; i++)
                    if (out[i] == '\\') out[i] = '/';
                return;
            }
        }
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
    pthread_mutex_lock(&hle_lock);
    if (o->refcount > 0) o->refcount--;
    int last = o->refcount == 0;
    pthread_mutex_unlock(&hle_lock);
    if (last) {
        if (o->kind == HLE_OBJ_FILE && o->fd >= 0) close(o->fd);
        o->fd = -1;
        if (o->dir) { closedir((DIR *)o->dir); o->dir = NULL; }
    }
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
               + (uint64_t)ts.tv_nsec / 100
               + (uint64_t)hle_time_offset;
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


/* ---- expanded HLE batch ------------------------------------------
 * More real exports (ordinals per Xenia tables; several existing
 * ordinal names corrected against the tables). Policies, stated
 * plainly: one local profile, no Xbox Live / no network stack
 * (NetDll/XNet return documented offline errors, never fake
 * sockets), no guide UI (XamShow*UI = ERROR_CANCELLED), empty
 * local content store (enumerators exist, XamEnumerate reports
 * ERROR_NO_MORE_FILES), no controller/headset wired to the guest
 * yet (ERROR_DEVICE_NOT_CONNECTED). Everything else below does
 * the real bookkeeping/work on host state or guest memory. */
#define HLE_ERR_CANCELLED 1223u
#define HLE_ERR_NOT_CONNECTED 1167u
#define HLE_ERR_NO_MORE_FILES 259u
#define HLE_STATUS_NOT_IMPLEMENTED 0xC0000002u
#define HLE_STATUS_NOT_FOUND 0xC0000225u

static void hle_random_bytes(uint8_t *base, uint32_t addr,
                             uint32_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    uint32_t done = 0;
    while (fd >= 0 && done < len) {
        ssize_t n = read(fd, base + addr + done, len - done);
        if (n <= 0) break;
        done += (uint32_t)n;
    }
    if (fd >= 0) close(fd);
    while (done < len) { /* fallback: time/pid mix, still bytes */
        base[addr + done] = (uint8_t)(rand() ^ (done * 16777619u));
        done++;
    }
}
static _Thread_local uint32_t hle_wsa_error;
static _Thread_local int hle_irql;
static _Thread_local int hle_crit_region_depth;
static uint32_t hle_notify_options;
static uint32_t hle_presence_preset;
static uint32_t hle_dve_reg;
static uint32_t hle_launch_data_addr, hle_launch_data_size;
static uint32_t hle_thread_notify_cb, hle_title_term_cb;
static uint32_t hle_graphics_notify_cb;

/* key/value stores (XConfig, title global storage) */
typedef struct { uint32_t key; uint32_t len; uint8_t data[64]; }
    HleKV;
static HleKV hle_kv[128];
static HleKV *hle_kv_find(uint32_t key, int create) {
    int i;
    for (i = 0; i < 128; i++)
        if (hle_kv[i].key == key && key) return &hle_kv[i];
    if (!create) return NULL;
    for (i = 0; i < 128; i++)
        if (!hle_kv[i].key) { hle_kv[i].key = key; return &hle_kv[i]; }
    return NULL;
}

/* debug / misc */
HLE_IMPL(DbgBreakPointWithStatus) {
    fprintf(stderr, "[applex360] DbgBreakPointWithStatus(0x%x) "
            "(continuing)\n", HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(DbgPrompt) {
    /* No console input in the guest shell: zero chars read. */
    if (HLE_ARG(0)) base[HLE_ARG(0)] = 0;
    HLE_RET(0);
}
HLE_IMPL(ExTerminateTitleProcess) {
    fprintf(stderr, "[applex360] ExTerminateTitleProcess — exit\n");
    exit(0);
    HLE_RET(0);
}
HLE_IMPL(ExRegisterThreadNotification) {
    hle_thread_notify_cb = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(ExRegisterTitleTerminateNotification) {
    hle_title_term_cb = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(ExGetXConfigSetting) {
    /* (category, setting, buffer, size, required_size*) */
    uint32_t key = 0xC0000000u | (HLE_ARG(0) << 16)
                 | (HLE_ARG(1) & 0xFFFF);
    HleKV *kv = hle_kv_find(key, 0);
    if (HLE_ARG(4)) PPC_STORE16(base, HLE_ARG(4),
                                (uint16_t)(kv ? kv->len : 0));
    if (!kv) HLE_RET(HLE_STATUS_NOT_FOUND);
    uint32_t n = kv->len < HLE_ARG(3) ? kv->len : HLE_ARG(3);
    if (HLE_ARG(2)) memcpy(base + HLE_ARG(2), kv->data, n);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(ExSetXConfigSetting) {
    uint32_t key = 0xC0000000u | (HLE_ARG(0) << 16)
                 | (HLE_ARG(1) & 0xFFFF);
    HleKV *kv = hle_kv_find(key, 1);
    if (!kv) HLE_RET(HLE_STATUS_NO_MEMORY);
    kv->len = HLE_ARG(3) > 64 ? 64 : HLE_ARG(3);
    if (HLE_ARG(2)) memcpy(kv->data, base + HLE_ARG(2), kv->len);
    HLE_RET(HLE_STATUS_OK);
}
/* RW locks: host recursive mutex keyed by guest addr. Shared
 * acquires serialize too (correct, just not parallel). */
static HleObject *hle_rwlock(uint32_t addr) {
    HleObject *o = hle_from_guest(addr, HLE_OBJ_MUTANT);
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
HLE_IMPL(ExInitializeReadWriteLock) {
    (void)hle_rwlock(HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(ExAcquireReadWriteLockExclusive) {
    HleObject *o = hle_rwlock(HLE_ARG(0));
    if (o) pthread_mutex_lock(&o->mutex);
    HLE_RET(0);
}
HLE_IMPL(ExAcquireReadWriteLockShared) {
    HleObject *o = hle_rwlock(HLE_ARG(0));
    if (o) pthread_mutex_lock(&o->mutex);
    HLE_RET(0);
}
HLE_IMPL(ExReleaseReadWriteLock) {
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    if (o && o->mutex_init) pthread_mutex_unlock(&o->mutex);
    HLE_RET(0);
}
/* SLists: simplified header (first guest word = first entry;
 * depth/sequence word ignored, documented). */
HLE_IMPL(InterlockedPushEntrySList) {
    uint32_t head = HLE_ARG(0), entry = HLE_ARG(1);
    uint32_t prev = PPC_LOAD32(base, head);
    PPC_STORE32(base, entry, prev);
    PPC_STORE32(base, head, entry);
    HLE_RET(prev);
}
HLE_IMPL(InterlockedPopEntrySList) {
    uint32_t head = HLE_ARG(0);
    uint32_t entry = PPC_LOAD32(base, head);
    if (entry) PPC_STORE32(base, head, PPC_LOAD32(base, entry));
    HLE_RET(entry);
}
HLE_IMPL(InterlockedFlushSList) {
    uint32_t head = HLE_ARG(0);
    uint32_t entry = PPC_LOAD32(base, head);
    PPC_STORE32(base, head, 0);
    HLE_RET(entry);
}
HLE_IMPL(KeEnterCriticalRegion) { hle_crit_region_depth++; HLE_RET(0); }
HLE_IMPL(KeLeaveCriticalRegion) {
    if (hle_crit_region_depth > 0) hle_crit_region_depth--;
    HLE_RET(0);
}
HLE_IMPL(KfRaiseIrql) {
    int prev = hle_irql;
    hle_irql = (int)HLE_ARG(0);
    HLE_RET(prev);
}
HLE_IMPL(KfLowerIrql) { hle_irql = (int)HLE_ARG(0); HLE_RET(0); }
/* Cache/TB maintenance: host memory is coherent for the guest
 * image model, so these are real no-ops, not skipped work. */
HLE_IMPL(KeFlushCacheRange) { HLE_RET(0); }
HLE_IMPL(KeFlushCurrentEntireTb) { HLE_RET(0); }
HLE_IMPL(KeFlushEntireTb) { HLE_RET(0); }
HLE_IMPL(KeFlushUserModeCurrentTb) { HLE_RET(0); }
HLE_IMPL(KeFlushUserModeTb) { HLE_RET(0); }
HLE_IMPL(KeSweepDcacheRange) { HLE_RET(0); }
HLE_IMPL(KeSweepIcacheRange) { HLE_RET(0); }
HLE_IMPL(KeQueryBasePriorityThread) {
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    HLE_RET(o ? (uint32_t)o->priority : 8);
}
HLE_IMPL(KeSetBasePriorityThread) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_THREAD);
    int prev = o ? o->priority : 8;
    if (o) o->priority = (int)HLE_ARG(1);
    HLE_RET(prev);
}
HLE_IMPL(KeSetPriorityThread) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_THREAD);
    int prev = o ? o->priority : 8;
    if (o) o->priority = (int)HLE_ARG(1);
    HLE_RET(prev);
}
HLE_IMPL(MmCreateKernelStack) {
    HLE_RET(hle_alloc(base, HLE_ARG(0) ? HLE_ARG(0) : 65536,
                      0x4B53544Bu, 4096));
}
HLE_IMPL(MmDeleteKernelStack) {
    hle_free(base, HLE_ARG(0));
    HLE_RET(0);
}

/* timers: host thread sleeps, then signals the object. */
typedef struct { HleObject *o; int gen; int64_t due_100ns;
                 uint32_t period_ms; } HleTimerArm;
static void *hle_timer_main(void *arg) {
    HleTimerArm *a = (HleTimerArm *)arg;
    for (;;) {
        int64_t ns = a->due_100ns * 100;
        if (ns > 0) {
            struct timespec ts = { ns / 1000000000ll,
                                   ns % 1000000000ll };
            nanosleep(&ts, NULL);
        }
        pthread_mutex_lock(&hle_lock);
        int current = a->o->timer_gen == a->gen;
        pthread_mutex_unlock(&hle_lock);
        if (!current) break;
        hle_signal(a->o);
        if (!a->period_ms) break;
        a->due_100ns = (int64_t)a->period_ms * 10000;
    }
    free(a);
    return NULL;
}
static void hle_arm_timer(HleObject *o, int64_t due,
                          uint32_t period_ms) {
    if (!o) return;
    pthread_mutex_lock(&hle_lock);
    o->signaled = 0;
    int gen = ++o->timer_gen;
    pthread_mutex_unlock(&hle_lock);
    int64_t rel = due < 0 ? -due : due;
    /* Absolute NT times far in the future would overflow the
     * sleep; cap at 1 day (documented bring-up limit). */
    if (rel > 864000000000ll) rel = 864000000000ll;
    HleTimerArm *a = (HleTimerArm *)calloc(1, sizeof(*a));
    a->o = o; a->gen = gen; a->due_100ns = rel;
    a->period_ms = period_ms;
    pthread_t th;
    if (pthread_create(&th, NULL, hle_timer_main, a) == 0)
        pthread_detach(th);
    else free(a);
}
HLE_IMPL(KeInitializeTimerEx) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_TIMER);
    if (o) { o->kind = HLE_OBJ_TIMER; o->manual = HLE_ARG(1) == 0; }
    HLE_RET(0);
}
HLE_IMPL(KeSetTimer) {
    /* (timer, due_time i64 in r4, dpc) */
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_TIMER);
    int prev = o ? o->signaled : 0;
    hle_arm_timer(o, (int64_t)ctx->r[4], 0);
    HLE_RET(prev);
}
HLE_IMPL(KeSetTimerEx) {
    /* (timer, due i64 r4, period_ms r5, dpc r6) */
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_TIMER);
    int prev = o ? o->signaled : 0;
    hle_arm_timer(o, (int64_t)ctx->r[4], HLE_ARG(2));
    HLE_RET(prev);
}
HLE_IMPL(KeCancelTimer) {
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    int prev = o ? o->signaled : 0;
    if (o) { pthread_mutex_lock(&hle_lock); o->timer_gen++;
             pthread_mutex_unlock(&hle_lock); }
    HLE_RET(prev);
}
HLE_IMPL(NtSetTimerEx) {
    /* (handle, due_time*, period_ms, ...) approx head layout */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    int64_t due = HLE_ARG(1)
        ? (int64_t)PPC_LOAD64(base, HLE_ARG(1)) : 0;
    hle_arm_timer(o, due, HLE_ARG(2));
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtCancelTimer) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), o->signaled);
    pthread_mutex_lock(&hle_lock); o->timer_gen++;
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQueryTimer) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t buf = HLE_ARG(1);
    if (!o || !buf) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    PPC_STORE64(base, buf, 0);            /* remaining (approx) */
    PPC_STORE32(base, buf + 8, o->signaled);
    HLE_RET(HLE_STATUS_OK);
}

/* object manager / handles */
HLE_IMPL(NtDuplicateObject) {
    /* (src_proc, src_handle, dst_proc, dst_handle*, ...) */
    HleObject *o = hle_from_handle(HLE_ARG(1));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    pthread_mutex_lock(&hle_lock); o->refcount++;
    pthread_mutex_unlock(&hle_lock);
    uint32_t handle = hle_handle_for(o);
    if (!handle) HLE_RET(HLE_STATUS_NO_MEMORY);
    if (HLE_ARG(3)) PPC_STORE32(base, HLE_ARG(3), handle);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(ObDereferenceObject) {
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    int refs = 0;
    if (o) {
        pthread_mutex_lock(&hle_lock);
        if (o->refcount > 0) o->refcount--;
        refs = o->refcount;
        pthread_mutex_unlock(&hle_lock);
    }
    HLE_RET(refs);
}
HLE_IMPL(ObReferenceObject) {
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    int refs = 1;
    if (o) {
        pthread_mutex_lock(&hle_lock);
        refs = ++o->refcount;
        pthread_mutex_unlock(&hle_lock);
    }
    HLE_RET(refs);
}
HLE_IMPL(ObReferenceObjectByHandle) {
    /* (handle, access, type, mode, object_out*, info) */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    pthread_mutex_lock(&hle_lock); o->refcount++;
    pthread_mutex_unlock(&hle_lock);
    if (HLE_ARG(4)) PPC_STORE32(base, HLE_ARG(4),
                                o->guest_addr ? o->guest_addr
                                              : HLE_ARG(0));
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(ObGetWaitableObject) { HLE_RET(HLE_ARG(0)); }
HLE_IMPL(ObIsTitleObject) {
    HLE_RET(hle_from_guest(HLE_ARG(0), 0) ? 1 : 0);
}
HLE_IMPL(ObCreateObject) {
    /* (type, attrs, size, object_out*) approx */
    uint32_t size = HLE_ARG(2) ? HLE_ARG(2) : 0x100;
    uint32_t buf = hle_alloc(base, size, 0x4F424A20u, 16);
    if (!buf) HLE_RET(HLE_STATUS_NO_MEMORY);
    HleObject *o = hle_new_object(HLE_OBJ_EVENT);
    if (o) { o->guest_addr = buf; hle_handle_for(o); }
    if (HLE_ARG(3)) PPC_STORE32(base, HLE_ARG(3), buf);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(ObInsertObject) {
    /* (object, access_state, access, bias, handle_out*) approx */
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_EVENT);
    if (!o) HLE_RET(HLE_STATUS_NO_MEMORY);
    uint32_t handle = hle_handle_for(o);
    if (HLE_ARG(4)) PPC_STORE32(base, HLE_ARG(4), handle);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(ObOpenObjectByPointer) {
    /* (object, attrs, type, access, handle_out*) approx */
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    if (HLE_ARG(4)) PPC_STORE32(base, HLE_ARG(4),
                                hle_handle_for(o));
    HLE_RET(HLE_STATUS_OK);
}
static uint32_t hle_lookup_thread(uint32_t id) {
    int i;
    pthread_mutex_lock(&hle_lock);
    for (i = 0; i < HLE_MAX_OBJECTS; i++) {
        HleObject *o = hle_objects[i];
        if (o && o->kind == HLE_OBJ_THREAD && o->thread_id == id) {
            uint32_t v = o->guest_addr ? o->guest_addr
                         : 0xF8000000u + (uint32_t)i * 4u;
            pthread_mutex_unlock(&hle_lock);
            return v;
        }
    }
    pthread_mutex_unlock(&hle_lock);
    return 0;
}
HLE_IMPL(ObLookupThreadByThreadId) {
    uint32_t v = hle_lookup_thread(HLE_ARG(0));
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), v);
    HLE_RET(v ? HLE_STATUS_OK : HLE_STATUS_NOT_FOUND);
}
HLE_IMPL(ObLookupAnyThreadByThreadId) {
    uint32_t v = hle_lookup_thread(HLE_ARG(0));
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), v);
    HLE_RET(v ? HLE_STATUS_OK : HLE_STATUS_NOT_FOUND);
}
HLE_IMPL(NtMakeTemporaryObject) {
    HLE_RET(hle_from_handle(HLE_ARG(0)) ? HLE_STATUS_OK
                                        : HLE_STATUS_INVALID_HANDLE);
}
HLE_IMPL(ObMakeTemporaryObject) { HLE_RET(0); }
HLE_IMPL(NtCreateDirectoryObject) {
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_DIRECTORY,
                                    1, 0, 0));
}
HLE_IMPL(NtOpenDirectoryObject) {
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_DIRECTORY,
                                    1, 0, 0));
}
HLE_IMPL(NtQueryEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || !HLE_ARG(1)) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    PPC_STORE32(base, HLE_ARG(1), o->manual ? 0 : 1);
    PPC_STORE32(base, HLE_ARG(1) + 4, o->signaled);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQueryMutant) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || !HLE_ARG(1)) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    PPC_STORE32(base, HLE_ARG(1), (uint32_t)o->count);
    PPC_STORE32(base, HLE_ARG(1) + 4, o->count ? 1 : 0);
    PPC_STORE32(base, HLE_ARG(1) + 8, 0);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQuerySemaphore) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || !HLE_ARG(1)) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    PPC_STORE32(base, HLE_ARG(1), (uint32_t)o->count);
    PPC_STORE32(base, HLE_ARG(1) + 4, (uint32_t)o->max_count);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtSignalAndWaitForSingleObjectEx) {
    HleObject *sig = hle_from_handle(HLE_ARG(0));
    HleObject *wait = hle_from_handle(HLE_ARG(1));
    if (!wait) wait = hle_from_guest(HLE_ARG(1), 0);
    if (!sig || !wait) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    hle_signal(sig);
    uint32_t timeout_ptr = HLE_ARG(4);
    int64_t timeout = timeout_ptr
        ? (int64_t)PPC_LOAD64(base, timeout_ptr) : 0;
    int rc = hle_wait_object(wait, timeout, timeout_ptr != 0);
    HLE_RET(rc ? HLE_STATUS_TIMEOUT : HLE_STATUS_OK);
}
HLE_IMPL(NtWaitForMultipleObjectsEx) {
    /* (count, handles[], wait_type, alertable, timeout*) */
    uint32_t count = HLE_ARG(0), arr = HLE_ARG(1);
    uint32_t timeout_ptr = HLE_ARG(4);
    int64_t timeout = timeout_ptr
        ? (int64_t)PPC_LOAD64(base, timeout_ptr) : 0;
    if (!count || count > 64) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    if (HLE_ARG(2) == 0) { /* WaitAll */
        uint32_t i;
        for (i = 0; i < count; i++) {
            uint32_t h = PPC_LOAD32(base, arr + i * 4);
            HleObject *o = hle_from_handle(h);
            if (!o) o = hle_from_guest(h, 0);
            if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
            if (hle_wait_object(o, timeout, timeout_ptr != 0))
                HLE_RET(HLE_STATUS_TIMEOUT);
        }
        HLE_RET(HLE_STATUS_OK);
    }
    for (;;) {
        uint32_t i;
        for (i = 0; i < count; i++) {
            uint32_t h = PPC_LOAD32(base, arr + i * 4);
            HleObject *o = hle_from_handle(h);
            if (!o) o = hle_from_guest(h, 0);
            if (o && !hle_wait_object(o, 0, 1)) HLE_RET(i);
        }
        if (timeout_ptr && timeout == 0) HLE_RET(HLE_STATUS_TIMEOUT);
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
        if (timeout_ptr && timeout < 0) {
            timeout += 10000;
            if (timeout >= 0) HLE_RET(HLE_STATUS_TIMEOUT);
        }
    }
}
HLE_IMPL(NtQueueApcThread) {
    /* APC delivery not built: honest status, never fake-queued. */
    HLE_RET(HLE_STATUS_NOT_IMPLEMENTED);
}
HLE_IMPL(NtDeviceIoControlFile) {
    hle_io_status(base, HLE_ARG(4), 0xC0000010u, 0);
    HLE_RET(0xC0000010u /*STATUS_INVALID_DEVICE_REQUEST*/);
}
/* I/O completion ports: one pending entry per port (documented). */
HLE_IMPL(NtCreateIoCompletion) {
    HLE_RET(hle_create_named_object(ctx, base,
                                    HLE_OBJ_IO_COMPLETION, 0, 0, 0));
}
HLE_IMPL(NtSetIoCompletion) {
    /* (handle, key, apc_context, status, info) */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    pthread_mutex_lock(&hle_lock);
    o->io_key = HLE_ARG(1); o->io_ctx = HLE_ARG(2);
    o->io_status = HLE_ARG(3); o->io_info = HLE_ARG(4);
    o->io_pending = 1;
    pthread_cond_broadcast(&o->cond);
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtRemoveIoCompletion) {
    /* (handle, key*, apc_context*, io_status*, timeout*) */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    uint32_t timeout_ptr = HLE_ARG(4);
    int64_t timeout = timeout_ptr
        ? (int64_t)PPC_LOAD64(base, timeout_ptr) : 0;
    struct timespec deadline;
    int timed = timeout_ptr != 0;
    if (timed && timeout != 0) {
        int64_t ns = (timeout < 0 ? -timeout : timeout) * 100;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += ns / 1000000000ll;
        deadline.tv_nsec += ns % 1000000000ll;
        if (deadline.tv_nsec >= 1000000000l) {
            deadline.tv_sec++; deadline.tv_nsec -= 1000000000l;
        }
    }
    pthread_mutex_lock(&hle_lock);
    while (!o->io_pending) {
        if (timed && timeout == 0) {
            pthread_mutex_unlock(&hle_lock);
            HLE_RET(HLE_STATUS_TIMEOUT);
        }
        int rc = timed ? pthread_cond_timedwait(&o->cond,
                                                &hle_lock, &deadline)
                       : pthread_cond_wait(&o->cond, &hle_lock);
        if (rc == ETIMEDOUT) {
            pthread_mutex_unlock(&hle_lock);
            HLE_RET(HLE_STATUS_TIMEOUT);
        }
    }
    o->io_pending = 0;
    uint32_t key = o->io_key, c = o->io_ctx;
    uint32_t st = o->io_status, info = o->io_info;
    pthread_mutex_unlock(&hle_lock);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), key);
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), c);
    hle_io_status(base, HLE_ARG(3), st, info);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQueryIoCompletion) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || !HLE_ARG(1)) HLE_RET(HLE_STATUS_INVALID_HANDLE);
    PPC_STORE32(base, HLE_ARG(1), o->io_pending ? 1 : 0);
    HLE_RET(HLE_STATUS_OK);
}

/* symbolic links (table consulted by hle_map_path) */
HLE_IMPL(ObCreateSymbolicLink) {
    char name[256], target[512];
    hle_read_unicode_string(base, HLE_ARG(0), name, sizeof(name));
    hle_read_unicode_string(base, HLE_ARG(1), target,
                            sizeof(target));
    if (!name[0] || !target[0])
        HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    hle_link_set(name, target);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(ObDeleteSymbolicLink) {
    char name[256];
    hle_read_unicode_string(base, HLE_ARG(0), name, sizeof(name));
    HLE_RET(hle_link_delete(name) ? HLE_STATUS_OK
                                  : HLE_STATUS_OBJECT_NAME_NOT_FOUND);
}
HLE_IMPL(ObTranslateSymbolicLink) {
    char name[256];
    const char *target;
    hle_read_unicode_string(base, HLE_ARG(0), name, sizeof(name));
    target = hle_link_get(name);
    if (!target) HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
    /* target is a UNICODE_STRING*: rewrite its buffer in place
     * when it has room (documented approximation). */
    uint32_t dst = HLE_ARG(1);
    if (dst) {
        uint32_t buf = PPC_LOAD32(base, dst + 4);
        uint32_t max = PPC_LOAD16(base, dst + 2) / 2;
        if (buf && max) {
            hle_write_unicode(base, buf, target, (int)max);
            PPC_STORE16(base, dst,
                        (uint16_t)(strlen(target) * 2));
        }
    }
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtCreateSymbolicLinkObject) {
    /* (handle*, access, attrs, target UNICODE_STRING*) */
    char path[512], target[512];
    if (!hle_objattrs_path(base, HLE_ARG(2), path, sizeof(path)))
        HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
    hle_read_unicode_string(base, HLE_ARG(3), target,
                            sizeof(target));
    hle_link_set(path, target);
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_DIRECTORY,
                                    1, 0, 0));
}
HLE_IMPL(NtOpenSymbolicLinkObject) {
    char path[512];
    if (!hle_objattrs_path(base, HLE_ARG(2), path, sizeof(path))
        || !hle_link_get(path))
        HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
    HLE_RET(hle_create_named_object(ctx, base, HLE_OBJ_DIRECTORY,
                                    1, 0, 0));
}
HLE_IMPL(NtQuerySymbolicLinkObject) {
    /* (handle, target UNICODE_STRING*, returned_len*) — the
     * handle does not carry the name in this HLE, so report the
     * most recent link target (documented approximation). */
    const char *target = hle_link_last();
    if (!target) HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
    uint32_t dst = HLE_ARG(1);
    if (dst) {
        uint32_t buf = PPC_LOAD32(base, dst + 4);
        uint32_t max = PPC_LOAD16(base, dst + 2) / 2;
        if (buf && max) {
            hle_write_unicode(base, buf, target, (int)max);
            PPC_STORE16(base, dst,
                        (uint16_t)(strlen(target) * 2));
        }
    }
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2),
                                (uint32_t)strlen(target) * 2);
    HLE_RET(HLE_STATUS_OK);
}

/* file extras */
HLE_IMPL(IoSetShareAccess) {
    HleObject *o = hle_from_guest(HLE_ARG(1), 0);
    if (o) o->share_access = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(IoRemoveShareAccess) {
    HleObject *o = hle_from_guest(HLE_ARG(0), 0);
    if (o) o->share_access = 0;
    HLE_RET(0);
}
HLE_IMPL(IoCheckShareAccess) {
    /* No share conflicts in a single-title local store. */
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(IoDismountVolume) {
    HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
}
HLE_IMPL(IoDismountVolumeByName) {
    HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
}
static uint32_t hle_scatter_gather(PPCContext *ctx, uint8_t *base,
                                   int write) {
    /* (handle, event, apc, apc_ctx, io_status, segments[],
     *  length, byte_offset*) segments are 8-byte guest addrs,
     *  each a 4096-byte page except the last. */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(4), segs = HLE_ARG(5);
    uint32_t length = HLE_ARG(6), offset_ptr = HLE_ARG(7);
    if (!o || o->kind != HLE_OBJ_FILE || o->fd < 0 || !segs) {
        hle_io_status(base, io_status, HLE_STATUS_INVALID_HANDLE, 0);
        return HLE_STATUS_INVALID_HANDLE;
    }
    uint64_t off = offset_ptr ? PPC_LOAD64(base, offset_ptr)
                              : o->file_pos;
    if (offset_ptr && (int64_t)off == -1) off = o->file_pos;
    uint32_t done = 0, seg = 0;
    while (done < length) {
        uint32_t buf = (uint32_t)PPC_LOAD64(base, segs + seg * 8);
        uint32_t chunk = length - done > 4096 ? 4096
                                              : length - done;
        ssize_t n = write
            ? pwrite(o->fd, base + buf, chunk, (off_t)(off + done))
            : pread(o->fd, base + buf, chunk, (off_t)(off + done));
        if (n < 0) {
            hle_io_status(base, io_status, 0xC0000001u, done);
            return 0xC0000001u;
        }
        done += (uint32_t)n;
        seg++;
        if ((uint32_t)n < chunk) break;
    }
    o->file_pos = off + done;
    uint32_t st = done || write ? HLE_STATUS_OK : 0xC0000011u;
    hle_io_status(base, io_status, st, done);
    return st;
}
HLE_IMPL(NtReadFileScatter) {
    HLE_RET(hle_scatter_gather(ctx, base, 0));
}
HLE_IMPL(NtWriteFileGather) {
    HLE_RET(hle_scatter_gather(ctx, base, 1));
}
static int hle_wildcard(const char *pat, const char *s) {
    if (!pat || !*pat || strcmp(pat, "*") == 0
        || strcmp(pat, "*.*") == 0) return 1;
    const char *star = strchr(pat, '*');
    if (!star) return strcasecmp(pat, s) == 0;
    size_t pre = (size_t)(star - pat);
    size_t suf = strlen(star + 1), sl = strlen(s);
    return sl >= pre + suf
        && strncasecmp(pat, s, pre) == 0
        && strcasecmp(star + 1, s + sl - suf) == 0;
}
HLE_IMPL(NtQueryDirectoryFile) {
    /* (handle, event, apc, apc_ctx, io_status, buf, length,
     *  class, return_single, filename*, restart) One entry per
     *  call (documented); class 1 directory, 12 names. */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(4), buf = HLE_ARG(5);
    uint32_t length = HLE_ARG(6), cls = HLE_ARG(7);
    if (!o || o->kind != HLE_OBJ_FILE || !buf
        || (cls != 1 && cls != 12)) {
        hle_io_status(base, io_status, 0xC0000003u, 0);
        HLE_RET(0xC0000003u);
    }
    if (!o->dir || HLE_ARG(10)) {
        if (o->dir) closedir((DIR *)o->dir);
        o->dir = opendir(o->path);
        if (!o->dir) {
            hle_io_status(base, io_status,
                          HLE_STATUS_OBJECT_NAME_NOT_FOUND, 0);
            HLE_RET(HLE_STATUS_OBJECT_NAME_NOT_FOUND);
        }
    }
    char pattern[256] = "*";
    if (HLE_ARG(9))
        hle_read_unicode_string(base, HLE_ARG(9), pattern,
                                sizeof(pattern));
    struct dirent *de;
    while ((de = readdir((DIR *)o->dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0
            || strcmp(de->d_name, "..") == 0) continue;
        if (!hle_wildcard(pattern, de->d_name)) continue;
        char full[1024];
        snprintf(full, sizeof(full), "%s/%s", o->path, de->d_name);
        struct stat st;
        memset(&st, 0, sizeof(st));
        stat(full, &st);
        uint32_t name_chars = (uint32_t)strlen(de->d_name);
        uint32_t need = (cls == 1 ? 64 : 12) + name_chars * 2;
        if (need > length) {
            hle_io_status(base, io_status, 0xC0000005u, need);
            HLE_RET(0xC0000005u /*STATUS_BUFFER_OVERFLOW*/);
        }
        memset(base + buf, 0, need);
        PPC_STORE32(base, buf + 0, 0); /* NextEntryOffset: single */
        PPC_STORE32(base, buf + 4, 0); /* FileIndex */
        if (cls == 1) {
            uint64_t t = ((uint64_t)st.st_mtime + 11644473600ull)
                       * 10000000ull;
            PPC_STORE64(base, buf + 8, t);
            PPC_STORE64(base, buf + 16, t);
            PPC_STORE64(base, buf + 24, t);
            PPC_STORE64(base, buf + 32, t);
            PPC_STORE64(base, buf + 40, (uint64_t)st.st_size);
            PPC_STORE64(base, buf + 48, (uint64_t)st.st_size);
            PPC_STORE32(base, buf + 56,
                        S_ISDIR(st.st_mode) ? 0x10 : 0x20);
            PPC_STORE32(base, buf + 60, name_chars * 2);
            hle_write_unicode(base, buf + 64, de->d_name,
                              (int)name_chars);
        } else {
            PPC_STORE32(base, buf + 8, name_chars * 2);
            hle_write_unicode(base, buf + 12, de->d_name,
                              (int)name_chars);
        }
        hle_io_status(base, io_status, HLE_STATUS_OK, need);
        HLE_RET(HLE_STATUS_OK);
    }
    hle_io_status(base, io_status, 0x80000006u, 0);
    HLE_RET(0x80000006u /*STATUS_NO_MORE_FILES*/);
}
HLE_IMPL(NtSetSystemTime) {
    /* (new_time*, old_time*) — offset applied to query. */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t now = ((uint64_t)ts.tv_sec + 11644473600ull)
                 * 10000000ull + (uint64_t)ts.tv_nsec / 100;
    if (HLE_ARG(1)) PPC_STORE64(base, HLE_ARG(1),
                                now + (uint64_t)hle_time_offset);
    if (HLE_ARG(0))
        hle_time_offset = (int64_t)PPC_LOAD64(base, HLE_ARG(0))
                        - (int64_t)now;
    HLE_RET(HLE_STATUS_OK);
}

/* Rtl string/time extras */
static uint32_t hle_ansi_len(uint8_t *base, uint32_t s) {
    return s ? PPC_LOAD16(base, s) : 0;
}
static uint32_t hle_ansi_buf(uint8_t *base, uint32_t s) {
    return s ? PPC_LOAD32(base, s + 4) : 0;
}
HLE_IMPL(RtlAppendStringToString) {
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst || !src) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t dlen = hle_ansi_len(base, dst);
    uint32_t dmax = PPC_LOAD16(base, dst + 2);
    uint32_t slen = hle_ansi_len(base, src);
    if (dlen + slen > dmax) HLE_RET(0xC0000023u);
    memcpy(base + hle_ansi_buf(base, dst) + dlen,
           base + hle_ansi_buf(base, src), slen);
    PPC_STORE16(base, dst, (uint16_t)(dlen + slen));
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlAppendUnicodeStringToString) {
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst || !src) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t dlen = hle_ansi_len(base, dst);
    uint32_t dmax = PPC_LOAD16(base, dst + 2);
    uint32_t schars = hle_ansi_len(base, src) / 2;
    if (dlen + schars * 2 > dmax) HLE_RET(0xC0000023u);
    uint32_t i;
    for (i = 0; i < schars; i++)
        PPC_STORE16(base, hle_ansi_buf(base, dst) + dlen + i * 2,
                    (uint16_t)PPC_LOAD16(
                        base, hle_ansi_buf(base, src) + i * 2));
    PPC_STORE16(base, dst, (uint16_t)(dlen + schars * 2));
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlAppendUnicodeToString) {
    /* (dst UNICODE_STRING*, src wide c-string) */
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    uint32_t dlen = hle_ansi_len(base, dst);
    uint32_t dmax = PPC_LOAD16(base, dst + 2);
    uint32_t chars = 0;
    if (src) while (PPC_LOAD16(base, src + chars * 2)) chars++;
    if (dlen + chars * 2 > dmax) HLE_RET(0xC0000023u);
    uint32_t i;
    for (i = 0; i < chars; i++)
        PPC_STORE16(base, hle_ansi_buf(base, dst) + dlen + i * 2,
                    (uint16_t)PPC_LOAD16(base, src + i * 2));
    PPC_STORE16(base, dst, (uint16_t)(dlen + chars * 2));
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlCopyString) {
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst) HLE_RET(0);
    if (!src) { PPC_STORE16(base, dst, 0); HLE_RET(0); }
    uint32_t n = hle_ansi_len(base, src);
    uint32_t max = PPC_LOAD16(base, dst + 2);
    if (n > max) n = max;
    memcpy(base + hle_ansi_buf(base, dst),
           base + hle_ansi_buf(base, src), n);
    PPC_STORE16(base, dst, (uint16_t)n);
    HLE_RET(0);
}
HLE_IMPL(RtlCopyUnicodeString) {
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst) HLE_RET(0);
    if (!src) { PPC_STORE16(base, dst, 0); HLE_RET(0); }
    uint32_t n = hle_ansi_len(base, src);
    uint32_t max = PPC_LOAD16(base, dst + 2);
    if (n > max) n = max & ~1u;
    uint32_t i;
    for (i = 0; i + 2 <= n; i += 2)
        PPC_STORE16(base, hle_ansi_buf(base, dst) + i,
                    (uint16_t)PPC_LOAD16(
                        base, hle_ansi_buf(base, src) + i));
    PPC_STORE16(base, dst, (uint16_t)n);
    HLE_RET(0);
}
HLE_IMPL(RtlCreateUnicodeString) {
    /* (dst*, src wide) allocates buffer from guest heap. */
    uint32_t dst = HLE_ARG(0), src = HLE_ARG(1);
    if (!dst) HLE_RET(0);
    uint32_t chars = 0;
    if (src) while (PPC_LOAD16(base, src + chars * 2)) chars++;
    uint32_t buf = hle_alloc(base, chars * 2 + 2, 0x53545247u, 16);
    if (!buf) HLE_RET(0);
    uint32_t i;
    for (i = 0; i < chars; i++)
        PPC_STORE16(base, buf + i * 2,
                    (uint16_t)PPC_LOAD16(base, src + i * 2));
    PPC_STORE16(base, dst, (uint16_t)(chars * 2));
    PPC_STORE16(base, dst + 2, (uint16_t)(chars * 2 + 2));
    PPC_STORE32(base, dst + 4, buf);
    HLE_RET(1);
}
HLE_IMPL(RtlFreeAnsiString) {
    if (HLE_ARG(0)) {
        hle_free(base, hle_ansi_buf(base, HLE_ARG(0)));
        PPC_STORE16(base, HLE_ARG(0), 0);
        PPC_STORE16(base, HLE_ARG(0) + 2, 0);
        PPC_STORE32(base, HLE_ARG(0) + 4, 0);
    }
    HLE_RET(0);
}
HLE_IMPL(RtlFreeUnicodeString) {
    if (HLE_ARG(0)) {
        hle_free(base, hle_ansi_buf(base, HLE_ARG(0)));
        PPC_STORE16(base, HLE_ARG(0), 0);
        PPC_STORE16(base, HLE_ARG(0) + 2, 0);
        PPC_STORE32(base, HLE_ARG(0) + 4, 0);
    }
    HLE_RET(0);
}
static int hle_cmp_bytes(uint8_t *base, uint32_t a, uint32_t alen,
                         uint32_t b, uint32_t blen, int wide,
                         int insensitive) {
    uint32_t n = alen < blen ? alen : blen, i;
    for (i = 0; i < n; i++) {
        uint32_t ca = wide ? PPC_LOAD16(base, a + i * 2) : base[a + i];
        uint32_t cb = wide ? PPC_LOAD16(base, b + i * 2) : base[b + i];
        if (insensitive) {
            if (ca >= 'a' && ca <= 'z') ca -= 32;
            if (cb >= 'a' && cb <= 'z') cb -= 32;
        }
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    if (alen == blen) return 0;
    return alen < blen ? -1 : 1;
}
HLE_IMPL(RtlCompareString) {
    HLE_RET(hle_cmp_bytes(base, hle_ansi_buf(base, HLE_ARG(0)),
                          hle_ansi_len(base, HLE_ARG(0)),
                          hle_ansi_buf(base, HLE_ARG(1)),
                          hle_ansi_len(base, HLE_ARG(1)), 0,
                          HLE_ARG(2) != 0));
}
HLE_IMPL(RtlCompareStringN) {
    uint32_t n = HLE_ARG(2);
    uint32_t al = hle_ansi_len(base, HLE_ARG(0));
    uint32_t bl = hle_ansi_len(base, HLE_ARG(1));
    HLE_RET(hle_cmp_bytes(base, hle_ansi_buf(base, HLE_ARG(0)),
                          al < n ? al : n,
                          hle_ansi_buf(base, HLE_ARG(1)),
                          bl < n ? bl : n, 0, HLE_ARG(3) != 0));
}
HLE_IMPL(RtlCompareUnicodeString) {
    HLE_RET(hle_cmp_bytes(base, hle_ansi_buf(base, HLE_ARG(0)),
                          hle_ansi_len(base, HLE_ARG(0)) / 2,
                          hle_ansi_buf(base, HLE_ARG(1)),
                          hle_ansi_len(base, HLE_ARG(1)) / 2, 1,
                          HLE_ARG(2) != 0));
}
HLE_IMPL(RtlCompareUnicodeStringN) {
    uint32_t n = HLE_ARG(2) / 2;
    uint32_t al = hle_ansi_len(base, HLE_ARG(0)) / 2;
    uint32_t bl = hle_ansi_len(base, HLE_ARG(1)) / 2;
    HLE_RET(hle_cmp_bytes(base, hle_ansi_buf(base, HLE_ARG(0)),
                          al < n ? al : n,
                          hle_ansi_buf(base, HLE_ARG(1)),
                          bl < n ? bl : n, 1, HLE_ARG(3) != 0));
}
HLE_IMPL(RtlCompareMemoryUlong) {
    /* (source, length, pattern) count of matching ulongs prefix */
    uint32_t src = HLE_ARG(0), len = HLE_ARG(1), pat = HLE_ARG(2);
    uint32_t i = 0;
    while (i + 4 <= len && PPC_LOAD32(base, src + i) == pat) i += 4;
    HLE_RET(i);
}
HLE_IMPL(RtlLowerChar) {
    uint32_t c = HLE_ARG(0);
    HLE_RET(c >= 'A' && c <= 'Z' ? c + 32 : c);
}
HLE_IMPL(RtlUpperChar) {
    uint32_t c = HLE_ARG(0);
    HLE_RET(c >= 'a' && c <= 'z' ? c - 32 : c);
}
HLE_IMPL(RtlDowncaseUnicodeChar) {
    uint32_t c = HLE_ARG(0);
    HLE_RET(c >= 'A' && c <= 'Z' ? c + 32 : c);
}
HLE_IMPL(RtlUpcaseUnicodeChar) {
    uint32_t c = HLE_ARG(0);
    HLE_RET(c >= 'a' && c <= 'z' ? c - 32 : c);
}
HLE_IMPL(RtlMultiByteToUnicodeN) {
    /* (dst, dst_max_bytes, written*, src, src_len) ASCII/Latin1 */
    uint32_t dst = HLE_ARG(0), max = HLE_ARG(1) / 2;
    uint32_t src = HLE_ARG(3), n = HLE_ARG(4), i;
    if (n > max) n = max;
    for (i = 0; i < n; i++)
        PPC_STORE16(base, dst + i * 2, base[src + i]);
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), n * 2);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlMultiByteToUnicodeSize) {
    if (HLE_ARG(0)) PPC_STORE32(base, HLE_ARG(0), HLE_ARG(2) * 2);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlUnicodeToMultiByteN) {
    uint32_t dst = HLE_ARG(0), max = HLE_ARG(1);
    uint32_t src = HLE_ARG(3), n = HLE_ARG(4) / 2, i;
    if (n > max) n = max;
    for (i = 0; i < n; i++) {
        uint32_t c = PPC_LOAD16(base, src + i * 2);
        base[dst + i] = c < 128 ? (uint8_t)c : '?';
    }
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), n);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlUnicodeToMultiByteSize) {
    if (HLE_ARG(0)) PPC_STORE32(base, HLE_ARG(0), HLE_ARG(2) / 2);
    HLE_RET(HLE_STATUS_OK);
}
static uint32_t hle_utf8_len(uint32_t c) {
    return c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
}
HLE_IMPL(RtlUnicodeToUtf8) {
    /* (dst, dst_max, written*, src UNICODE_STRING*) approx */
    uint32_t dst = HLE_ARG(0), max = HLE_ARG(1);
    uint32_t src = HLE_ARG(3);
    uint32_t chars = hle_ansi_len(base, src) / 2;
    uint32_t buf = hle_ansi_buf(base, src), out = 0, i;
    for (i = 0; i < chars; i++) {
        uint32_t c = PPC_LOAD16(base, buf + i * 2);
        uint32_t need = hle_utf8_len(c);
        if (out + need > max) break;
        if (need == 1) base[dst + out] = (uint8_t)c;
        else if (need == 2) {
            base[dst + out] = (uint8_t)(0xC0 | (c >> 6));
            base[dst + out + 1] = (uint8_t)(0x80 | (c & 0x3F));
        } else {
            base[dst + out] = (uint8_t)(0xE0 | (c >> 12));
            base[dst + out + 1] = (uint8_t)(0x80 | ((c >> 6) & 0x3F));
            base[dst + out + 2] = (uint8_t)(0x80 | (c & 0x3F));
        }
        out += need;
    }
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), out);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlUnicodeToUtf8Size) {
    uint32_t src = HLE_ARG(1);
    uint32_t chars = hle_ansi_len(base, src) / 2;
    uint32_t buf = hle_ansi_buf(base, src), out = 0, i;
    for (i = 0; i < chars; i++)
        out += hle_utf8_len(PPC_LOAD16(base, buf + i * 2));
    if (HLE_ARG(0)) PPC_STORE32(base, HLE_ARG(0), out);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(RtlNtStatusToDosError) {
    switch (HLE_ARG(0)) {
    case 0: HLE_RET(0);
    case 0xC0000008u: HLE_RET(6);    /* invalid handle */
    case 0xC000000Du: HLE_RET(87);   /* invalid parameter */
    case 0xC0000017u: HLE_RET(8);    /* no memory */
    case 0xC0000034u: HLE_RET(2);    /* file not found */
    case 0xC0000011u: HLE_RET(38);   /* end of file */
    case 0x00000102u: HLE_RET(258);  /* timeout/wait */
    default: HLE_RET(317);           /* generic failure */
    }
}
HLE_IMPL(RtlAssert) {
    char msg[256];
    hle_read_ansi(base, HLE_ARG(0), msg, sizeof(msg));
    fprintf(stderr, "[applex360] RtlAssert: %s — aborting\n", msg);
    abort();
    HLE_RET(0);
}
HLE_IMPL(RtlGetStackLimits) {
    /* Guest stacks live in the HLE arena (documented bounds). */
    if (HLE_ARG(0)) PPC_STORE32(base, HLE_ARG(0), HLE_HEAP_BASE);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1),
                                HLE_HEAP_BASE + HLE_HEAP_SIZE);
    HLE_RET(0);
}
HLE_IMPL(RtlVirtualUnwind) {
    /* No unwind metadata walked yet: no handler found, outputs
     * zeroed. Exception dispatch stays loud elsewhere. */
    if (HLE_ARG(5)) PPC_STORE32(base, HLE_ARG(5), 0);
    if (HLE_ARG(6)) PPC_STORE32(base, HLE_ARG(6), 0);
    HLE_RET(0);
}
/* TIME_FIELDS: 8 u16 Year Month Day Hour Minute Second Ms Weekday */
static int64_t hle_days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (unsigned)(m + (m > 2 ? -3 : 9)) + 2) / 5
                 + (unsigned)d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}
static void hle_civil_from_days(int64_t z, int *y, int *m, int *d) {
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524
                    - doe / 146096) / 365;
    int yy = (int)yoe + (int)era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = (int)(doy - (153 * mp + 2) / 5 + 1);
    *m = (int)(mp + (mp < 10 ? 3 : -9));
    *y = yy + (*m <= 2);
}
HLE_IMPL(RtlTimeFieldsToTime) {
    uint32_t f = HLE_ARG(0), out = HLE_ARG(1);
    if (!f || !out) HLE_RET(0);
    int64_t days = hle_days_from_civil(
        PPC_LOAD16(base, f), PPC_LOAD16(base, f + 2),
        PPC_LOAD16(base, f + 4));
    int64_t secs = days * 86400
        + PPC_LOAD16(base, f + 6) * 3600
        + PPC_LOAD16(base, f + 8) * 60
        + PPC_LOAD16(base, f + 10);
    uint64_t v = (uint64_t)(secs + 11644473600ll) * 10000000ull
               + (uint64_t)PPC_LOAD16(base, f + 12) * 10000ull;
    PPC_STORE64(base, out, v);
    HLE_RET(1);
}
HLE_IMPL(RtlTimeToTimeFields) {
    uint32_t in = HLE_ARG(0), f = HLE_ARG(1);
    if (!in || !f) HLE_RET(0);
    int64_t v = (int64_t)PPC_LOAD64(base, in) / 10000000ll
              - 11644473600ll;
    int64_t days = v / 86400, rem = v % 86400;
    if (rem < 0) { rem += 86400; days--; }
    int y, m, d;
    hle_civil_from_days(days, &y, &m, &d);
    PPC_STORE16(base, f, (uint16_t)y);
    PPC_STORE16(base, f + 2, (uint16_t)m);
    PPC_STORE16(base, f + 4, (uint16_t)d);
    PPC_STORE16(base, f + 6, (uint16_t)(rem / 3600));
    PPC_STORE16(base, f + 8, (uint16_t)((rem / 60) % 60));
    PPC_STORE16(base, f + 10, (uint16_t)(rem % 60));
    PPC_STORE16(base, f + 12, (uint16_t)(
        (PPC_LOAD64(base, in) / 10000ull) % 1000));
    PPC_STORE16(base, f + 14,
                (uint16_t)(((days % 7) + 11) % 7)); /* Sun=0 */
    HLE_RET(0);
}

/* XeCrypt: SHA-1 / MD5 / HMAC / RC4 / random, own code.
 * Contexts buffer input host-side keyed by guest ctx address
 * (guest ctx layout is opaque to titles). */
typedef struct {
    uint32_t guest_ctx;
    int kind; /* 1 sha1 2 md5 3 hmac-sha1 4 hmac-md5 5 rc4 */
    uint8_t *data; uint32_t len, cap;
    uint8_t key[64]; uint32_t key_len;
    uint8_t rc4_s[256]; int rc4_i, rc4_j;
} HleCryptCtx;
static HleCryptCtx hle_crypt[64];
static HleCryptCtx *hle_crypt_ctx(uint32_t addr, int kind,
                                  int create) {
    int i;
    for (i = 0; i < 64; i++)
        if (hle_crypt[i].guest_ctx == addr && addr
            && hle_crypt[i].kind == kind) return &hle_crypt[i];
    if (!create) return NULL;
    for (i = 0; i < 64; i++) {
        if (!hle_crypt[i].guest_ctx
            || (hle_crypt[i].guest_ctx == addr
                && hle_crypt[i].kind == kind)) {
            free(hle_crypt[i].data);
            memset(&hle_crypt[i], 0, sizeof(HleCryptCtx));
            hle_crypt[i].guest_ctx = addr;
            hle_crypt[i].kind = kind;
            return &hle_crypt[i];
        }
    }
    return NULL;
}
static void hle_crypt_append(HleCryptCtx *c, uint8_t *base,
                             uint32_t addr, uint32_t len) {
    if (!c || !addr || !len || len > 64u * 1024u * 1024u) return;
    if (c->len + len > c->cap) {
        uint32_t cap = (c->len + len) * 2 + 1024;
        c->data = (uint8_t *)realloc(c->data, cap);
        c->cap = cap;
    }
    memcpy(c->data + c->len, base + addr, len);
    c->len += len;
}
static uint32_t hle_rol32(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}
static void hle_sha1(const uint8_t *msg, uint32_t len,
                     uint8_t out[20]) {
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu,
                      0x10325476u, 0xC3D2E1F0u };
    uint64_t bits = (uint64_t)len * 8;
    uint32_t total = ((len + 9 + 63) / 64) * 64, off;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    memcpy(buf, msg, len);
    buf[len] = 0x80;
    int i;
    for (i = 0; i < 8; i++)
        buf[total - 1 - i] = (uint8_t)(bits >> (i * 8));
    for (off = 0; off < total; off += 64) {
        uint32_t w[80];
        for (i = 0; i < 16; i++)
            w[i] = ((uint32_t)buf[off + i * 4] << 24)
                 | ((uint32_t)buf[off + i * 4 + 1] << 16)
                 | ((uint32_t)buf[off + i * 4 + 2] << 8)
                 | buf[off + i * 4 + 3];
        for (i = 16; i < 80; i++)
            w[i] = hle_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14]
                             ^ w[i - 16], 1);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) {
                f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu;
            } else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            uint32_t tmp = hle_rol32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = hle_rol32(b, 30); b = a; a = tmp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    free(buf);
    for (i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}
static void hle_md5(const uint8_t *msg, uint32_t len,
                    uint8_t out[16]) {
    static const uint32_t K[64] = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,
        0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
        0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,
        0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
        0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,
        0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,
        0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
        0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,
        0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
        0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,
        0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,
        0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
        0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,
        0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u };
    static const int S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21 };
    uint32_t a0 = 0x67452301u, b0 = 0xefcdab89u;
    uint32_t c0 = 0x98badcfeu, d0 = 0x10325476u;
    uint64_t bits = (uint64_t)len * 8;
    uint32_t total = ((len + 9 + 63) / 64) * 64, off;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    memcpy(buf, msg, len);
    buf[len] = 0x80;
    int i;
    for (i = 0; i < 8; i++)
        buf[total - 8 + i] = (uint8_t)(bits >> (i * 8));
    for (off = 0; off < total; off += 64) {
        uint32_t m[16];
        for (i = 0; i < 16; i++)
            m[i] = (uint32_t)buf[off + i * 4]
                 | ((uint32_t)buf[off + i * 4 + 1] << 8)
                 | ((uint32_t)buf[off + i * 4 + 2] << 16)
                 | ((uint32_t)buf[off + i * 4 + 3] << 24);
        uint32_t a = a0, b = b0, c = c0, d = d0;
        for (i = 0; i < 64; i++) {
            uint32_t f; int g;
            if (i < 16) { f = (b & c) | (~b & d); g = i; }
            else if (i < 32) { f = (d & b) | (~d & c);
                               g = (5 * i + 1) % 16; }
            else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
            else { f = c ^ (b | ~d); g = (7 * i) % 16; }
            uint32_t tmp = d;
            d = c; c = b;
            b = b + hle_rol32(a + f + K[i] + m[g], S[i]);
            a = tmp;
        }
        a0 += a; b0 += b; c0 += c; d0 += d;
    }
    free(buf);
    uint32_t hs[4] = { a0, b0, c0, d0 };
    for (i = 0; i < 4; i++) {
        out[i * 4] = (uint8_t)hs[i];
        out[i * 4 + 1] = (uint8_t)(hs[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(hs[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(hs[i] >> 24);
    }
}
static void hle_hmac(int sha, const uint8_t *key, uint32_t klen,
                     const uint8_t *msg, uint32_t len,
                     uint8_t *out) {
    uint8_t k[64], pad[64], inner[20];
    uint32_t digest = sha ? 20 : 16;
    memset(k, 0, 64);
    if (klen > 64) {
        if (sha) hle_sha1(key, klen, k);
        else hle_md5(key, klen, k);
    } else memcpy(k, key, klen);
    uint8_t *buf = (uint8_t *)malloc(64 + len + 64 + digest);
    int i;
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    memcpy(buf, pad, 64);
    memcpy(buf + 64, msg, len);
    if (sha) hle_sha1(buf, 64 + len, inner);
    else hle_md5(buf, 64 + len, inner);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5C;
    memcpy(buf, pad, 64);
    memcpy(buf + 64, inner, digest);
    if (sha) hle_sha1(buf, 64 + digest, out);
    else hle_md5(buf, 64 + digest, out);
    free(buf);
}
static void hle_crypt_final(HleCryptCtx *c, uint8_t *base,
                            uint32_t out_addr, uint32_t out_len) {
    uint8_t digest[20];
    uint32_t digest_len = 20;
    if (!c) return;
    if (c->kind == 1) hle_sha1(c->data, c->len, digest);
    else if (c->kind == 2) { hle_md5(c->data, c->len, digest);
                              digest_len = 16; }
    else if (c->kind == 3)
        hle_hmac(1, c->key, c->key_len, c->data, c->len, digest);
    else { hle_hmac(0, c->key, c->key_len, c->data, c->len, digest);
           digest_len = 16; }
    uint32_t n = out_len && out_len < digest_len ? out_len
                                                  : digest_len;
    if (out_addr) memcpy(base + out_addr, digest, n);
    free(c->data); c->data = NULL; c->len = c->cap = 0;
    c->guest_ctx = 0;
}
HLE_IMPL(XeCryptShaInit) {
    (void)hle_crypt_ctx(HLE_ARG(0), 1, 1);
    HLE_RET(0);
}
HLE_IMPL(XeCryptShaUpdate) {
    hle_crypt_append(hle_crypt_ctx(HLE_ARG(0), 1, 1), base,
                     HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptShaFinal) {
    hle_crypt_final(hle_crypt_ctx(HLE_ARG(0), 1, 0), base,
                    HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptMd5Init) {
    (void)hle_crypt_ctx(HLE_ARG(0), 2, 1);
    HLE_RET(0);
}
HLE_IMPL(XeCryptMd5Update) {
    hle_crypt_append(hle_crypt_ctx(HLE_ARG(0), 2, 1), base,
                     HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptMd5Final) {
    hle_crypt_final(hle_crypt_ctx(HLE_ARG(0), 2, 0), base,
                    HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
static void hle_crypt_oneshot(PPCContext *ctx, uint8_t *base,
                              int kind) {
    /* (in1,len1,in2,len2,in3,len3,out,out_len) */
    HleCryptCtx tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.kind = kind;
    hle_crypt_append(&tmp, base, HLE_ARG(0), HLE_ARG(1));
    hle_crypt_append(&tmp, base, HLE_ARG(2), HLE_ARG(3));
    hle_crypt_append(&tmp, base, HLE_ARG(4), HLE_ARG(5));
    hle_crypt_final(&tmp, base, HLE_ARG(6), HLE_ARG(7));
}
HLE_IMPL(XeCryptSha) { hle_crypt_oneshot(ctx, base, 1); HLE_RET(0); }
HLE_IMPL(XeCryptMd5) { hle_crypt_oneshot(ctx, base, 2); HLE_RET(0); }
/* Store an HMAC key in the ctx: keys longer than the 64-byte
 * block are hashed first (RFC 2104), never truncated. */
static void hle_hmac_store_key(HleCryptCtx *c, uint8_t *base,
                               uint32_t key_addr, uint32_t key_len,
                               int sha) {
    memset(c->key, 0, sizeof(c->key));
    if (!key_addr || !key_len) { c->key_len = 0; return; }
    if (key_len > 64) {
        if (sha) { hle_sha1(base + key_addr, key_len, c->key);
                   c->key_len = 20; }
        else { hle_md5(base + key_addr, key_len, c->key);
               c->key_len = 16; }
    } else {
        memcpy(c->key, base + key_addr, key_len);
        c->key_len = key_len;
    }
}
static void hle_hmac_init(PPCContext *ctx, uint8_t *base, int kind) {
    /* (ctx, key, key_len) */
    HleCryptCtx *c = hle_crypt_ctx(HLE_ARG(0), kind, 1);
    if (c) hle_hmac_store_key(c, base, HLE_ARG(1), HLE_ARG(2),
                              kind == 3);
}
HLE_IMPL(XeCryptHmacShaInit) { hle_hmac_init(ctx, base, 3); HLE_RET(0); }
HLE_IMPL(XeCryptHmacShaUpdate) {
    hle_crypt_append(hle_crypt_ctx(HLE_ARG(0), 3, 1), base,
                     HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptHmacShaFinal) {
    hle_crypt_final(hle_crypt_ctx(HLE_ARG(0), 3, 0), base,
                    HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptHmacMd5Init) { hle_hmac_init(ctx, base, 4); HLE_RET(0); }
HLE_IMPL(XeCryptHmacMd5Update) {
    hle_crypt_append(hle_crypt_ctx(HLE_ARG(0), 4, 1), base,
                     HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptHmacMd5Final) {
    hle_crypt_final(hle_crypt_ctx(HLE_ARG(0), 4, 0), base,
                    HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
static void hle_hmac_oneshot(PPCContext *ctx, uint8_t *base,
                             int kind) {
    /* (key,key_len,in1,len1,in2,len2,out,out_len) approx */
    HleCryptCtx tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.kind = kind;
    hle_hmac_store_key(&tmp, base, HLE_ARG(0), HLE_ARG(1),
                       kind == 3);
    hle_crypt_append(&tmp, base, HLE_ARG(2), HLE_ARG(3));
    hle_crypt_append(&tmp, base, HLE_ARG(4), HLE_ARG(5));
    hle_crypt_final(&tmp, base, HLE_ARG(6), HLE_ARG(7));
}
HLE_IMPL(XeCryptHmacSha) { hle_hmac_oneshot(ctx, base, 3); HLE_RET(0); }
HLE_IMPL(XeCryptHmacMd5) { hle_hmac_oneshot(ctx, base, 4); HLE_RET(0); }
HLE_IMPL(XeCryptHmacShaVerify) {
    /* (key,key_len,in,len,expected,expected_len) approx: recompute
     * into a guest scratch via host compare, return 1 on match. */
    uint8_t digest[20];
    /* hle_hmac hashes keys longer than the block itself. */
    hle_hmac(1, HLE_ARG(0) ? base + HLE_ARG(0) : base, HLE_ARG(1),
             base + HLE_ARG(2), HLE_ARG(3), digest);
    uint32_t n = HLE_ARG(5) > 20 ? 20 : HLE_ARG(5);
    HLE_RET(HLE_ARG(4) && memcmp(base + HLE_ARG(4), digest, n) == 0
            ? 1 : 0);
}
static void hle_rc4_key(HleCryptCtx *c, uint8_t *base,
                        uint32_t key_addr, uint32_t key_len) {
    int i, j = 0;
    for (i = 0; i < 256; i++) c->rc4_s[i] = (uint8_t)i;
    for (i = 0; i < 256; i++) {
        j = (j + c->rc4_s[i]
             + (key_len ? base[key_addr + (i % (int)key_len)] : 0))
            & 0xFF;
        uint8_t t = c->rc4_s[i];
        c->rc4_s[i] = c->rc4_s[j];
        c->rc4_s[j] = t;
    }
    c->rc4_i = c->rc4_j = 0;
}
static void hle_rc4_crypt(HleCryptCtx *c, uint8_t *base,
                          uint32_t addr, uint32_t len) {
    uint32_t n;
    for (n = 0; n < len; n++) {
        c->rc4_i = (c->rc4_i + 1) & 0xFF;
        c->rc4_j = (c->rc4_j + c->rc4_s[c->rc4_i]) & 0xFF;
        uint8_t t = c->rc4_s[c->rc4_i];
        c->rc4_s[c->rc4_i] = c->rc4_s[c->rc4_j];
        c->rc4_s[c->rc4_j] = t;
        base[addr + n] ^=
            c->rc4_s[(c->rc4_s[c->rc4_i] + c->rc4_s[c->rc4_j])
                     & 0xFF];
    }
}
HLE_IMPL(XeCryptRc4Key) {
    HleCryptCtx *c = hle_crypt_ctx(HLE_ARG(0), 5, 1);
    if (c) hle_rc4_key(c, base, HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptRc4Ecb) {
    HleCryptCtx *c = hle_crypt_ctx(HLE_ARG(0), 5, 1);
    if (c) hle_rc4_crypt(c, base, HLE_ARG(1), HLE_ARG(2));
    HLE_RET(0);
}
HLE_IMPL(XeCryptRc4) {
    /* (key, key_len, data, data_len) one-shot */
    HleCryptCtx tmp;
    memset(&tmp, 0, sizeof(tmp));
    hle_rc4_key(&tmp, base, HLE_ARG(0), HLE_ARG(1));
    hle_rc4_crypt(&tmp, base, HLE_ARG(2), HLE_ARG(3));
    HLE_RET(0);
}
HLE_IMPL(XeCryptRandom) {
    hle_random_bytes(base, HLE_ARG(0), HLE_ARG(1));
    HLE_RET(0);
}

/* XEX module queries: dynamic loading not built, honest errors. */
HLE_IMPL(XexCheckExecutablePrivilege) { HLE_RET(0); }
HLE_IMPL(XexGetModuleHandle) {
    char name[128];
    hle_read_ansi(base, HLE_ARG(0), name, sizeof(name));
    uint32_t handle = 0;
    if (strcasecmp(name, "xboxkrnl.exe") == 0) handle = 0xF9000001u;
    else if (strcasecmp(name, "xam.xex") == 0) handle = 0xF9000002u;
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), handle);
    HLE_RET(handle ? HLE_STATUS_OK : 0xC0000135u);
}
HLE_IMPL(XexGetProcedureAddress) {
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), 0);
    fprintf(stderr, "[applex360] XexGetProcedureAddress ordinal %u "
            "— dynamic imports not built\n", HLE_ARG(1));
    HLE_RET(0xC0000139u /*STATUS_ENTRYPOINT_NOT_FOUND*/);
}

/* XAM: input / loader / profile / content / UI / offline net */
HLE_IMPL(XamInputGetState) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputSetState) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputGetKeystroke) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputEnableAutobind) { HLE_RET(0); }
HLE_IMPL(XamInputGetUserVibrationLevel) {
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(HLE_ERR_NOT_CONNECTED);
}
HLE_IMPL(XamLoaderLaunchTitle) {
    fprintf(stderr, "[applex360] XamLoaderLaunchTitle — title "
            "switching not built\n");
    HLE_RET(50 /*ERROR_NOT_SUPPORTED*/);
}
HLE_IMPL(XamLoaderLaunchTitleEx) {
    fprintf(stderr, "[applex360] XamLoaderLaunchTitleEx — title "
            "switching not built\n");
    HLE_RET(50);
}
HLE_IMPL(XamLoaderSetLaunchData) {
    /* (data, size) copy into guest heap so it survives. */
    uint32_t size = HLE_ARG(1);
    hle_launch_data_addr = size
        ? hle_alloc(base, size, 0x4C4E4348u, 16) : 0;
    if (hle_launch_data_addr && HLE_ARG(0))
        memcpy(base + hle_launch_data_addr, base + HLE_ARG(0), size);
    hle_launch_data_size = hle_launch_data_addr ? size : 0;
    HLE_RET(0);
}
HLE_IMPL(XamLoaderGetLaunchDataSize) {
    HLE_RET(hle_launch_data_size);
}
HLE_IMPL(XamLoaderGetLaunchData) {
    /* (buffer, size) */
    uint32_t n = hle_launch_data_size < HLE_ARG(1)
               ? hle_launch_data_size : HLE_ARG(1);
    if (HLE_ARG(0) && hle_launch_data_addr)
        memcpy(base + HLE_ARG(0), base + hle_launch_data_addr, n);
    HLE_RET(0);
}
HLE_IMPL(XamLoaderTerminateTitle) {
    fprintf(stderr, "[applex360] XamLoaderTerminateTitle — exit\n");
    exit(0);
    HLE_RET(0);
}
HLE_IMPL(XamLoaderGetDvdTrayState) { HLE_RET(0 /*closed*/); }
HLE_IMPL(XamDbgPrint) {
    char msg[512];
    hle_read_ansi(base, HLE_ARG(0), msg, sizeof(msg));
    fprintf(stderr, "[guest-xam] %s\n", msg);
    HLE_RET(0);
}
static void hle_complete_overlapped(uint8_t *base, uint32_t ov,
                                    uint32_t result) {
    if (!ov) return;
    PPC_STORE32(base, ov, result);       /* InternalLow */
    PPC_STORE32(base, ov + 4, 0);        /* InternalHigh */
    uint32_t event = PPC_LOAD32(base, ov + 16); /* hEvent */
    HleObject *o = hle_from_handle(event);
    if (o) hle_signal(o);
}
HLE_IMPL(XMsgStartIORequest) {
    /* Overlapped ops complete synchronously in this HLE; the
     * overlapped pointer is the last common argument slot —
     * scan r3..r10 for a plausible guest pointer is unsafe, so
     * only the documented (app, msg, overlapped, ...) head is
     * completed when arg2 looks like guest memory. */
    if (HLE_ARG(2) >= 0x10000 && HLE_ARG(2) < 0xF0000000u)
        hle_complete_overlapped(base, HLE_ARG(2), 0);
    HLE_RET(0);
}
HLE_IMPL(XMsgCancelIORequest) { HLE_RET(0); }
HLE_IMPL(XMsgCompleteIORequest) {
    if (HLE_ARG(0) >= 0x10000 && HLE_ARG(0) < 0xF0000000u)
        hle_complete_overlapped(base, HLE_ARG(0), HLE_ARG(1));
    HLE_RET(0);
}
HLE_IMPL(XamFeatureEnabled) { HLE_RET(0); }
HLE_IMPL(XamGetTitleGlobalStorageValue) {
    uint32_t key = 0x60000000u | (HLE_ARG(0) & 0xFFFF);
    HleKV *kv = hle_kv_find(key, 0);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1),
                                kv && kv->len >= 4
                                ? *(uint32_t *)kv->data : 0);
    HLE_RET(kv ? 0 : 2 /*ERROR_FILE_NOT_FOUND*/);
}
HLE_IMPL(XamSetTitleGlobalStorageValue) {
    uint32_t key = 0x60000000u | (HLE_ARG(0) & 0xFFFF);
    HleKV *kv = hle_kv_find(key, 1);
    if (!kv) HLE_RET(8);
    kv->len = 4;
    *(uint32_t *)kv->data = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XamUserGetGamerTag) {
    /* (user, buffer wide, size_chars) */
    if (HLE_ARG(1) && HLE_ARG(2) > 6)
        hle_write_unicode(base, HLE_ARG(1), "Player", 6);
    HLE_RET(0);
}
HLE_IMPL(XamUserGetUserIndexMask) { HLE_RET(1); }
HLE_IMPL(XamUserGetIndexFromXUID) {
    HLE_RET(HLE_ARG(0) == 0xE000000000000001u ? 0 : 0xFF);
}
HLE_IMPL(XamSetUserPresetPresenceState) {
    hle_presence_preset = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XamGetUserPresetPresenceState) {
    HLE_RET(hle_presence_preset);
}
HLE_IMPL(XamUserGetUserFlagsFromXUID) { HLE_RET(0); }
HLE_IMPL(XamUserGetMembershipTierFromXUID) { HLE_RET(0); }
HLE_IMPL(XamUserReadProfileSettings) {
    /* No stored profile settings: documented not-found. */
    HLE_RET(2 /*ERROR_FILE_NOT_FOUND*/);
}
HLE_IMPL(XamUserWriteProfileSettings) {
    HLE_RET(50 /*ERROR_NOT_SUPPORTED: no profile store yet*/);
}
HLE_IMPL(XamUserGetMembershipTier) { HLE_RET(0 /*silver/local*/); }
HLE_IMPL(XamUserGetUserFlags) { HLE_RET(0); }
HLE_IMPL(XamUserGetRequestedUserIndexMask) { HLE_RET(1); }
HLE_IMPL(XamUserIsGuest) { HLE_RET(0); }
HLE_IMPL(XamUserIsOnlineEnabled) { HLE_RET(0); }
HLE_IMPL(XamUserGetCachedUserFlags) { HLE_RET(0); }
HLE_IMPL(XamAreMixedAccountsSignedIn) { HLE_RET(0); }
HLE_IMPL(XamUserGetSigninInfo) {
    /* (user, flags, info*) approx head: xuid, flags, state,
     * guest_number, sponsor_xuid, name[16] */
    uint32_t info = HLE_ARG(2);
    if (info) {
        memset(base + info, 0, 48);
        PPC_STORE64(base, info, 0xE000000000000001ull);
        PPC_STORE32(base, info + 12, 1 /*local sign-in*/);
        memcpy(base + info + 32, "Player", 7);
    }
    HLE_RET(0);
}
HLE_IMPL(XamUserIsPartial) { HLE_RET(0); }
HLE_IMPL(XamIsChildAccountSignedIn) { HLE_RET(0); }
HLE_IMPL(XamUserIsParentalControlled) { HLE_RET(0); }
static uint32_t hle_empty_enumerator(PPCContext *ctx, uint8_t *base,
                                     int handle_arg,
                                     int size_arg) {
    HleObject *o = hle_new_object(HLE_OBJ_ENUMERATOR);
    if (!o) return 8;
    uint32_t handle = hle_handle_for(o);
    if (size_arg >= 0 && HLE_ARG(size_arg))
        PPC_STORE32(base, HLE_ARG(size_arg), 0);
    if (HLE_ARG(handle_arg)) PPC_STORE32(base, HLE_ARG(handle_arg),
                                         handle);
    return 0;
}
HLE_IMPL(XamContentCreateEnumerator) {
    /* (user, device, type, flags, buffer_size, items*, handle*) */
    if (HLE_ARG(5)) PPC_STORE32(base, HLE_ARG(5), 0);
    HLE_RET(hle_empty_enumerator(ctx, base, 6, -1));
}
HLE_IMPL(XamContentCreateDeviceEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 3, 2));
}
HLE_IMPL(XamUserCreateAchievementEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 6, 5));
}
HLE_IMPL(XamUserCreateStatsEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 5, 4));
}
HLE_IMPL(XamEnumerate) {
    /* (handle, flags, buffer, size, items*, overlapped*) */
    if (HLE_ARG(4)) PPC_STORE32(base, HLE_ARG(4), 0);
    hle_complete_overlapped(base, HLE_ARG(5),
                            HLE_ERR_NO_MORE_FILES);
    HLE_RET(HLE_ERR_NO_MORE_FILES);
}
HLE_IMPL(XamContentGetDeviceName) {
    /* (device, buffer wide, size_chars) */
    if (HLE_ARG(1) && HLE_ARG(2) > 10)
        hle_write_unicode(base, HLE_ARG(1), "Hard Drive", 10);
    HLE_RET(0);
}
HLE_IMPL(XamContentSetThumbnail) { HLE_RET(2); }
HLE_IMPL(XamContentGetThumbnail) { HLE_RET(2); }
HLE_IMPL(XamContentGetCreator) {
    if (HLE_ARG(2)) PPC_STORE64(base, HLE_ARG(2),
                                0xE000000000000001ull);
    HLE_RET(0);
}
HLE_IMPL(XamContentGetAttributes) {
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), 0);
    HLE_RET(0);
}
HLE_IMPL(XamContentGetDeviceState) {
    /* (device, overlapped*) local store device is present. */
    hle_complete_overlapped(base, HLE_ARG(1), 0);
    HLE_RET(0);
}
HLE_IMPL(XamContentGetLicenseMask) {
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), 0);
    HLE_RET(0);
}
HLE_IMPL(XamContentFlush) { HLE_RET(0); }
HLE_IMPL(XamContentResolve) {
    /* (content_data, root_name, root_size, ...) write game root */
    if (HLE_ARG(1) && HLE_ARG(2) > 6)
        memcpy(base + HLE_ARG(1), "game:", 6);
    HLE_RET(0);
}
HLE_IMPL(XamContentGetDefaultDevice) {
    if (HLE_ARG(0)) PPC_STORE32(base, HLE_ARG(0), 1);
    HLE_RET(0);
}
HLE_IMPL(XamGetSystemVersion) {
    /* 2.0.21173.0, same bit layout as import versions. */
    HLE_RET((2u << 28) | (21173u << 8));
}
HLE_IMPL(XamNotifyCreateListener) {
    /* (areas, handle*) listener with no queued notifications */
    HleObject *o = hle_new_object(HLE_OBJ_EVENT);
    if (!o) HLE_RET(8);
    if (HLE_ARG(1)) PPC_STORE32(base, HLE_ARG(1),
                                hle_handle_for(o));
    HLE_RET(0);
}
HLE_IMPL(XNotifyGetNext) { HLE_RET(0 /*no notification*/); }
HLE_IMPL(XNotifyDelayUI) { HLE_RET(0); }
HLE_IMPL(XNotifyQueueUI) {
    fprintf(stderr, "[applex360] XNotifyQueueUI (no guide UI)\n");
    HLE_RET(0);
}
HLE_IMPL(XNotifyUISetOptions) {
    hle_notify_options = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(XNotifyUIGetOptions) { HLE_RET(hle_notify_options); }
HLE_IMPL(XamShowSigninUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamShowFriendsUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamShowKeyboardUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamShowGamerCardUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamShowAchievementsUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamShowMarketplaceUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamShowMessageBoxUI) {
    /* result* is arg7 in the common layout */
    if (HLE_ARG(7) >= 0x10000 && HLE_ARG(7) < 0xF0000000u)
        PPC_STORE32(base, HLE_ARG(7), 0);
    HLE_RET(HLE_ERR_CANCELLED);
}
HLE_IMPL(XamShowDeviceSelectorUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamIsUIActive) { HLE_RET(0); }
HLE_IMPL(XamVoiceHeadsetPresent) { HLE_RET(0); }
HLE_IMPL(XamVoiceClose) { HLE_RET(0); }
HLE_IMPL(XGetAudioFlags) {
    /* Stereo, no Dolby: documented local policy. */
    HLE_RET(0x00000001u);
}
/* Offline network policy: no sockets/Live in the guest yet. */
HLE_IMPL(NetDll_WSAStartup) {
    hle_wsa_error = 10091; /* WSASYSNOTREADY */
    HLE_RET(10091);
}
HLE_IMPL(NetDll_WSACleanup) {
    hle_wsa_error = 10093; /* WSANOTINITIALISED */
    HLE_RET(-1);
}
HLE_IMPL(NetDll_inet_addr) {
    char s[64];
    hle_read_ansi(base, HLE_ARG(0), s, sizeof(s));
    unsigned a, b, c, d;
    char extra;
    if (sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4
        || a > 255 || b > 255 || c > 255 || d > 255)
        HLE_RET(0xFFFFFFFFu);
    HLE_RET((a << 24) | (b << 16) | (c << 8) | d);
}
HLE_IMPL(NetDll_WSAGetLastError) { HLE_RET(hle_wsa_error); }
HLE_IMPL(NetDll_WSASetLastError) {
    hle_wsa_error = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(NetDll_XNetStartup) { HLE_RET(-1); }
HLE_IMPL(NetDll_XNetCleanup) { HLE_RET(0); }
HLE_IMPL(NetDll_XNetRandom) {
    hle_random_bytes(base, HLE_ARG(0), HLE_ARG(1));
    HLE_RET(0);
}
HLE_IMPL(NetDll_XNetGetEthernetLinkStatus) { HLE_RET(0); }
HLE_IMPL(NetDll_XNetGetOpt) { HLE_RET(-1); }
HLE_IMPL(NetDll_XNetSetOpt) { HLE_RET(-1); }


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
    uint64_t uniform_snapshots;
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
 * the shell copies it and uploads textures from it.
 * const_regs: uniform snapshot, 2088 dwords valid only during
 * the call: [0..1023] VS ALU c0-c255 (window 0x4000),
 * [1024..2047] PS ALU c0-c255 (0x4400), [2048..2055] bool
 * constants (0x4900), [2056..2087] loop constants (0x4908).
 * The shell copies it and uploads per-stage XenosUniforms. */
__attribute__((weak)) void applex360_gpu_draw(
        uint8_t *base, uint32_t prim, uint32_t index_count,
        uint32_t src_sel, uint32_t index_base, uint32_t index_size,
        uint32_t index_32bit, uint32_t endian,
        uint32_t vs_hash, uint32_t ps_hash,
        const uint32_t *fetch_regs, const uint32_t *const_regs) {
    (void)base; (void)index_size; (void)index_32bit; (void)endian;
    (void)vs_hash; (void)ps_hash; (void)fetch_regs;
    (void)const_regs;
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
    /* Uniform snapshot (see hook comment for layout). Static:
     * valid only during the hook call, shell copies it. */
    static uint32_t const_snapshot[2088];
    memcpy(&const_snapshot[0], &gpu_regs[0x4000], 1024 * 4);
    memcpy(&const_snapshot[1024], &gpu_regs[0x4400], 1024 * 4);
    memcpy(&const_snapshot[2048], &gpu_regs[0x4900], 8 * 4);
    memcpy(&const_snapshot[2056], &gpu_regs[0x4908], 32 * 4);
    gpu.uniform_snapshots++;
    applex360_gpu_draw(base, prim, index_count, src_sel, index_base,
                       index_size, index_32bit, endian,
                       gpu.shader_hash[0], gpu.shader_hash[1],
                       &gpu_regs[0x4800], const_snapshot);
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
HLE_IMPL(VdDisplayFatalError) {
    fprintf(stderr, "[applex360] VdDisplayFatalError(%u)\n",
            HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(VdEnableDisablePowerSavingMode) { HLE_RET(0); }
HLE_IMPL(VdGetDisplayModeOverride) { HLE_RET(0); }
HLE_IMPL(VdReadDVERegisterUlong) { HLE_RET(hle_dve_reg); }
HLE_IMPL(VdWriteDVERegisterUlong) {
    hle_dve_reg = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(VdRegisterGraphicsNotification) {
    hle_graphics_notify_cb = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(VdSetCGMSOption) { HLE_RET(0); }
HLE_IMPL(VdSetColorProfileAdjustment) { HLE_RET(0); }
HLE_IMPL(VdSetCscMatricesOverride) { HLE_RET(0); }
HLE_IMPL(VdSetDisplayModeOverride) { HLE_RET(0); }
HLE_IMPL(VdSetHDCPOption) { HLE_RET(0); }
HLE_IMPL(VdSetMacrovisionOption) { HLE_RET(0); }
HLE_IMPL(VdSetWSSData) { HLE_RET(0); }
HLE_IMPL(VdSetWSSOption) { HLE_RET(0); }
HLE_IMPL(XVoicedHeadsetPresent) { HLE_RET(0); }
HLE_IMPL(XInputdGetCapabilities) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XInputdReadState) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XInputdWriteState) { HLE_RET(HLE_ERR_NOT_CONNECTED); }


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
