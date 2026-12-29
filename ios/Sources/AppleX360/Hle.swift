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
        /// Function imports still loud stubs, named exactly
        /// (library:ordinal:name) so the next on-device log says
        /// precisely what is left — no guessing from counts.
        var loudStubs: [String] {
            libraries.flatMap { library in
                library.imports.filter {
                    $0.isFunction
                        && !Hle.implementedNames.contains($0.name)
                }.map {
                    "\(library.name):\($0.ordinal):"
                        + ($0.name.isEmpty ? "?" : $0.name)
                }
            }
        }
        /// Guest thunk addresses hle.c defines sub_ wrappers for, so
        /// runtime.c must not also emit generic stubs for them.
        var functionThunkAddresses: Set<UInt32> {
            Set(libraries.flatMap { $0.imports.filter { $0.isFunction }
                .map { $0.thunkAddress } })
        }
    }


    /// Ordinal -> export name, FULL public Xenia export tables
    /// (xboxkrnl_table.inc 922 entries, xam_table.inc 1735
    /// entries, incl. variables). Compact raw form parsed once;
    /// a 2600-entry dictionary literal typechecks too slowly.
    /// Unknown ordinals stay unnamed loud stubs — never guessed.
    /// (Fixes 12 wrong ordinals in the old subset tables, e.g.
    /// XamUserIsParentalControlled 572 -> 598, XGetAudioFlags
    /// 972 -> 970, Ob*/RtlTime* off-by-ones.)
    private static func parseNames(_ raw: String) -> [UInt32: String] {
        var out: [UInt32: String] = [:]
        for part in raw.split(separator: ";") {
            let kv = part.split(separator: ":", maxSplits: 1)
            if kv.count == 2, let ord = UInt32(kv[0]) {
                out[ord] = String(kv[1])
            }
        }
        return out
    }
    static let krnlNames: [UInt32: String] = parseNames(
        ""
        + "1:DbgBreakPoint;2:DbgBreakPointWithStatus;3:DbgPrint;4:DbgPrompt;5:DumpGetRawDumpInfo;"
        + "6:DumpWriteDump;7:ExAcquireReadWriteLockExclusive;8:ExAcquireReadWriteLockShared;9:ExAllocatePool;"
        + "10:ExAllocatePoolWithTag;11:ExAllocatePoolTypeWithTag;12:ExConsoleGameRegion;13:ExCreateThread;"
        + "14:ExEventObjectType;15:ExFreePool;16:ExGetXConfigSetting;17:ExInitializeReadWriteLock;"
        + "18:ExMutantObjectType;19:ExQueryPoolBlockSize;20:ExRegisterThreadNotification;"
        + "21:ExRegisterTitleTerminateNotification;22:ExReleaseReadWriteLock;23:ExSemaphoreObjectType;"
        + "24:ExSetXConfigSetting;25:ExTerminateThread;26:ExTerminateTitleProcess;27:ExThreadObjectType;"
        + "28:ExTimerObjectType;29:MmDoubleMapMemory;30:MmUnmapMemory;31:XeKeysGetConsoleCertificate;"
        + "32:FscGetCacheElementCount;33:FscSetCacheElementCount;34:HalGetCurrentAVPack;35:HalGpioControl;"
        + "36:HalOpenCloseODDTray;37:HalReadWritePCISpace;38:HalRegisterPowerDownNotification;"
        + "39:HalRegisterSMCNotification;40:HalReturnToFirmware;41:HalSendSMCMessage;42:HalSetAudioEnable;"
        + "43:InterlockedFlushSList;44:InterlockedPopEntrySList;45:InterlockedPushEntrySList;"
        + "46:IoAcquireDeviceObjectLock;47:IoAllocateIrp;48:IoBuildAsynchronousFsdRequest;"
        + "49:IoBuildDeviceIoControlRequest;50:IoBuildSynchronousFsdRequest;51:IoCallDriver;"
        + "52:IoCheckShareAccess;53:IoCompleteRequest;54:IoCompletionObjectType;55:IoCreateDevice;"
        + "56:IoCreateFile;57:IoDeleteDevice;58:IoDeviceObjectType;59:IoDismountVolume;"
        + "60:IoDismountVolumeByFileHandle;61:IoDismountVolumeByName;62:IoFileObjectType;63:IoFreeIrp;"
        + "64:IoInitializeIrp;65:IoInvalidDeviceRequest;66:ExSetBetaFeaturesEnabled;67:IoQueueThreadIrp;"
        + "68:IoReleaseDeviceObjectLock;69:IoRemoveShareAccess;70:IoSetIoCompletion;71:IoSetShareAccess;"
        + "72:IoStartNextPacket;73:IoStartNextPacketByKey;74:IoStartPacket;"
        + "75:IoSynchronousDeviceIoControlRequest;76:IoSynchronousFsdRequest;77:KeAcquireSpinLockAtRaisedIrql;"
        + "78:KeAlertResumeThread;79:KeAlertThread;80:KeBlowFuses;81:KeBoostPriorityThread;82:KeBugCheck;"
        + "83:KeBugCheckEx;84:KeCancelTimer;85:KeConnectInterrupt;86:KeContextFromKframes;87:KeContextToKframes;"
        + "88:KeCreateUserMode;89:KeDebugMonitorData;90:KeDelayExecutionThread;91:KeDeleteUserMode;"
        + "92:KeDisconnectInterrupt;93:KeEnableFpuExceptions;94:KeEnablePPUPerformanceMonitor;"
        + "95:KeEnterCriticalRegion;96:KeEnterUserMode;97:KeFlushCacheRange;98:KeFlushCurrentEntireTb;"
        + "99:KeFlushEntireTb;100:KeFlushUserModeCurrentTb;101:KeFlushUserModeTb;102:KeGetCurrentProcessType;"
        + "103:KeGetPMWRegister;104:KeGetPRVRegister;105:KeGetSocRegister;106:KeGetSpecialPurposeRegister;"
        + "107:KeLockL2;108:KeUnlockL2;109:KeInitializeApc;110:KeInitializeDeviceQueue;111:KeInitializeDpc;"
        + "112:KeInitializeEvent;113:KeInitializeInterrupt;114:KeInitializeMutant;115:KeInitializeQueue;"
        + "116:KeInitializeSemaphore;117:KeInitializeTimerEx;118:KeInsertByKeyDeviceQueue;"
        + "119:KeInsertDeviceQueue;120:KeInsertHeadQueue;121:KeInsertQueue;122:KeInsertQueueApc;"
        + "123:KeInsertQueueDpc;124:KeIpiGenericCall;125:KeLeaveCriticalRegion;126:KeLeaveUserMode;"
        + "127:KePulseEvent;128:KeQueryBackgroundProcessors;129:KeQueryBasePriorityThread;"
        + "130:KeQueryInterruptTime;131:KeQueryPerformanceFrequency;132:KeQuerySystemTime;"
        + "133:KeRaiseIrqlToDpcLevel;134:KeRegisterDriverNotification;135:KeReleaseMutant;"
        + "136:KeReleaseSemaphore;137:KeReleaseSpinLockFromRaisedIrql;138:KeRemoveByKeyDeviceQueue;"
        + "139:KeRemoveDeviceQueue;140:KeRemoveEntryDeviceQueue;141:KeRemoveQueue;142:KeRemoveQueueDpc;"
        + "143:KeResetEvent;144:KeRestoreFloatingPointState;145:KeRestoreVectorUnitState;146:KeResumeThread;"
        + "147:KeRetireDpcList;148:KeRundownQueue;149:KeSaveFloatingPointState;150:KeSaveVectorUnitState;"
        + "151:KeSetAffinityThread;152:KeSetBackgroundProcessors;153:KeSetBasePriorityThread;"
        + "154:KeSetCurrentProcessType;155:KeSetCurrentStackPointers;156:KeSetDisableBoostThread;157:KeSetEvent;"
        + "158:KeSetEventBoostPriority;159:KeSetPMWRegister;160:KeSetPowerMode;161:KeSetPRVRegister;"
        + "162:KeSetPriorityClassThread;163:KeSetPriorityThread;164:KeSetSocRegister;"
        + "165:KeSetSpecialPurposeRegister;166:KeSetTimer;167:KeSetTimerEx;168:KeStallExecutionProcessor;"
        + "169:KeSuspendThread;170:KeSweepDcacheRange;171:KeSweepIcacheRange;172:KeTestAlertThread;"
        + "173:KeTimeStampBundle;174:KeTryToAcquireSpinLockAtRaisedIrql;175:KeWaitForMultipleObjects;"
        + "176:KeWaitForSingleObject;177:KfAcquireSpinLock;178:KfRaiseIrql;179:KfLowerIrql;"
        + "180:KfReleaseSpinLock;181:KiBugCheckData;182:LDICreateDecompression;183:LDIDecompress;"
        + "184:LDIDestroyDecompression;185:MmAllocatePhysicalMemory;186:MmAllocatePhysicalMemoryEx;"
        + "187:MmCreateKernelStack;188:MmDeleteKernelStack;189:MmFreePhysicalMemory;190:MmGetPhysicalAddress;"
        + "191:MmIsAddressValid;192:MmLockAndMapSegmentArray;193:MmLockUnlockBufferPages;194:MmMapIoSpace;"
        + "195:MmPersistPhysicalMemoryAllocation;196:MmQueryAddressProtect;197:MmQueryAllocationSize;"
        + "198:MmQueryStatistics;199:MmSetAddressProtect;200:MmSplitPhysicalMemoryAllocation;"
        + "201:MmUnlockAndUnmapSegmentArray;202:MmUnmapIoSpace;203:Nls844UnicodeCaseTable;"
        + "204:NtAllocateVirtualMemory;205:NtCancelTimer;206:NtClearEvent;207:NtClose;"
        + "208:NtCreateDirectoryObject;209:NtCreateEvent;210:NtCreateFile;211:NtCreateIoCompletion;"
        + "212:NtCreateMutant;213:NtCreateSemaphore;214:NtCreateSymbolicLinkObject;215:NtCreateTimer;"
        + "216:NtDeleteFile;217:NtDeviceIoControlFile;218:NtDuplicateObject;219:NtFlushBuffersFile;"
        + "220:NtFreeVirtualMemory;221:NtMakeTemporaryObject;222:NtOpenDirectoryObject;223:NtOpenFile;"
        + "224:NtOpenSymbolicLinkObject;225:NtProtectVirtualMemory;226:NtPulseEvent;227:NtQueueApcThread;"
        + "228:NtQueryDirectoryFile;229:NtQueryDirectoryObject;230:NtQueryEvent;231:NtQueryFullAttributesFile;"
        + "232:NtQueryInformationFile;233:NtQueryIoCompletion;234:NtQueryMutant;235:NtQuerySemaphore;"
        + "236:NtQuerySymbolicLinkObject;237:NtQueryTimer;238:NtQueryVirtualMemory;"
        + "239:NtQueryVolumeInformationFile;240:NtReadFile;241:NtReadFileScatter;242:NtReleaseMutant;"
        + "243:NtReleaseSemaphore;244:NtRemoveIoCompletion;245:NtResumeThread;246:NtSetEvent;"
        + "247:NtSetInformationFile;248:NtSetIoCompletion;249:NtSetSystemTime;250:NtSetTimerEx;"
        + "251:NtSignalAndWaitForSingleObjectEx;252:NtSuspendThread;253:NtWaitForSingleObjectEx;"
        + "254:NtWaitForMultipleObjectsEx;255:NtWriteFile;256:NtWriteFileGather;257:NtYieldExecution;"
        + "258:ObCreateObject;259:ObCreateSymbolicLink;260:ObDeleteSymbolicLink;261:ObDereferenceObject;"
        + "262:ObDirectoryObjectType;263:ObGetWaitableObject;264:ObInsertObject;265:ObIsTitleObject;"
        + "266:ObLookupAnyThreadByThreadId;267:ObLookupThreadByThreadId;268:ObMakeTemporaryObject;"
        + "269:ObOpenObjectByName;270:ObOpenObjectByPointer;271:ObReferenceObject;272:ObReferenceObjectByHandle;"
        + "273:ObReferenceObjectByName;274:ObSymbolicLinkObjectType;275:ObTranslateSymbolicLink;"
        + "276:RtlAnsiStringToUnicodeString;277:RtlAppendStringToString;278:RtlAppendUnicodeStringToString;"
        + "279:RtlAppendUnicodeToString;280:RtlAssert;281:RtlCaptureContext;282:RtlCompareMemory;"
        + "283:RtlCompareMemoryUlong;284:RtlCompareString;285:RtlCompareStringN;286:RtlCompareUnicodeString;"
        + "287:RtlCompareUnicodeStringN;288:RtlCompareUtf8ToUnicode;289:RtlCopyString;290:RtlCopyUnicodeString;"
        + "291:RtlCreateUnicodeString;292:RtlDowncaseUnicodeChar;293:RtlEnterCriticalSection;"
        + "294:RtlFillMemoryUlong;295:RtlFreeAnsiString;296:RtlFreeUnicodeString;297:RtlGetCallersAddress;"
        + "298:RtlGetStackLimits;299:RtlImageXexHeaderField;300:RtlInitAnsiString;301:RtlInitUnicodeString;"
        + "302:RtlInitializeCriticalSection;303:RtlInitializeCriticalSectionAndSpinCount;"
        + "304:RtlLeaveCriticalSection;305:RtlLookupFunctionEntry;306:RtlLowerChar;307:RtlMultiByteToUnicodeN;"
        + "308:RtlMultiByteToUnicodeSize;309:RtlNtStatusToDosError;310:RtlRaiseException;311:RtlRaiseStatus;"
        + "312:RtlRip;313:_scprintf;314:_snprintf;315:sprintf;316:_scwprintf;317:_snwprintf;318:swprintf;"
        + "319:RtlTimeFieldsToTime;320:RtlTimeToTimeFields;321:RtlTryEnterCriticalSection;"
        + "322:RtlUnicodeStringToAnsiString;323:RtlUnicodeToMultiByteN;324:RtlUnicodeToMultiByteSize;"
        + "325:RtlUnicodeToUtf8;326:RtlUnicodeToUtf8Size;327:RtlUnwind;328:RtlUnwind2;329:RtlUpcaseUnicodeChar;"
        + "330:RtlUpperChar;331:RtlVirtualUnwind;332:_vscprintf;333:_vsnprintf;334:vsprintf;335:_vscwprintf;"
        + "336:_vsnwprintf;337:vswprintf;338:KeTlsAlloc;339:KeTlsFree;340:KeTlsGetValue;341:KeTlsSetValue;"
        + "342:XboxHardwareInfo;343:XboxKrnlBaseVersion;344:XboxKrnlVersion;345:XeCryptAesKey;346:XeCryptAesEcb;"
        + "347:XeCryptAesCbc;348:XeCryptBnDwLeDhEqualBase;349:XeCryptBnDwLeDhInvalBase;"
        + "350:XeCryptBnDwLeDhModExp;351:XeCryptBnDw_Copy;352:XeCryptBnDw_SwapLeBe;353:XeCryptBnDw_Zero;"
        + "354:XeCryptBnDwLePkcs1Format;355:XeCryptBnDwLePkcs1Verify;356:XeCryptBnQwBeSigCreate;"
        + "357:XeCryptBnQwBeSigFormat;358:XeCryptBnQwBeSigVerify;359:XeCryptBnQwNeModExp;"
        + "360:XeCryptBnQwNeModExpRoot;361:XeCryptBnQwNeModInv;362:XeCryptBnQwNeModMul;"
        + "363:XeCryptBnQwNeRsaKeyGen;364:XeCryptBnQwNeRsaPrvCrypt;365:XeCryptBnQwNeRsaPubCrypt;"
        + "366:XeCryptBnQw_Copy;367:XeCryptBnQw_SwapDwQw;368:XeCryptBnQw_SwapDwQwLeBe;369:XeCryptBnQw_SwapLeBe;"
        + "370:XeCryptBnQw_Zero;371:XeCryptChainAndSumMac;372:XeCryptDesParity;373:XeCryptDesKey;"
        + "374:XeCryptDesEcb;375:XeCryptDesCbc;376:XeCryptDes3Key;377:XeCryptDes3Ecb;378:XeCryptDes3Cbc;"
        + "379:XeCryptHmacMd5Init;380:XeCryptHmacMd5Update;381:XeCryptHmacMd5Final;382:XeCryptHmacMd5;"
        + "383:XeCryptHmacShaInit;384:XeCryptHmacShaUpdate;385:XeCryptHmacShaFinal;386:XeCryptHmacSha;"
        + "387:XeCryptHmacShaVerify;388:XeCryptMd5Init;389:XeCryptMd5Update;390:XeCryptMd5Final;391:XeCryptMd5;"
        + "392:XeCryptParveEcb;393:XeCryptParveCbcMac;394:XeCryptRandom;395:XeCryptRc4Key;396:XeCryptRc4Ecb;"
        + "397:XeCryptRc4;398:XeCryptRotSumSha;399:XeCryptShaInit;400:XeCryptShaUpdate;401:XeCryptShaFinal;"
        + "402:XeCryptSha;403:XexExecutableModuleHandle;404:XexCheckExecutablePrivilege;405:XexGetModuleHandle;"
        + "406:XexGetModuleSection;407:XexGetProcedureAddress;408:XexLoadExecutable;409:XexLoadImage;"
        + "410:XexLoadImageFromMemory;411:XexLoadImageHeaders;412:XexPcToFileHeader;413:KiApcNormalRoutineNop_;"
        + "414:XexRegisterPatchDescriptor;415:XexSendDeferredNotifications;416:XexStartExecutable;"
        + "417:XexUnloadImage;418:XexUnloadImageAndExitThread;419:XexUnloadTitleModules;"
        + "420:XexVerifyImageHeaders;421:__C_specific_handler;422:DbgLoadImageSymbols;423:DbgUnLoadImageSymbols;"
        + "424:RtlImageDirectoryEntryToData;425:RtlImageNtHeader;426:ExDebugMonitorService;427:MmDbgReadCheck;"
        + "428:MmDbgReleaseAddress;429:MmDbgWriteCheck;430:ExLoadedCommandLine;431:ExLoadedImageName;"
        + "432:VdBlockUntilGUIIdle;433:VdCallGraphicsNotificationRoutines;434:VdDisplayFatalError;"
        + "435:VdEnableClosedCaption;436:VdEnableDisableClockGating;437:VdEnableDisablePowerSavingMode;"
        + "438:VdEnableRingBufferRPtrWriteBack;439:VdGenerateGPUCSCCoefficients;"
        + "440:VdGetClosedCaptionReadyStatus;441:VdGetCurrentDisplayGamma;442:VdGetCurrentDisplayInformation;"
        + "443:VdGetDisplayModeOverride;444:VdGetGraphicsAsicID;445:VdGetSystemCommandBuffer;446:VdGlobalDevice;"
        + "447:VdGlobalXamDevice;448:VdGpuClockInMHz;449:VdHSIOCalibrationLock;450:VdInitializeEngines;"
        + "451:VdInitializeRingBuffer;452:VdInitializeScaler;453:VdInitializeScalerCommandBuffer;"
        + "454:VdIsHSIOTrainingSucceeded;455:VdPersistDisplay;456:VdQuerySystemCommandBuffer;"
        + "457:VdQueryVideoFlags;458:VdQueryVideoMode;459:VdReadDVERegisterUlong;"
        + "460:VdReadWriteHSIOCalibrationFlag;461:VdRegisterGraphicsNotification;"
        + "462:VdRegisterXamGraphicsNotification;463:VdSendClosedCaptionData;464:VdSetCGMSOption;"
        + "465:VdSetColorProfileAdjustment;466:VdSetCscMatricesOverride;467:VdSetDisplayMode;"
        + "468:VdSetDisplayModeOverride;469:VdSetGraphicsInterruptCallback;470:VdSetHDCPOption;"
        + "471:VdSetMacrovisionOption;472:VdSetSystemCommandBuffer;"
        + "473:VdSetSystemCommandBufferGpuIdentifierAddress;474:VdSetWSSData;475:VdSetWSSOption;"
        + "476:VdShutdownEngines;477:VdTurnDisplayOff;478:VdTurnDisplayOn;479:KiApcNormalRoutineNop;"
        + "480:VdWriteDVERegisterUlong;481:XVoicedHeadsetPresent;482:XVoicedSubmitPacket;483:XVoicedClose;"
        + "484:XVoicedActivate;485:XInputdGetCapabilities;486:XInputdReadState;487:XInputdWriteState;"
        + "488:XInputdNotify;489:XInputdRawState;490:HidGetCapabilities;491:HidReadKeys;"
        + "492:XInputdGetDeviceStats;493:XInputdResetDevice;494:XInputdSetRingOfLight;495:XInputdSetRFPowerMode;"
        + "496:XInputdSetRadioFrequency;497:HidGetLastInputTime;498:XAudioRenderDriverInitialize;"
        + "499:XAudioRegisterRenderDriverClient;500:XAudioUnregisterRenderDriverClient;"
        + "501:XAudioSubmitRenderDriverFrame;502:XAudioRenderDriverLock;"
        + "503:XAudioGetVoiceCategoryVolumeChangeMask;504:XAudioGetVoiceCategoryVolume;"
        + "505:XAudioSetVoiceCategoryVolume;506:XAudioBeginDigitalBypassMode;507:XAudioEndDigitalBypassMode;"
        + "508:XAudioSubmitDigitalPacket;509:XAudioQueryDriverPerformance;510:XAudioGetRenderDriverThread;"
        + "511:XAudioGetSpeakerConfig;512:XAudioSetSpeakerConfig;513:NicSetUnicastAddress;514:NicAttach;"
        + "515:NicDetach;516:NicXmit;517:NicUpdateMcastMembership;518:NicFlushXmitQueue;519:NicShutdown;"
        + "520:NicGetLinkState;521:NicGetStats;522:NicGetOpt;523:NicSetOpt;524:DrvSetSysReqCallback;"
        + "525:DrvSetUserBindingCallback;526:DrvSetContentStorageCallback;527:DrvSetAutobind;"
        + "528:DrvGetContentStorageNotification;529:MtpdBeginTransaction;530:MtpdCancelTransaction;"
        + "531:MtpdEndTransaction;532:MtpdGetCurrentDevices;533:MtpdReadData;534:MtpdReadEvent;"
        + "535:MtpdResetDevice;536:MtpdSendData;537:MtpdVerifyProximity;538:XUsbcamSetCaptureMode;"
        + "539:XUsbcamGetConfig;540:XUsbcamSetConfig;541:XUsbcamGetState;542:XUsbcamReadFrame;"
        + "543:XUsbcamSnapshot;544:XUsbcamSetView;545:XUsbcamGetView;546:XUsbcamCreate;547:XUsbcamDestroy;"
        + "548:XMACreateContext;549:XMAInitializeContext;550:XMAReleaseContext;551:XMAEnableContext;"
        + "552:XMADisableContext;553:XMAGetOutputBufferWriteOffset;554:XMASetOutputBufferReadOffset;"
        + "555:XMAGetOutputBufferReadOffset;556:XMASetOutputBufferValid;557:XMAIsOutputBufferValid;"
        + "558:XMASetInputBuffer0Valid;559:XMAIsInputBuffer0Valid;560:XMASetInputBuffer1Valid;"
        + "561:XMAIsInputBuffer1Valid;562:XMASetInputBuffer0;563:XMASetInputBuffer1;564:XMAGetPacketMetadata;"
        + "565:XMABlockWhileInUse;566:XMASetLoopData;567:XMASetInputBufferReadOffset;"
        + "568:XMAGetInputBufferReadOffset;569:ExIsBetaFeatureEnabled;570:XeKeysGetFactoryChallenge;"
        + "571:XeKeysSetFactoryResponse;572:XeKeysInitializeFuses;573:XeKeysSaveBootLoader;"
        + "574:XeKeysSaveKeyVault;575:XeKeysGetStatus;576:XeKeysGeneratePrivateKey;577:XeKeysGetKeyProperties;"
        + "578:XeKeysSetKey;579:XeKeysGenerateRandomKey;580:XeKeysGetKey;581:XeKeysGetDigest;"
        + "582:XeKeysGetConsoleID;583:XeKeysGetConsoleType;584:XeKeysQwNeRsaPrvCrypt;585:XeKeysHmacSha;"
        + "586:XInputdPassThroughRFCommand;587:XeKeysAesCbc;588:XeKeysDes2Cbc;589:XeKeysDesCbc;"
        + "590:XeKeysObscureKey;591:XeKeysHmacShaUsingKey;592:XeKeysSaveBootLoaderEx;593:XeKeysAesCbcUsingKey;"
        + "594:XeKeysDes2CbcUsingKey;595:XeKeysDesCbcUsingKey;596:XeKeysObfuscate;597:XeKeysUnObfuscate;"
        + "598:XeKeysConsolePrivateKeySign;599:XeKeysConsoleSignatureVerification;600:XeKeysVerifyRSASignature;"
        + "601:StfsCreateDevice;602:StfsControlDevice;603:VdSwap;604:HalFsbInterruptCount;"
        + "605:XeKeysSaveSystemUpdate;606:XeKeysLockSystemUpdate;607:XeKeysExecute;608:XeKeysGetVersions;"
        + "609:XInputdPowerDownDevice;610:AniBlockOnAnimation;611:AniTerminateAnimation;612:XUsbcamReset;"
        + "613:AniSetLogo;614:KeCertMonitorData;615:HalIsExecutingPowerDownDpc;616:VdInitializeEDRAM;"
        + "617:VdRetrainEDRAM;618:VdRetrainEDRAMWorker;619:VdHSIOTrainCount;620:HalGetPowerUpCause;"
        + "621:VdHSIOTrainingStatus;622:RgcBindInfo;623:VdReadEEDIDBlock;624:VdEnumerateVideoModes;"
        + "625:VdEnableHDCP;626:VdRegisterHDCPNotification;627:HidReadMouseChanges;"
        + "628:DumpSetCollectionFacility;629:XexTransformImageKey;630:XAudioOverrideSpeakerConfig;"
        + "631:XInputdReadTextKeystroke;632:DrvXenonButtonPressed;633:DrvBindToUser;"
        + "634:XexGetModuleImportVersions;635:RtlComputeCrc32;636:XeKeysSetRevocationList;"
        + "637:HalRegisterPowerDownCallback;638:VdGetDisplayDiscoveryData;639:XInputdSendStayAliveRequest;"
        + "640:XVoicedSendVPort;641:XVoicedGetBatteryStatus;642:XInputdFFGetDeviceInfo;643:XInputdFFSetEffect;"
        + "644:XInputdFFUpdateEffect;645:XInputdFFEffectOperation;646:XInputdFFDeviceControl;"
        + "647:XInputdFFSetDeviceGain;648:XInputdFFCancelIo;649:XInputdFFSetRumble;"
        + "650:NtAllocateEncryptedMemory;651:NtFreeEncryptedMemory;652:XeKeysExSaveKeyVault;653:XeKeysExSetKey;"
        + "654:XeKeysExGetKey;655:DrvSetDeviceConfigChangeCallback;656:DrvDeviceConfigChange;"
        + "657:HalRegisterHdDvdRomNotification;658:XeKeysSecurityInitialize;659:XeKeysSecurityLoadSettings;"
        + "660:XeKeysSecuritySaveSettings;661:XeKeysSecuritySetDetected;662:XeKeysSecurityGetDetected;"
        + "663:XeKeysSecuritySetActivated;664:XeKeysSecurityGetActivated;665:XeKeysDvdAuthAP25InstallTable;"
        + "666:XeKeysDvdAuthAP25GetTableVersion;667:XeKeysGetProtectedFlag;668:XeKeysSetProtectedFlag;"
        + "669:KeEnablePFMInterrupt;670:KeDisablePFMInterrupt;671:KeSetProfilerISR;672:VdStartDisplayDiscovery;"
        + "673:VdSetHDCPRevocationList;674:XeKeysGetUpdateSequence;675:XeKeysDvdAuthExActivate;"
        + "676:KeGetImagePageTableEntry;677:HalRegisterBackgroundModeTransitionCallback;"
        + "678:AniStartBootAnimation;679:HalClampUnclampOutputDACs;680:HalPowerDownToBackgroundMode;"
        + "681:HalNotifyAddRemoveBackgroundTask;682:HalCallBackgroundModeNotificationRoutines;"
        + "683:HalFsbResetCount;684:HalGetMemoryInformation;685:XInputdGetLastTextInputTime;"
        + "686:VdEnableWMAProOverHDMI;687:XeKeysRevokeSaveSettings;688:XInputdSetTextMessengerIndicator;"
        + "689:MicDeviceRequest;690:XeKeysGetMediaID;691:XeKeysLoadKeyVault;692:KeGetVidInfo;"
        + "693:HalNotifyBackgroundModeTransitionComplete;694:IoAcquireCancelSpinLock;"
        + "695:IoReleaseCancelSpinLock;696:NtCancelIoFile;697:NtCancelIoFileEx;698:HalFinalizePowerLossRecovery;"
        + "699:HalSetPowerLossRecovery;700:ExReadModifyWriteXConfigSettingUlong;"
        + "701:HalRegisterXamPowerDownCallback;702:ExCancelAlarm;703:ExInitializeAlarm;704:ExSetAlarm;"
        + "705:XexActivationGetNonce;706:XexActivationSetLicense;707:IptvSetBoundaryKey;708:IptvSetSessionKey;"
        + "709:IptvVerifyOmac1Signature;710:IptvGetAesCtrTransform;711:SataCdRomRecordReset;"
        + "712:XInputdSetTextDeviceKeyLocks;713:XInputdGetTextDeviceKeyLocks;714:XexActivationVerifyOwnership;"
        + "715:XexDisableVerboseDbgPrint;716:SvodCreateDevice;717:RtlCaptureStackBackTrace;"
        + "718:XeKeysRevokeUpdateDynamic;719:XexImportTraceEnable;720:ExRegisterXConfigNotification;"
        + "721:XeKeysSecuritySetStat;722:VdQueryRealVideoMode;723:XexSetExecutablePrivilege;"
        + "724:XAudioSuspendRenderDriverClients;725:IptvGetSessionKeyHash;726:VdSetCGMSState;727:VdSetSCMSState;"
        + "728:KeFlushMultipleTb;729:VdGetOption;730:VdSetOption;731:UsbdBootEnumerationDoneEvent;"
        + "732:StfsDeviceErrorEvent;733:ExTryToAcquireReadWriteLockExclusive;"
        + "734:ExTryToAcquireReadWriteLockShared;735:XexSetLastKdcTime;736:XInputdControl;737:RmcDeviceRequest;"
        + "738:LDIResetDecompression;739:NicRegisterDevice;740:UsbdAddDeviceComplete;"
        + "741:UsbdCancelAsyncTransfer;742:UsbdGetDeviceSpeed;743:UsbdGetDeviceTopology;"
        + "744:UsbdGetEndpointDescriptor;745:UsbdIsDeviceAuthenticated;746:UsbdOpenDefaultEndpoint;"
        + "747:UsbdOpenEndpoint;748:UsbdQueueAsyncTransfer;749:UsbdQueueCloseDefaultEndpoint;"
        + "750:UsbdQueueCloseEndpoint;751:UsbdRemoveDeviceComplete;752:KeRemoveQueueApc;"
        + "753:UsbdDriverLoadRequiredEvent;754:UsbdGetRequiredDrivers;755:UsbdRegisterDriverObject;"
        + "756:UsbdUnregisterDriverObject;757:UsbdCallAndBlockOnDpcRoutine;758:UsbdResetDevice;"
        + "759:UsbdGetDeviceDescriptor;760:NomnilGetExtension;761:NomnilStartCloseDevice;"
        + "762:WifiBeginAuthentication;763:WifiCheckCounterMeasures;764:WifiChooseAuthenCipherSetFromBSSID;"
        + "765:WifiCompleteAuthentication;766:WifiGetAssociationIE;767:WifiOnMICError;"
        + "768:WifiPrepareAuthenticationContext;769:WifiRecvEAPOLPacket;770:WifiDeduceNetworkType;"
        + "771:NicUnregisterDevice;772:DumpXitThread;773:XInputdSetWifiChannel;774:NomnilSetLed;"
        + "775:WifiCalculateRegulatoryDomain;776:WifiSelectAdHocChannel;777:WifiChannelToFrequency;"
        + "778:MmGetPoolPagesType;779:ExExpansionInstall;780:ExExpansionCall;781:PsCamDeviceRequest;"
        + "782:McaDeviceRequest;783:DetroitDeviceRequest;784:XeCryptSha256Init;785:XeCryptSha256Update;"
        + "786:XeCryptSha256Final;787:XeCryptSha256;788:XeCryptSha384Init;789:XeCryptSha384Update;"
        + "790:XInputdGetDevicePid;791:HalGetNotedArgonErrors;792:XeCryptSha384Final;793:HalReadArgonEeprom;"
        + "794:HalWriteArgonEeprom;795:XeKeysFcrtLoad;796:XeKeysFcrtSave;797:XeKeysFcrtSet;798:XeCryptSha384;"
        + "799:XeCryptSha512Init;800:XAudioRegisterRenderDriverMECClient;"
        + "801:XAudioUnregisterRenderDriverMECClient;802:XAudioCaptureRenderDriverFrame;803:XeCryptSha512Update;"
        + "804:XeCryptSha512Final;805:XeCryptSha512;806:XeCryptBnQwNeCompare;807:XVoicedGetDirectionalData;"
        + "808:DrvSetMicArrayStartCallback;809:DevAuthGetStatistics;810:NullCableRequest;"
        + "811:XeKeysRevokeIsDeviceRevoked;812:DumpUpdateDumpSettings;813:EtxConsumerDisableEventType;"
        + "814:EtxConsumerEnableEventType;815:EtxConsumerProcessLogs;816:EtxConsumerRegister;"
        + "817:EtxConsumerUnregister;818:EtxProducerLog;819:EtxProducerLogV;820:EtxProducerRegister;"
        + "821:EtxProducerUnregister;822:EtxConsumerFlushBuffers;823:EtxProducerLogXwpp;824:EtxProducerLogXwppV;"
        + "825:UsbdEnableDisableRootHubPort;826:EtxBufferRegister;827:EtxBufferUnregister;"
        + "828:DumpRegisterDedicatedDataBlock;829:XeKeysDvdAuthExSave;830:XeKeysDvdAuthExInstall;"
        + "831:XexShimDisable;832:XexShimEnable;833:XexShimEntryDisable;834:XexShimEntryEnable;"
        + "835:XexShimEntryRegister;836:XexShimLock;837:XboxKrnlVersion4Digit;838:XeKeysObfuscateEx;"
        + "839:XeKeysUnObfuscateEx;840:XexTitleHash;841:XexTitleHashClose;842:XexTitleHashContinue;"
        + "843:XexTitleHashOpen;844:XAudioGetRenderDriverTic;845:XAudioEnableDucker;846:XAudioSetDuckerLevel;"
        + "847:XAudioIsDuckerEnabled;848:XAudioGetDuckerLevel;849:XAudioGetDuckerThreshold;"
        + "850:XAudioSetDuckerThreshold;851:XAudioGetDuckerAttackTime;852:XAudioSetDuckerAttackTime;"
        + "853:XAudioGetDuckerReleaseTime;854:XAudioSetDuckerReleaseTime;855:XAudioGetDuckerHoldTime;"
        + "856:XAudioSetDuckerHoldTime;857:DevAuthShouldAlwaysEnforce;858:XAudioGetUnderrunCount;"
        + "859:DrvSetAudioLatencyCallback;860:XVoicedIsActiveProcess;861:KeExecuteOnProtectedStack;"
        + "862:XeKeysVerifyPIRSSignature;863:XeCryptAesCtr;864:XeCryptAesCbcMac;865:XeCryptAesDmMac;"
        + "866:EmaExecute;867:XeKeysGetTruncatedSecondaryConsoleId;868:ExFreeDebugPool;"
        + "869:VdQueryVideoCapabilities;870:UsbdGetDeviceRootPortType;871:VdGet3dVideoFormat;872:VdGetWSS2Data;"
        + "873:VdSet3dVideoFormat;874:VdSetWSS2Data;875:XexReserveCodeBuffer;876:XexCommitCodeBuffer;"
        + "877:RtlSetVectoredExceptionHandler;878:RtlClearVectoredExceptionHandler;"
        + "879:XAudioSetProcessFrameCallback;880:UsbdGetRootHubDeviceNode;881:UsbdGetPortDeviceNode;"
        + "882:UsbdGetNatalHub;883:UsbdGetNatalHardwareVersion;884:UsbdNatalHubRegisterNotificationCallback;"
        + "885:KeCallAndBlockOnDpcRoutine;886:KeCallAndWaitForDpcRoutine;887:TidDeviceRequest;888:DmPrintData;"
        + "889:VdSetStudioRGBMode;890:UsbdTitleDriverResetAllUnrecognizedPorts;"
        + "891:UsbdTitleDriverSetUnrecognizedPort;892:UsbdResetEndpoint;893:UsbdSetTimer;894:UsbdCancelTimer;"
        + "895:UsbdQueueIsochTransfer;896:KeSetPageRelocationCallback;897:XexRegisterUsermodeModule;"
        + "899:TitleDeviceAuthRequest;900:KeRegisterSwapNotification;901:XInputdGetFailedConnectionOrBind;"
        + "902:XInputdSetFailedConnectionOrBindCallback;904:XInputdSetMinMaxAuthDelay;"
        + "905:VgcHandler_SetHandlers;906:VvcHandlerCancelTransfers;907:VvcHandlerRetrieveVoiceExtension;"
        + "909:MmResetLowestAvailablePages;916:VeSetHandlers;917:HalConfigureVeDevice;918:XeCryptSha224Init;"
        + "919:XeCryptAesCreateKeySchedule;920:XeCryptAesEncryptOne;921:XeCryptAesDecryptOne;"
        + "922:XeCryptAesCbcEncrypt;923:XeCryptAesCbcDecrypt;924:XeCryptAesGcmInitialize;"
        + "925:XeCryptAesGcmUpdate;926:XeCryptAesGcmFinalize;927:XeCryptEccGetCurveParameters;"
        + "928:XeCryptEccEcdhGenerateKeypair;929:XeCryptEccEcdhExponentiate;"
        + "930:XeCryptEccEcdsaGenerateSignature;931:XeCryptEccEcdsaVerifySignature;")
    static let xamNames: [UInt32: String] = parseNames(
        ""
        + "1:NetDll_WSAStartup;2:NetDll_WSACleanup;3:NetDll_socket;4:NetDll_closesocket;5:NetDll_shutdown;"
        + "6:NetDll_ioctlsocket;7:NetDll_setsockopt;8:NetDll_getsockopt;9:NetDll_getsockname;"
        + "10:NetDll_getpeername;11:NetDll_bind;12:NetDll_connect;13:NetDll_listen;14:NetDll_accept;"
        + "15:NetDll_select;16:NetDll_WSAGetOverlappedResult;17:NetDll_WSACancelOverlappedIO;18:NetDll_recv;"
        + "19:NetDll_WSARecv;20:NetDll_recvfrom;21:NetDll_WSARecvFrom;22:NetDll_send;23:NetDll_WSASend;"
        + "24:NetDll_sendto;25:NetDll_WSASendTo;26:NetDll_inet_addr;27:NetDll_WSAGetLastError;"
        + "28:NetDll_WSASetLastError;29:NetDll_WSACreateEvent;30:NetDll_WSACloseEvent;31:NetDll_WSASetEvent;"
        + "32:NetDll_WSAResetEvent;33:NetDll_WSAWaitForMultipleEvents;34:NetDll___WSAFDIsSet;"
        + "35:NetDll_WSAEventSelect;36:NetDll_WSAStartupEx;51:NetDll_XNetStartup;52:NetDll_XNetCleanup;"
        + "53:NetDll_XNetRandom;54:NetDll_XNetCreateKey;55:NetDll_XNetRegisterKey;56:NetDll_XNetUnregisterKey;"
        + "57:NetDll_XNetXnAddrToInAddr;58:NetDll_XNetServerToInAddr;59:NetDll_XNetTsAddrToInAddr;"
        + "60:NetDll_XNetInAddrToXnAddr;61:NetDll_XNetInAddrToServer;62:NetDll_XNetInAddrToString;"
        + "63:NetDll_XNetUnregisterInAddr;64:NetDll_XNetXnAddrToMachineId;65:NetDll_XNetConnect;"
        + "66:NetDll_XNetGetConnectStatus;67:NetDll_XNetDnsLookup;68:NetDll_XNetDnsRelease;"
        + "69:NetDll_XNetQosListen;70:NetDll_XNetQosLookup;71:NetDll_XNetQosServiceLookup;"
        + "72:NetDll_XNetQosRelease;73:NetDll_XNetGetTitleXnAddr;74:NetDll_XNetGetDebugXnAddr;"
        + "75:NetDll_XNetGetEthernetLinkStatus;76:NetDll_XNetGetBroadcastVersionStatus;"
        + "77:NetDll_XNetQosGetListenStats;78:NetDll_XNetGetOpt;79:NetDll_XNetSetOpt;80:NetDll_XNetStartupEx;"
        + "81:NetDll_XNetReplaceKey;82:NetDll_XNetGetXnAddrPlatform;83:NetDll_XNetGetSystemLinkPort;"
        + "84:NetDll_XNetSetSystemLinkPort;85:NetDll_XNetDnsReverseLookup;86:NetDll_XNetDnsReverseRelease;"
        + "101:NetDll_XnpLoadConfigParams;102:NetDll_XnpSaveConfigParams;103:NetDll_XnpConfigUPnP;"
        + "104:NetDll_XnpConfig;105:NetDll_XnpGetConfigStatus;106:NetDll_XnpLoadMachineAccount;"
        + "107:NetDll_XnpSaveMachineAccount;108:NetDll_XnpCapture;109:NetDll_XnpEthernetInterceptSetCallbacks;"
        + "110:NetDll_XnpEthernetInterceptXmit;111:NetDll_XnpEthernetInterceptRecv;112:NetDll_XnpLogonGetStatus;"
        + "113:NetDll_XnpLogonGetQFlags;114:NetDll_XnpLogonSetQFlags;115:NetDll_XnpLogonSetQEvent;"
        + "116:NetDll_XnpLogonClearQEvent;117:NetDll_XnpLogonGetQVals;118:NetDll_XnpLogonSetQVals;"
        + "119:NetDll_XnpLogonSetPState;120:NetDll_XnpGetVlanXboxName;121:NetDll_XnpSetVlanXboxName;"
        + "122:NetDll_XnpGetActiveSocketList;123:NetDll_XnpNoteSystemTime;"
        + "124:NetDll_XnpRegisterKeyForCallerType;125:NetDll_XnpUnregisterKeyForCallerType;"
        + "126:NetDll_XnpLogonGetChallenge;127:NetDll_XnpLogonClearChallenge;"
        + "128:NetDll_XnpLogonSetChallengeResponse;129:NetDll_XnpGetSecAssocList;130:NetDll_XnpGetKeyList;"
        + "131:NetDll_XnpGetQosLookupList;132:NetDll_XnpPersistTitleState;133:NetDll_XnpReplaceKeyForCallerType;"
        + "134:NetDll_XnpEthernetInterceptSetExtendedReceiveCallback;135:NetDll_XnpQosHistoryLoad;"
        + "136:NetDll_XnpQosHistorySaveMeasurements;137:NetDll_XnpQosHistoryGetEntries;"
        + "138:NetDll_XnpQosHistoryGetAggregateMeasurement;139:NetDll_XnpToolSetCallbacks;"
        + "140:NetDll_XnpToolIpProxyInject;141:NetDll_XnpUpdateConfigParams;"
        + "142:NetDll_XnpEthernetInterceptXmitAsIp;143:NetDll_XnpConfigUPnPPortAndExternalAddr;"
        + "151:NetDll_XmlDownloadStart;152:NetDll_XmlDownloadContinue;153:NetDll_XmlDownloadStop;"
        + "154:NetDll_XmlDownloadGetParseTime;155:NetDll_XmlDownloadGetReceivedDataSize;"
        + "198:XnpGetXwppMemoryLogSnapshot;199:XnpGetXwppRuntimeFilter;201:NetDll_XHttpStartup;"
        + "202:NetDll_XHttpShutdown;203:NetDll_XHttpOpen;204:NetDll_XHttpCloseHandle;205:NetDll_XHttpConnect;"
        + "206:NetDll_XHttpSetStatusCallback;207:NetDll_XHttpOpenRequest;208:NetDll_XHttpOpenRequestUsingMemory;"
        + "209:NetDll_XHttpSendRequest;210:NetDll_XHttpReceiveResponse;211:NetDll_XHttpQueryHeaders;"
        + "212:NetDll_XHttpReadData;213:NetDll_XHttpWriteData;214:NetDll_XHttpQueryOption;"
        + "215:NetDll_XHttpSetOption;216:NetDll_XHttpDoWork;217:NetDll_XHttpSetCredentials;"
        + "218:NetDll_XHttpQueryAuthSchemes;219:NetDll_XHttpCrackUrlW;220:NetDll_XHttpCrackUrl;"
        + "221:NetDll_XHttpCreateUrl;222:NetDll_XHttpCreateUrlW;223:NetDll_XHttpResetPerfCounters;"
        + "224:NetDll_XHttpGetPerfCounters;251:NetDll_UpnpStartup;252:NetDll_UpnpCleanup;"
        + "253:NetDll_UpnpSearchCreate;254:NetDll_UpnpSearchGetDevices;255:NetDll_UpnpDescribeCreate;"
        + "256:NetDll_UpnpDescribeGetResults;257:NetDll_UpnpActionCalculateWorkBufferSize;"
        + "258:NetDll_UpnpActionCreate;259:NetDll_UpnpActionGetResults;260:NetDll_UpnpEventCreate;"
        + "261:NetDll_UpnpEventGetCurrentState;262:NetDll_UpnpEventUnsubscribe;263:NetDll_UpnpDoWork;"
        + "264:NetDll_UpnpCloseHandle;301:XNetLogonGetLoggedOnUsers;302:XNetLogonGetNatType;"
        + "303:XNetLogonTaskStart;304:XNetLogonTaskClose;305:XNetLogonTaskContinue;306:XNetLogonGetServiceInfo;"
        + "307:XNetLogonGetUserPrivileges;308:XNetLogonSetConsoleCertificate;309:XNetLogonGetMachineID;"
        + "310:XNetLogonGetTitleID;311:XNetLogonGetTitleVersion;312:XNetLogonGetServiceNetworkID;"
        + "313:XNetLogonGetDnsString;314:XNetLogonSetTitleID;315:XNetLogonGetExtendedStatus;"
        + "316:XNetLogonClearTicketCaches;317:XNetLogonInitOverrideInfo;318:XNetLogonGetLastUPnPStatus;"
        + "319:XNetLogonGetFlowToken;320:XNetLogonGetTicketOpt;321:XNetLogonSetTicketOpt;322:XNetLogonGetState;"
        + "400:XamInputGetCapabilities;401:XamInputGetState;402:XamInputSetState;403:XamInputGetKeystroke;"
        + "404:XamInputEnableAutobind;405:XamInputRawState;406:XamEnableSystemAppInput;"
        + "407:XamInputGetDeviceStats;408:XamInputGetKeystrokeEx;409:XamInputGetKeystrokeHud;"
        + "410:XamInputSetLayoutKeyboard;411:XamInputToggleKeyLocks;412:XamInputResetLayoutKeyboard;"
        + "413:XamInputGetKeystrokeHudEx;414:XamInputSetKeyboardTranslationHud;415:XamSetInactivityTime;"
        + "416:XamEnableInactivityProcessing;417:XamResetInactivity;418:XamSetInactivityTimeFromConfig;"
        + "419:XamLoaderGetMediaInfo;420:XamLoaderLaunchTitle;421:XamLoaderLaunchTitleEx;"
        + "422:XamLoaderSetLaunchData;423:XamLoaderGetLaunchDataSize;424:XamLoaderGetLaunchData;"
        + "425:XamLoaderTerminateTitle;426:XamLoaderGetDvdTrayState;427:XamLoaderGetGameInfo;"
        + "428:XamLoaderLaunchTitleOnDvd;429:XamLoaderSetSpindleSpeed;430:XamTaskCreateQueue;"
        + "431:XamTaskSchedule;432:XamTaskReschedule;433:XamTaskCloseHandle;434:XamTaskCancel;"
        + "435:XamTaskShouldExit;436:XamTaskWaitOnCompletion;437:XamTaskModify;438:XamTaskGetCurrentTask;"
        + "439:XamTaskGetAttributes;440:XamExecutingOnBehalfOfTitle;441:XamInputSendStayAliveRequest;"
        + "442:XamInputGetUserVibrationLevel;443:XamIsSystemTitleId;444:XamLoaderIsTitleTerminatePending;"
        + "445:XamInputSetTextMessengerIndicator;446:XamLoaderGetPriorTitleId;447:XamIsXbox1TitleId;"
        + "448:XamInputSetKeyLocks;449:XamInputGetKeyLocks;450:XamTaskGetStatus;451:XamGetRootObj;"
        + "452:XamDevAuthSetFault;453:XamGetDefaultSystemImage;454:XamGetWCNConfigFile;455:XamSetPowerMode;"
        + "456:XamExecuteChallenge;457:XamGetDefaultImage;458:XamMuteSound;459:XamGetOnlineSchema;"
        + "460:XamSetDashContext;461:XamGetDashContext;462:XamIsCurrentTitleDash;463:XamGetCurrentTitleId;"
        + "464:XamSetCurrentTitleDash;465:XamAllocHeapFreeSpace;466:XamSetDashContextEx;467:XamGetDashContextEx;"
        + "468:XamSetHudContext;469:XamGetHudContext;470:XCustomGetBannerImage;471:Refresh;472:XCustomSetAction;"
        + "473:XCustomGetLastActionPress;474:XCustomSetDynamicActions;475:XCustomBroadcastActionEvent;"
        + "476:XCustomGetLastActionPressEx;477:XCustomRegisterDynamicActions;"
        + "478:XCustomUnregisterDynamicActions;479:XCustomGetCurrentGamercard;480:XamDbgPrint;"
        + "481:XamDbgSetOutputLevel;482:XamDbgSetBreakLevel;483:XamLoaderGetMediaInfoEx;"
        + "484:XamLoaderSetGameInfo;485:XamFormatMessage;486:XamUniSortCmpString;487:XamFormatTimeString;"
        + "488:XamFormatDateString;489:XamGetLocaleDateFormat;490:XamAlloc;491:XamAllocEx;492:XamFree;"
        + "493:XamAllocSize;494:XamAllocMountIPTVHeap;495:XamAllocUnmountIPTVHeap;496:XamAllocFreeIPTVHeap;"
        + "497:XamDeviceRemap;498:XamLoaderGetClearCache;499:XamLoaderSetClearCache;500:XMsgInProcessCall;"
        + "501:XMsgCompleteIORequest;502:XMsgSystemProcessCall;503:XMsgStartIORequest;504:XMsgCancelIORequest;"
        + "505:XMsgAcquireAsyncMessageFromOverlapped;506:XMsgReleaseAsyncMessageToOverlapped;"
        + "507:XamGetOverlappedResult;508:XMsgStartIORequestEx;509:XamAppAllocateInterappWorkspace;"
        + "510:XamAppGetInterappWorkspace;511:XamAppFreeInterappWorkspace;512:XamFeatureEnabled;"
        + "513:XamFeatureEnforceImageBudget;514:XamFeatureSetMask;515:XamFeatureEnableDisable;"
        + "516:XuiControlSetItemAssociation;517:XamGetTitleGlobalStorageValue;518:XamSetTitleGlobalStorageValue;"
        + "519:XamUserValidateAvatarManifest;520:XamUserGetDeviceContext;521:XamUserLookupDevice;"
        + "522:XamUserGetXUID;523:XamUserLogon;524:XamUserGetGamerTag;525:XamUserGetUserIndexMask;"
        + "526:XamUserGetName;527:XamLookupCommonStringByIndex;528:XamUserGetSigninState;"
        + "529:XamUserGetIndexFromXUID;530:XamUserCheckPrivilege;531:XamUserAreUsersFriends;"
        + "532:XamSetUserPresetPresenceState;533:XamGetUserPresetPresenceState;534:XamUserGetUserFlagsFromXUID;"
        + "535:XamUserGetMembershipTierFromXUID;536:XamUserGetOnlineCountryFromXUID;"
        + "537:XamUserReadProfileSettings;538:XamUserWriteProfileSettings;539:XamUserGetMembershipTier;"
        + "540:XamUserGetUserFlags;541:XamUserGetRequestedUserIndexMask;542:XamUserIsGuest;"
        + "543:XamUserProfileSync;544:XamUserFlushLogonQueue;545:XamUserIsOnlineEnabled;"
        + "546:XamUserGetCachedUserFlags;547:XamAreMixedAccountsSignedIn;548:XamUserLogonEx;"
        + "549:XamSetUserShowMessengerFriends;550:XamGetUserShowMessengerFriends;551:XamUserGetSigninInfo;"
        + "552:XamUserIsPartial;553:XamUserGetOnlineLanguageFromXUID;554:XamUserReadProfileSettingsEx;"
        + "555:XamSystemUpdaterLogon;556:XamUserGetUsersMissingAvatars;557:XamIsChildAccountSignedIn;"
        + "558:XamUserPrefetchProfileSettings;559:XamUserInvalidateProfileSetting;560:XamProfileCreate;"
        + "561:XamProfileCreateEnumerator;562:XamProfileEnumerate;563:XamProfileDelete;"
        + "564:XamProfileGetCreationStatus;565:XamProfileFindAccount;566:XamProfileRenameAccount;"
        + "567:XamProfileOpen;568:XamProfileClose;569:XamProfileSaveAccountInfo;570:XamProfileLoadAccountInfo;"
        + "571:XamProfileRecoverTitle;572:XamProfileSaveWindowsLiveCredentials;"
        + "573:XamProfileLoadWindowsLiveCredentials;574:XamProfileIsSaveWindowsLiveCredsEnabled;"
        + "575:XamProfileSetSaveWindowsLiveCredsEnabled;576:XamSetProfileReadTestHook;577:XamProfileGetLastSync;"
        + "578:XamAccountRecoveryRecoverTitle;579:XamProfileControlPec;580:XamAppLoad;581:XamAppUnloadSelf;"
        + "582:XamAppUnloadStack;583:XamSendMessageToLoadedApps;584:XamAppRequestLoad;585:XamAppUnrequestLoad;"
        + "586:XamNavigate;587:XamRegisterSysApp;588:XamUnregisterSysApp;589:XamAppReinitialize;"
        + "590:XamCreateEnumeratorHandle;591:XamGetPrivateEnumStructureFromHandle;592:XamEnumerate;"
        + "593:XamLoadSysApp;594:XamUnloadSysApp;595:XamReloadSysApp;596:XamAppLoadPass2SysApps;"
        + "597:XamProfileGetLiveLegalLocale;598:XamUserIsParentalControlled;"
        + "599:XamContentLaunchImageFromFileInternal;600:XamContentCreate;601:XamContentCreateEx;"
        + "602:XamContentClose;603:XamContentDelete;604:XamContentCreateEnumerator;"
        + "605:XamContentCreateDeviceEnumerator;606:XamContentGetDeviceData;607:XamContentGetDeviceName;"
        + "608:XamContentSetThumbnail;609:XamContentGetThumbnail;610:XamContentGetCreator;"
        + "611:XamContentLaunchImage;612:XamContentGetAttributes;613:XamContentGetDeviceState;"
        + "614:XamContentGetLicenseMask;615:XamContentFlush;616:XamContentResolve;617:XamContentOpenFile;"
        + "618:XamContentInstall;619:XamContentLockUnlockPackageHeaders;620:XamContentCopyInternal;"
        + "621:XamContentMoveInternal;622:XamContentGetMetaDataInternal;623:XamContentCreateEnumeratorInternal;"
        + "624:XamContentDeleteInternal;625:XamContentCreateInternal;626:XamContentSetThumbnailInternal;"
        + "627:XamContentLaunchImageInternal;628:XamContentWritePackageHeader;"
        + "629:XamContentDismountAndClosePackage;630:XamContentResolveInternal;"
        + "631:XamContentGetAttributesInternal;632:XamContentOpenFileInternal;"
        + "633:XamContentAggregateCreateEnumerator;634:XamContentCreateAndMountPackage;"
        + "635:XamContentOpenPackageFile;636:XamContentMountPackage;637:XamContentFlushPackage;"
        + "638:XamContentClosePackageFile;639:XamContentDuplicateFileHandle;640:XamGetExecutionId;"
        + "641:XamGetGameRatings;642:XamGetSystemVersion;643:XamContentGetLocalizedString;"
        + "644:XamContentGetDefaultDevice;645:XamContentInstallInternal;646:XamContentSetMediaMetaDataInternal;"
        + "647:XamContentGetDeviceSerialNumber;648:XamContentGetMountedPackageByRootName;"
        + "649:XamContentRegisterChangeCallback;650:XamNotifyCreateListener;651:XNotifyGetNext;"
        + "652:XNotifyPositionUI;653:XNotifyDelayUI;654:XNotifyBroadcast;655:XNotifyRegisterArea;"
        + "656:XNotifyQueueUI;657:XamNotifyCreateListenerInternal;658:XNotifyUISetOptions;"
        + "659:XNotifyUIGetOptions;660:XamContentLaunchImageInternalEx;661:XamShutdown;"
        + "662:XamAllocDevkitHeapAvailable;663:XamNotifyCreateListenerRangeInternal;664:XNotifyQueueUIEx;"
        + "665:XamAppRequestLoadEx;666:XuiPNGTextureLoader;667:XuiRenderGetXuiDevice;668:XuiDefault_False;"
        + "669:XamUserGetReportingInfo;670:XamUpdateStart;671:XamUpdateGetProgress;"
        + "672:XamUpdateGetExtenderInstance;673:XamUpdateFinish;674:XamUpdateAttachExtenderInstance;"
        + "675:XamUpdateAllocateExtenderBuffer;676:XamRestartTitleLoadAfterUpdate;"
        + "677:XamUIThreadDisableFontPatching;678:XamUpdateGetBaseSystemVersion;"
        + "679:XamUpdateGetCurrentSystemVersion;680:XamUIThreadEnableFontPatching;"
        + "681:XamTerminateTitleForUpdate;682:XamSystemUpdateInstallLocal;683:XamUpdateChainPass3FromPass2;"
        + "685:XamInputGetCapabilitiesEx;686:XamUserIsUnsafeProgrammingAllowed;687:XamDevAuthSetFaultEx;"
        + "688:XamUpdateGetData;689:XamCacheIntegrityCheck;690:XamCacheStoreFile;691:XamCacheFetchFile;"
        + "692:XamCacheOpenFile;693:XamCacheCloseFile;694:XamGetCachedTitleName;695:XamCacheReset;"
        + "696:XamGetCachedGamerTag;697:XamGetCachedGamerTagW;698:XamCacheDeleteFile;699:XamCacheRenameFile;"
        + "700:XamShowSigninUI;701:XamShowSigninUIEx;702:XamShowSigninUIp;703:XamShowFriendsUI;"
        + "704:XamShowMessagesUI;705:XamShowKeyboardUI;706:XamShowQuickChatUI;707:XamShowVoiceMailUI;"
        + "708:XamShowGamerCardUI;709:XamShowAchievementsUI;710:XamShowPlayerReviewUI;711:XamShowMarketplaceUI;"
        + "712:XamShowPlayersUI;713:XamShowUpdaterUI;714:XamShowMessageBoxUI;715:XamShowDeviceSelectorUI;"
        + "716:XamShowMessageComposeUI;717:XamShowGameInviteUI;718:XamShowFriendRequestUI;"
        + "719:XamShowCreateProfileUI;720:XamShowGamesUI;721:XamShowLiveSignupUI;722:XamShowFriendsUIp;"
        + "723:XamShowComplaintUI;724:XamShowReputationUI;725:XamShowGamerCardUIForXUID;"
        + "726:XamShowForcedNameChangeUI;727:XamShowLiveUpsellUI;728:XamShowPasscodeVerifyUI;"
        + "729:XamShowDirtyDiscErrorUI;730:XamShowSignupCreditCardUI;731:XamShowPrivateChatInviteUI;"
        + "732:XamShowMessageBoxUIEx;733:XamShowRecentMessageUI;734:XamShowRecentMessageUIEx;"
        + "735:XamShowMessagesUIEx;736:XamShowAchievementDetailsUI;737:XamShowPersonalizationUI;"
        + "738:XamShowChangeGamerTileUI;739:XamShowVoiceSettingsUI;740:XamShowVideoChatInviteUI;"
        + "741:XamShowCustomMessageComposeUI;742:XamShowCustomPlayerListUI;"
        + "743:XamShowMarketplaceDownloadItemsUI;744:XamShowMarketplaceUIEx;745:XamShowMessageBox;"
        + "746:XamIsSysUiInvokedByXenonButton;747:XamIsSysUiInvokedByTitle;748:XamIsUIActive;"
        + "749:XamSysUiDisableAutoClose;750:XamUserCreateAchievementEnumerator;751:XamReadTile;"
        + "752:XamWriteGamerTile;753:XamWriteTile;754:XamReadImage;755:XamUserCreateTitlesPlayedEnumerator;"
        + "756:XamDecompressPNGToTexture;757:XamReadTileToTexture;758:XamReadString;"
        + "759:XamUserCreateStatsEnumerator;760:XamPrepareGamerTiles;761:XamClearTitle;762:XamReadStrings;"
        + "763:XamWriteGamerTileEx;764:XamReadTileEx;765:XamReadTileToTextureEx;766:XamShowMessengerUI;"
        + "767:XamShowKeyboardUIMessenger;768:XamShowLiveUpsellUIEx;769:XamShowJoinSessionInProgressUI;"
        + "770:XamShowGraduateUserUI;771:XamShowGamerCardUIForXUIDp;772:XamShowGuideUI;773:XamShowPartyUI;"
        + "774:XamShowPartyInviteUI;775:XamUserAddRecentPlayer;776:XamUserUpdateRecentPlayer;"
        + "777:XamUserCreatePlayerEnumerator;778:XamParseGamerTileKey;779:XamShowCommunitySessionsUI;"
        + "780:XamVoiceCreate;781:XamVoiceHeadsetPresent;782:XamVoiceSubmitPacket;783:XamVoiceClose;"
        + "784:XamVoiceGetBatteryStatus;785:Refresh_;786:Refresh_0;787:XamShowJoinSessionByIdInProgressUI;"
        + "788:XamShowPartyJoinInProgressUI;789:XamBuildSharedSystemResourceLocator;790:XamSessionCreateHandle;"
        + "791:XamSessionRefObjByHandle;792:XamVoiceGetMicArrayStatus;793:XamVoiceSetAudioCaptureRoutine;"
        + "794:XamVoiceGetDirectionalData;795:XamBuildResourceLocator;796:XamBuildLegacySystemResourceLocator;"
        + "797:XamBuildGamercardResourceLocator;798:XamBuildDynamicResourceLocator;"
        + "799:XamBuildXamResourceLocator;800:XuiAnimRun;801:XuiApplyLocale;802:XuiBubbleMessage;"
        + "803:XuiControlIsBackButton;804:XuiControlIsNavButton;805:XuiCreateObject;806:XuiDestroyObject;"
        + "807:XuiDynamicCast;808:XuiElementAddChild;809:XuiElementFindNamedFrame;810:XuiElementGetChildById;"
        + "811:XuiElementGetFirstChild;812:XuiElementGetFocus;813:XuiElementGetFocusUser;814:XuiElementGetId;"
        + "815:XuiElementGetLastChild;816:XuiElementGetNext;817:XuiElementGetParent;818:XuiElementGetUserFocus;"
        + "819:XuiElementInitFocus;820:XuiElementInitUserFocus;821:XuiElementPlayTimeline;"
        + "822:XuiElementSetBounds;823:XuiElementSetFocus;824:XuiElementSetUserFocus;825:XuiElementTreeGetFocus;"
        + "826:XuiFindClass;827:XuiFreeStringTable;828:XuiGetBaseObject;829:XuiGetClass;830:XuiGetObjectClass;"
        + "831:XuiGetOuter;832:XuiInit;833:XuiLoadFromBinary;834:XuiLoadStringTableFromFile;"
        + "835:XuiVisualGetBasePath;836:XuiLookupStringTable;837:XuiNavButtonGetPressPath;"
        + "838:XuiObjectFromHandle;839:XuiObjectGetProperty;840:XuiObjectGetPropertyId;841:XuiProcessInput;"
        + "842:XuiRegisterClass;843:XuiRenderBegin;844:XuiRenderCreateDC;845:XuiRenderDCDeviceChanged;"
        + "846:XuiRenderDestroyDC;847:XuiRenderEnd;848:XuiRenderGetBackBufferSize;849:XuiRenderInit;"
        + "850:XuiRenderInitShared;851:XuiRenderPresent;852:XuiRenderSetViewTransform;853:XuiRenderUninit;"
        + "854:XamShowNuiGuideUI;855:XuiSceneCreate;856:XuiSceneNavigateBack;857:XuiSceneNavigateFirst;"
        + "858:XuiSceneNavigateForward;859:XuiScenePlayBackFromTransition;860:XuiScenePlayBackToTransition;"
        + "861:XuiScenePlayFromTransition;862:XuiScenePlayToTransition;863:XuiSendMessage;864:XuiSetLocale;"
        + "865:XuiUninit;866:XuiUnregisterClass;867:XuiTextElementSetText;868:XuiSetTimer;869:XuiTimersRun;"
        + "870:XuiTextElementGetText;871:XuiVisualSetBasePath;872:XuiHandleIsValid;873:XuiAlloc;874:XuiFree;"
        + "875:XuiDefault_True;876:XuiDefault_EmptyString;877:XuiDefault_IntegerZero;878:XuiCopyString;"
        + "879:XuiRealloc;880:XuiControlPlayOptionalVisual;881:XuiKillTimer;882:XuiElementEnableInput;"
        + "883:XuiElementInputEnabled;884:XuiIsInstanceOf;885:XuiResourceComposeLocator;"
        + "886:XuiResourceLocatorIsAbsolute;887:XuiBroadcastMessage;"
        + "888:XuiElementDisallowRecursiveTimelineControl;889:XUIElementPropVal_Construct;"
        + "890:XUIElementPropVal_Destruct;891:XUIElementPropVal_SetString;892:XuiObjectSetProperty;"
        + "893:XuiElementGetOpacity;894:XuiElementSetOpacity;895:XuiEditSetTextLimit;896:XuiEditGetTextLimit;"
        + "897:XuiSliderSetValue;898:XuiSliderGetValue;899:XuiSliderSetRange;900:XuiElementUnlink;"
        + "901:XuiElementInsertChild;902:XuiSceneNavigateBackToFirst;903:XuiProgressBarSetRange;"
        + "904:XuiProgressBarSetValue;905:XuiProgressBarGetValue;906:XuiControlAttachVisual;"
        + "907:XuiCreateTextureBrush;908:XuiDestroyBrush;909:XUIElementPropVal_SetColorFromUint;"
        + "910:XuiFigureSetFill;911:XuiSliderGetRange;912:XuiFigureSetTexture;913:XuiControlGetItemAssociation;"
        + "914:XuiResourceLoadAll;915:XuiImageElementSetImagePath;916:XuiImageElementGetImagePath;"
        + "917:XuiControlGetVisual;918:XuiControlGetNavigation;919:XuiLookupStringTableByIndex;"
        + "920:XUIElementPropVal_SetBool;921:XuiElementHasFocus;922:XUIElementPropVal_SetUint;"
        + "923:XUIElementPropVal_Clear;924:XuiEditSetTextFormatInfo;925:XuiCreateSolidBrush;"
        + "926:XuiSceneInterruptTransitions;927:XuiResourceOpen;928:XuiResourceRead;929:XuiResourceClose;"
        + "930:XuiVisualCreateInstance;931:XuiElementGetTimeline;932:GetCodecVersion;933:XuiElementIsDescendant;"
        + "934:XuiSetMessageFilter;935:XuiAttachTextureBrush;936:XuiElementBeginRender;937:XuiElementEndRender;"
        + "938:XuiDrawShape;939:XuiSelectBrushEx;940:XuiFigureGetShape;941:XuiFillRect;"
        + "942:XuiVec2TransformCoord;943:XuiMatrixMultiply;944:XuiElementGetXForm;945:XuiElementSetPosition;"
        + "946:XuiSelectBrush;947:XuiElementRenderChildren;948:XuiFreeUnusedTextures;"
        + "949:XuiListEnableItemOverride;950:XuiListGetDefaultItemSize;951:XuiResourceSeek;"
        + "952:XuiElementDiscardResources;953:XuiTabSceneGoto;954:XuiTabSceneGetCurrentTab;955:XamShowWhatsOnUI;"
        + "956:XamShowEditProfileUI;957:XamShowStorePickerUI;958:XamShowTermsOfUseUI;959:XamShowJoinPartyUI;"
        + "960:XamShowWordRegisterUI;961:XamOverrideHudOpenType;962:XamShowAchievementsUIEx;"
        + "963:XamUserGetUserTenure;964:XamUserGetSubscriptionType;965:XamShowGameVoiceChannelUI;"
        + "966:XamShowAvatarAwardsUI;967:XamShowAvatarAwardGamesUI;968:XamShowVideoRichPresenceUI;"
        + "969:XamHudGetUserIndex;970:XGetAudioFlags;971:XGetAVPack;972:XGetGameRegion;973:XGetLanguage;"
        + "974:XapipGetLocale;975:XGetVideoFlags;976:XGetVideoStandard;977:XGetVideoMode;978:XamGetLanguage;"
        + "979:XUITimeline_Run;980:XamSetAutomation;981:XAutomationpBindController;"
        + "982:XAutomationpUnbindController;983:XAutomationpInputXenonButton;984:XAutomationpInputPress;"
        + "985:XAutomationpInputSetState;986:XamEnableOverdraw;987:g_XuiAutomation;988:XamVoiceGetMicArrayAudio;"
        + "989:XampSystemInput;990:XamInputControl;991:XuiElementGetPosition;992:XamIsMessageBoxActive;"
        + "993:XamIsBackgroundSceneInTransition;994:XuiElementTreeHasFocus;995:XuiFigureClose;"
        + "996:GamerCardStartup;997:GamerCardCleanup;998:GamerCardRegisterControls;"
        + "999:GamerCardUnregisterControls;1000:RtlFindFirstFile;1001:RtlFindNextFile;1002:RtlGetModuleFileName;"
        + "1003:RtlOutputDebugString;1004:RtlRemoveDirectory;1005:RtlSleep;1006:RtlGetLastError;"
        + "1007:RtlSetLastError;1008:RtlSetLastNTError;1009:RtlDebugPrint;1010:RtlDebugError;1011:XDebugWarning;"
        + "1012:RtlDebugTrace;1013:RtlDebugEntry;1014:RtlDebugExit;1015:RtlGetAttributesOnHeapAlloc;"
        + "1016:RtlSetAttributesOnHeapAlloc;1017:XuiFigureSetShape;1018:RtlCreateHeap;1019:RtlDestroyHeap;"
        + "1020:RtlAllocateHeap;1021:RtlAllocateHeapSlowly;1022:RtlReAllocateHeap;1023:RtlFreeHeap;"
        + "1024:RtlFreeHeapSlowly;1025:RtlSizeHeap;1026:RtlZeroHeap;1027:RtlDebugWalkHeap;1028:RtlWalkHeap;"
        + "1029:RtlLockHeap;1030:RtlUnlockHeap;1031:RtlValidateHeap;1032:RtlDebugCompactHeap;"
        + "1033:RtlCompactHeap;1034:XamAppSetTestOption;1035:XamAppReportError;1036:XamIsNuiUIActive;"
        + "1037:XamVerifyPasscode;1038:OutputDebugStringA;1039:DebugBreak;1040:GetCurrentThreadId;"
        + "1041:XDebugError;1042:XDebugWarning_;1043:RtlDebugSetLevel;1044:CloseHandle;1045:GetTickCount;"
        + "1046:GetLastError;1047:SetFilePointer;1048:SetFilePointerEx;1049:SetLastError;"
        + "1050:MultiByteToWideChar;1051:WideCharToMultiByte;1052:ReadFile;1053:FlushFileBuffers;1054:WriteFile;"
        + "1055:OutputDebugStringW;1056:SetEvent;1057:XapiFormatTimeOut;1058:CreateMutexA;1059:OpenMutexA;"
        + "1060:ReleaseMutex;1061:WaitForSingleObject;1062:WaitForSingleObjectEx;1063:GetFileSize;"
        + "1064:GetFileSizeEx;1065:XapiDirectoryInformationToFindData;1066:XapiFormatObjectAttributes;"
        + "1067:ResetEvent;1068:wsprintfA;1069:wsprintfW;1070:GetOverlappedResult;1071:QueryPerformanceCounter;"
        + "1072:QueryPerformanceFrequency;1073:LocalAlloc;1074:LocalFree;1075:RaiseException;1076:RtlUniform;"
        + "1077:RtlRandom;1078:Sleep;1079:SleepEx;1080:XMemSet;1081:XRegisterThreadNotifyRoutine;"
        + "1082:XGetOverlappedExtendedError;1083:XGetOverlappedResult;1084:CreateThread;1085:ResumeThread;"
        + "1086:ExitThread;1087:GetTimeZoneInformation;1088:GetSystemTimeAsFileTime;1089:SystemTimeToFileTime;"
        + "1090:FileTimeToSystemTime;1091:GetSystemTime;1092:GetLocalTime;1093:CreateDirectoryA;"
        + "1094:CreateEventA;1095:CreateFileA;1096:DeleteFileA;1097:FindFirstFileA;1098:FindNextFileA;"
        + "1099:GetFileAttributesA;1100:XamLoaderGetCurrentTitleD3DVersion;1101:GetFileAttributesExA;"
        + "1102:GetModuleHandleA;1103:GetDiskFreeSpaceExA;1104:CopyFileA;1105:SetEndOfFile;"
        + "1106:XamFamilyAddParentalExemptionToList;1107:XamFamilyIsParentalValidationRequired;"
        + "1108:PIXBeginCapture;1109:PIXEndCapture;1110:PIXAddCounter;1111:PIXGetGPUSlot;1112:SetWaitableTimer;"
        + "1113:CancelWaitableTimer;1114:CreateWaitableTimerA;1115:DuplicateHandle;1116:XapipCreateThread;"
        + "1117:lstrcpyA;1118:lstrcpyW;1119:lstrcpynA;1120:lstrcpynW;1121:lstrcatA;1122:lstrcatW;1123:lstrlenA;"
        + "1124:lstrlenW;1125:IsBadReadPtr;1126:IsBadWritePtr;1127:FileTimeToLocalFileTime;1128:XMemCpy;"
        + "1129:XMemCpyStreaming;1130:XamHudSetUserIndex;1131:XamShowNuiTroubleshooterUI;"
        + "1132:XamTestShowNuiTroubleshooterUI;1133:XamShowPasscodeVerifyUIEx;1134:XamShowNuiAchievementsUI;"
        + "1135:XamShowNuiCommunitySessionsUI;1136:XamShowNuiDeviceSelectorUI;1137:XamShowNuiDirtyDiscErrorUI;"
        + "1138:XamShowNuiFriendsUI;1139:XamShowNuiGameInviteUI;1140:XamShowNuiGamerCardUIForXUID;"
        + "1141:XamShowNuiMarketplaceDownloadItemsUI;1142:XamShowNuiMarketplaceUI;1143:XamShowNuiMessageBoxUI;"
        + "1144:XamShowNuiPartyUI;1145:XamShowNuiFriendRequestUI;1146:XamShowNuiSigninUI;"
        + "1147:XamShowNuiControllerRequiredUI;1148:XamShowNuiGamesUI;1149:XamShowNuiHardwareRequiredUI;"
        + "1150:XamCacheStoreFileByString;1151:XamCacheFetchFileByString;1152:XamCacheDeleteFileByString;"
        + "1153:XamGetCachedTitleNameEx;1154:XamXlfsInitializeUploadQueue;1155:XamXlfsUninitializeUploadQueue;"
        + "1156:XamXlfsMountUploadQueueInstance;1157:XamXlfsUnmountUploadQueueInstance;"
        + "1158:XamVoiceRecordUserPrivileges;1159:XamXlfsInitializeUploadQueueWithTestHooks;"
        + "1160:XamXlfsNotifyContentDeletion;1161:XMemAlloc;1162:XMemFree;1163:XMemSize;"
        + "1164:XamVoiceSetMicArrayIdleUsers;1165:XamVoiceMuteMicArray;1166:XamVoiceGetMicArrayUnderrunStatus;"
        + "1167:XuiSceneEnableTransitionDependency;1168:XamVoiceGetMicArrayAudioEx;1169:XamVoiceDisableMicArray;"
        + "1170:XamUserGetDeviceId;1171:XamUpdateEtxLogUpdateTaskStart;1172:XamUpdateEtxLogUpdateTaskSuccess;"
        + "1173:XamUpdateEtxLogUpdateTaskFailure;1174:XamEtxFlushLogs;1175:XamVoiceIsActiveProcess;"
        + "1176:XamInactivityGetInactivityInterruptTime;1177:XamInactivitySetInactivityInterruptTime;"
        + "1178:XamInactivityGetLastActivityTime;1179:XamInactivitySetDetectionTaskPeriod;"
        + "1180:XamInactivityEnablePowerDown;1181:XamUpdateGetChainMarker;1182:XGetVideoCapabilities;"
        + "1183:XMsgProcessRequest;1184:XGetDisplaySize;1185:XamInputNonControllerGetRaw;"
        + "1186:XamInputNonControllerSetRaw;1187:XamVoiceSetMicArrayBeamAngle;1188:XamUserGetAge;"
        + "1189:XamUserGetAgeGroup;1190:XamVoiceGetMicArrayFilenameDesc;1191:XamLoaderGetState;"
        + "1192:XamTaskQueryProperty;1193:XamGetLocale;1194:XamQueryTimeZoneInformation;"
        + "1195:XamSetTimeZoneInformation;1196:XamLaunchURI;1199:XamShowNuiMessagesUI;1200:XMPRegisterCodec;"
        + "1201:XamNavigateBack;1202:XamPushBackURI;1203:XamUserOverrideDeviceBindings;"
        + "1204:XamUserOverrideBindingCallbacks;1205:XamUserOverrideUserInfo;"
        + "1206:XamUserContentRestrictionGetFlags;1207:XamUserContentRestrictionGetRating;"
        + "1208:XamUserContentRestrictionCheckAccess;1209:XamShowFitnessBodyProfileUI;"
        + "1210:XamFitnessAddBodyProfileRecord;1211:XamFamilyGetMembers;1212:XampXAuthStartup;"
        + "1213:XampXAuthShutdown;1214:XamGetToken;1215:XamFreeToken;1216:XamGetAppliesTo;"
        + "1217:XamFitnessClearBodyProfileRecords;1218:XamFitnessGetCurrentBodyProfileRecord;"
        + "1219:XamFitnessGetAllBodyProfileRecords;1220:XamFitnessGetAllTitleSummaries;"
        + "1221:XamFitnessGetOverallSummary;1222:XamFitnessAddFitnessEvent;1223:XamLrcGetInput;"
        + "1224:XamLrcGetInputWithSeek;1225:XamLrcSetMediaState;1226:XamPixSetDirtyCounters;"
        + "1227:XamFitnessCreateFitnessEventEnumerator;1228:XamFitnessInitialize;1229:XamRequestToken;"
        + "1230:XamResolveURI;1231:XamContentGetOnlineCreator;1232:XamShowBrandedKeyboardUI;"
        + "1233:XamBackgroundDownloadNetworkStorageEnable;1234:XamBackgroundDownloadNetworkStorageIsEnabled;"
        + "1235:XamShowNuiJoinSessionInProgressUI;1236:XamBase64Decode;1237:XamCertDecode;"
        + "1238:XamCertDecodeRsaPublicKey;1239:XamCertValidateStruct;1240:XamFitnessConvertByteMetToFloatMet;"
        + "1241:XamXgiBlobTrackerSetMockInfo;1242:XamFitnessMsgTimeToSystemTime;"
        + "1243:XamFitnessSystemTimeToMsgTime;1244:XamShowFitnessWarnAboutPrivacyUI;"
        + "1245:XamShowFitnessWarnAboutTimeUI;1246:XamFitnessUnInitialize;"
        + "1247:XamBackgroundDownloadNetworkStorageOnContentChange;"
        + "1248:XamLiveBaseConfigureInMemoryMockResponse;1249:InjectConnectionServerNotification;"
        + "1250:XamFitnessConvertFloatMetToByteMet;1251:XamGetGamerTileKeyFromGamertag;"
        + "1252:XamBackgroundDownloadNetworkStorageRegisterChangeCallback;"
        + "1253:XamFindOrCreateInternalPassportAccount;1254:XOnlinepFriendsRequest;"
        + "1255:XOnlinepFriendsAcceptRequest;1256:XOnlinepFriendsRejectRequest;1257:XOnlinepFriendsRemove;"
        + "1258:XFriendsCreateEnumerator;1259:XamBackgroundDownloadNetworkStorageIsRunning;"
        + "1260:XamCertGetSerialNumber;1261:XamShowOptionsUI;1262:XampXAuthGetTitleBuffer;"
        + "1263:XamGetSTSTokenCache;1264:XamUserGetOnlineXUIDFromOfflineXUID;1265:XamIsUserUsingMetricSystem;"
        + "1266:XamShowNuiVideoRichPresenceUI;1267:XamAppAllocateInterappWorkspaceEx;1268:XampKioskSetTestMock;"
        + "1269:XamNetworkStatusGetInformation;1270:XamNetworkStatusAddAddress;1271:XamUserReadUserPreference;"
        + "1272:XamUserWriteUserPreference;1273:XamShowFitnessClearUI;1274:XamFitnessClearAll;"
        + "1275:XamFitnessGetPrivacySettings;1276:XamWaitForNSAL;1277:XamMarkInternalAccountTrustedOnConsole;"
        + "1278:XamBackgroundDownloadNetworkStorageGetProgress;1279:XamCopyFile;1280:XamMoveFile;"
        + "1281:XamDeleteFile;1282:XamUserOverrideGlobalState;1283:XamGetAdaptersCollection;"
        + "1284:XampKioskIsSimulationMode;1285:XamIsUIThread;1286:XamInputSendXenonButtonPress;"
        + "1287:XamDebugGetURISchemeCount;1288:XamDebugGetURISchemeInfo;1289:XamGetOnlineCountryFromLocale;"
        + "1290:XTestOnlineIsConnectedToLive;1291:XamGetConsoleFriendlyName;1292:XamSetConsoleFriendlyName;"
        + "1293:XamGetCountry;1294:XamPackageManagerGetFilePathW;1295:XamGetCurrentDemand;"
        + "1296:XamCompleteDemand;1297:XamDemand;1298:XamFormatSystemDateString;1299:XamDebugGetBackURI;"
        + "1300:XamIsCurrentTitleIptv;1301:XamIsIptvEnabled;1302:XamIsDvrRecording;1303:XamIptvUninstall;"
        + "1304:XamGetDvrStorage;1305:XamSetDvrStorage;1306:XamIptvGetServiceName;"
        + "1307:XamNuiHudGetEngagedEnrollmentIndex;1308:XamProfileSetCachedWindowsLiveEmail;"
        + "1309:XamProfileGetCachedWindowsLiveEmail;1310:XamUserResetSubscriptionType;1311:XamLrcSetTitlePort;"
        + "1312:XamLrcVerifyClientId;1313:XamLrcEncryptDecryptTitleMessage;1314:XamFitnessGetSyncStatus;"
        + "1315:XamFitnessInitializeForOneUser;1316:XamFitnessGetSuggestedPrivacySettings;"
        + "1317:XampFitnessLetFireAndForgetsCatchUpInternal;1318:XamInputGetFailedConnectionOrBind;"
        + "1319:XuiSceneIsInTransition;1320:XamIsOnPrivateNetwork;1321:XamInputSetMinMaxAuthDelay;"
        + "1322:XamInputNonControllerGetRawEx;1323:XamInputNonControllerSetRawEx;"
        + "1324:XamMarketplaceAcquireFreeContent;1325:XamGetClosedCaptioningState;"
        + "1326:XamGetClosedCaptioningSettings;1327:XamSetClosedCaptioningState;1328:XamLoaderGetLogonTitle;"
        + "1329:XamBeginDemand;1330:XamGetErrorStringFromWebService;1331:XamGetModernPresenceWorkspaceSize;"
        + "1332:XamGetModernPresence;1333:XamGetSingleModernPresence;1334:XamGetModernPresenceImageUrl;"
        + "1335:XGetSSLCertBypassEnabled;1336:XamIsNetworkCaptivePortal;1337:XamShowAndWaitForMessageBoxEx;"
        + "1339:XamGetCurrencyFormat;1340:XamFormatCurrency;1341:XamReportTLSConnect;"
        + "1342:XamGetXSTSTokenExpiryPeriodMS;1343:XamGetUserBalance;1344:XamIsGuideDisabled;"
        + "1345:XampCallXAccountTransitionStoredValuePointsToCurrency;"
        + "1346:XampSetMockCallXAccountTransitionStoredValuePointsToCurrency;1347:XamShowCsvTransitionUI;"
        + "1348:XamAskUserForCSVDrainagePermission;1349:XamIsCSVDrainageSupported;1388:XamGetTLSConfig;"
        + "1399:XamGetServiceEndpoint;1400:XamReminderGetItems;1401:XamReminderClearItems;"
        + "1402:XamReminderItemAdd;1403:XamReminderItemRemove;1404:XamReminderGetNextItem;"
        + "1405:XamReminderGetModifiedTime;1406:XamReminderClearCache;1407:XamLrcKeyboardGetInput;"
        + "1408:XamLrcKeyboardGetRequiredBufferSize;1409:XamLrcKeyboardRegister;1410:XamLrcKeyboardUnregister;"
        + "1411:XamLrcKeyboardUpdateText;1412:XamValidateCountry;1413:XamGetOnlineCountryString;"
        + "1414:XamGetCountryString;1415:XamGetLanguageString;1416:XamGetLanguageLocaleString;"
        + "1417:XamGetOnlineLanguageAndCountryString;1418:XamGetLanguageLocaleFallbackString;"
        + "1419:XamGetOnlineLanguageAndCountry;1420:XamGetLanguageTypeface;1421:XamGetLanguageTypefacePatch;"
        + "1422:XamGetLocaleString;1423:XamGetLocaleFromOnlineCountry;1424:XamOfflineTimerSetData;"
        + "1425:XamOfflineTimerResume;1426:XamOfflineTimerSuspend;1427:XamOfflineTimerIsRunning;"
        + "1428:XamOfflineTimerIsEnabled;1429:XamOfflineTimerGetTimeRemaining;"
        + "1430:XamOfflineTimerGetContractData;1431:XamOfflineTimerInitialize;1432:XamOfflineTimerGetData;"
        + "1433:XamPlayToRegister;1434:XamPlayToReportPlaybackState;1435:XamPlayToUnregister;1436:XamShowTFAUI;"
        + "1437:OnReconnect;1438:XamGetOnlineCountryFeatures;1439:XamLogLocalizationEtx;"
        + "1440:XampXAuthIsLocalSocketAllowed;1441:XamPlayToGetRequest;1442:XamPlayToCancelGetRequest;"
        + "1443:XamPlayToCompleteRequest;1444:XamFitnessGetTitleSummaries;1445:XamFitnessGetTitleSummary;"
        + "1446:XamOfflineTimerShutdown;1447:XamFitnessContainsFitnessData;"
        + "1448:XamGetLanguageFromOnlineLanguage;1449:XamGetOnlineLanguageString;"
        + "1450:XamGetCountryFromOnlineCountry;1495:XamGetLocaleEx;1496:XamOfflineTimerForceQuery;"
        + "1497:XamShowCreateProfileUIEx;1498:XTLGetLanguageV2;1499:XTLGetLocaleV1;1500:XamAvatarInitialize;"
        + "1501:XamAvatarShutdown;1502:XamAvatarGetManifestLocalUser;1503:XamAvatarGetManifestsByXuid;"
        + "1504:XamAvatarGetAssetsResultSize;1505:XamAvatarGetAssets;1506:XamAvatarGenerateMipMaps;"
        + "1507:XamAvatarSetCustomAsset;1508:XamAvatarSetManifest;1509:EnumerateMediaObjects;"
        + "1510:EnumerateMediaObjects_;1511:XamAvatarLoadAnimation;1512:XamAvatarBeginEnumAssets;"
        + "1513:XamAvatarEndEnumAssets;1514:XamAvatarEnumAssets;1515:XamAvatarGetMetadataRandom;"
        + "1516:EnumerateMediaObjects_0;1517:EnumerateMediaObjects_1;"
        + "1518:XamAvatarGetMetadataSignedOutProfileCount;1519:XamAvatarGetMetadataSignedOutProfile;"
        + "1520:EnumerateMediaObjects_2;1521:XamAvatarManifestGetBodyType;1522:XamAvatarGetInstrumentation;"
        + "1523:XamAvatarGetAssetIcon;1524:XamAvatarWearNow;1525:XamAvatarGetAssetBinary;"
        + "1526:XamAvatarReinstallAwardedAsset;1527:XamAvatarGetInstalledAssetPackageDescription;"
        + "1528:XamAvatarSetMocks;1529:XamLrcKeyboardValidateTextChange;1530:XamLrcKeyboardApplyTextChange;"
        + "1531:XamLrcLogSessionSummary;1532:XamLrcLogError;1550:XamContentMountInstalledGame;"
        + "1551:XamContentIsGameInstalledToHDD;1552:XamContentQueryLicenseInternal;"
        + "1553:XamContentGetDeviceVolumePath;1554:XamContentDeviceCheckUpdates;"
        + "1555:XamContentGetHeaderInternal;1556:XamNetworkStorageGetNetworkDevice;"
        + "1557:XamNetworkStorageDeviceHasCacheFile;1558:XamNetworkStorageCreateCacheOnDevice;"
        + "1559:XamNetworkStorageDeleteCacheOnDevice;1560:XamNetworkStorageGetStatus;"
        + "1561:XamNetworkStorageIsSupportedContentType;1562:XamNetworkStorageSetTestMock;"
        + "1563:XamNetworkStorageGetLastSyncTime;1564:XamShowNetworkStorageSyncUI;"
        + "1565:XamUserIsLogonPreviewModeEnabled;1566:XamUserLockLogonPreviewMode;"
        + "1567:XamUserUnlockLogonPreviewMode;1568:XamNetworkStorageIsUserInSync;"
        + "1569:XamNetworkStorageSetUserInSync;1570:XamNetworkStorageOnSigninChanged;"
        + "1571:XamNetworkStorageSignInTestMock;1572:XamShowFofUI;1573:CompareFileTime;1574:SetFileTime;"
        + "1575:XamNetworkStorageGetTitleProperties;1576:XamNetworkStorageLockFile;"
        + "1577:XamNetworkStorageUserHasPrivilege;1578:XamNetworkStorageIsTitleExempt;"
        + "1579:XamContentExistsOnDeviceInternal;1580:XamNetworkStorageGetBackingDevice;"
        + "1581:XamNetworkStorageIsEnabledInLiveHive;1582:XamNetworkStorageIsCheckingSyncStates;"
        + "1583:XamNetworkStorageUserNeedsToSync;1584:XamNetworkStorageGetUserNetworkSyncTime;"
        + "1585:XamNetworkStorageGetUserProperties;1586:XamNetworkStorageAppLauncherLaunchIfRunning;"
        + "1587:XamNetworkStorageSetTitleProperties;1588:XamNetworkStorageGetUserLastError;"
        + "1589:XamNetworkStorageCheckOutTitle;1590:XamNetworkStorageShouldHideFromTitle;"
        + "1591:XamNetworkStorageOnUserSyncChange;1592:XamNetworkStorageHasUserEnabledStorage;"
        + "1593:XamContentGetLocalizedDeviceData;1600:XamPackageManagerFindPackageContainingIndexedXEX;"
        + "1601:XamPackageManagerReinitialize;1602:XamPackageManagerGetAuthoritativeManifestVersion;"
        + "1603:XamGetCurrentSystemOnlineManifestRevision;1604:XamPackageManagerDeleteExtendedPartition;"
        + "1605:XamPackageManagerHasExtendedPartition;1606:XamPackageManagerGetExperienceMode;"
        + "1607:XamPackageManagerGetFeatureRequiresUpdateStrings;1608:XamPackageManagerGetFileSize;"
        + "1609:XampDemandUpdateGetAttributes;1610:XampDemandUpdateGetExtendedAttributes;"
        + "1611:XampDemandUpdateGetInstance;1612:XampDemandUpdateSetRefreshTestFlags;"
        + "1613:XampDemandUpdateIsRefreshTestFlagSet;1614:XampDemandUpdateGetManifestLocalPath;"
        + "1615:XampDemandUpdateRefreshManifest;1616:XdfInitialize;1617:XdfShutdown;"
        + "1618:XdfGetExpectedDownloadSize;1619:XdfGetItem;1620:XdfCacheItem;1621:XdfLoadXexFromCache;"
        + "1622:XdfLoadXex;1623:XdfCancelRequest;1624:XdfResumeDelayedItem;1625:XdfLaunchNewImageFromCache;"
        + "1626:XampDemandUpdateRefreshManifestDuringLogon;1627:XampDemandUpdateCheckOnlineManifestChanged;"
        + "1628:XampDemandUpdateRunCacheCleaner;1669:XamUpdateGetTitleUpdateSizeThreshold;"
        + "1670:XamXStudioRequest;1671:XamNotifyDelayUIInternal;1700:XamShowAvatarMiniCreatorUI;"
        + "1701:XamShowGoldUpgradeUI;1702:XamResumeUpdaterUI;1703:XamShowDirectAcquireUI;"
        + "1704:XamShowPaymentOptionsUI;1705:XamShowMultiplayerUpgradeUI;1800:XamGetLiveHiveValueA;"
        + "1801:XamGetLiveHiveValueW;1802:XamGetLiveHiveValueDuringLogonAttemptA;"
        + "1803:XamSetUserPresetWindowsLiveCreds;1804:XamQueryLiveHiveA;1805:XamQueryLiveHiveW;"
        + "1806:XamGetLiveHiveValueDuringLogonAttemptExA;1807:XamGetUserPresetWindowsLiveCreds;"
        + "1808:XamGetUserNeedTFA;1809:XamSetUserNeedTFA;1810:XamGetUserInMemoryWindowsLiveCreds;"
        + "1900:XamDownloadMarketplaceStoresList;1901:XamGetStoreFront;1902:XamSetStagingMode;"
        + "1903:XamGetStagingMode;1904:XamAppGetSessionId;1905:XamAccountRecoveryRecoverAllProfileData;"
        + "1906:XamAccountRecoveryGetProgress;2000:XamDoesOmniNeedConfiguration;"
        + "2001:XamFirstRunExperienceShouldRun;2002:GetProcessHeap;2003:UnhandledExceptionFilter;"
        + "2004:SetUnhandledExceptionFilter;2005:XamIsOptionalMediaUpdateInstalled;"
        + "2006:XamShowOptionalMediaUpdateRequiredUI;2007:XamShowOptionalMediaUpdateRequiredUIEx;"
        + "2008:XamShowFirstRunWelcomeUI;2009:XamTaskCreateQueueEx;2010:XamSetDashBackstackData;"
        + "2011:XamLaunchAvatarEditor;2012:XamGetDashBackstackData;2013:XamGetDashBackstackNodesCount;"
        + "2014:XamSetLastActiveUserData;2015:XamGetLastActiveUserData;2016:XamSetActiveDashAppInfo;"
        + "2017:XamGetActiveDashAppInfo;2018:XamLoaderRegisterLaunchRequestCallback;2019:XamLoadExtraAVCodecs2;"
        + "2020:XamUnloadExtraAVCodecs2;2050:XamUserCreateAvatarAssetEnumerator;2051:XamInitializeGameTileCache;"
        + "2052:XamDestroyGameTileCache;2053:XamReadGameTileImage;2054:XamShouldThrottleAccountInfoCall;"
        + "2055:XuiClassDerivesFrom;2056:XuiFreeVisuals;2057:XuiGetBaseClass;2058:XuiLoadVisualFromBinary;"
        + "2059:XuiResourceGetBuffer;2060:XuiResourceGetTotalSize;2061:XuiElementGetUserData;"
        + "2062:XuiElementSetUserData;2063:XuiTabSceneGetCount;2064:XuiSliderGetStep;2065:XuiSliderSetStep;"
        + "2066:XuiProgressBarGetRange;2067:XuiElementSetHittable;2068:XuiElementPlayNamedFrames;"
        + "2069:XuiElementGetPivot;2070:XuiElementGetPrev;2071:XuiElementGetScale;2072:XuiElementSetPivot;"
        + "2073:XuiElementSetRotation;2074:XuiElementSetScale;2075:XuiControlWantsUnfocusedInput;"
        + "2076:XuiResourceOpenNoLoc;2077:XuiResourceReleasePackage;2078:XuiResourceGetPackageEntryInfo;"
        + "2079:XuiResourceGetPackageEntryCount;2080:XuiResourceOpenPackage;2081:XamCodeCoverageFileOpen;"
        + "2082:XamCodeCoverageFileClose;2083:XamCodeCoverageFileLseek;2084:XamCodeCoverageFileRead;"
        + "2085:XamCodeCoverageFileWrite;2086:Refresh_1;2087:XampHeapGetInfo;2088:XampHeapGetCount;"
        + "2089:XamShowPamUI;2090:XuiElementLayoutTree;2091:XamRegisterScreenSaverCallback;"
        + "2092:XUIElementPropVal_SetInt;2093:XUIElementPropVal_SetFloat;2094:XuiObjectGetPropertyDef;"
        + "2095:XuiRenderGetDevice;2096:XuiRenderRestoreState;2097:XuiElementGetFullXForm;"
        + "2098:XuiRenderGetViewTransform;2099:XuiRenderGetColorSpace;2100:XamPngEncode;2101:XamPngDecode;"
        + "2102:XamPngEncodeEx;2103:XuiTextElementMeasureText;2104:XamLoaderShouldConfirmReboot;"
        + "2105:XamLoaderRebootToDash;2106:XamNuiHudGetEngagedTrackingID;2107:XamLoaderLaunchTitleForReason;"
        + "2108:XamNuiHudSetEngagedTrackingID;2109:XuiBrushGetTexture;2110:XamSetupTexture;"
        + "2111:XuiElementGetDescendantById;2112:XamLoaderIsKinectUIPreferredForLogonTitle;"
        + "2113:XamSetupCameraPreviewStuff;2114:XamReleaseCameraPreviewStuff;2115:XamRenderCameraPreviewStuff;"
        + "2120:XamAccountRecoveryGetSetTitleSyncTime;2121:XamReadBiometricData;2122:XamWriteBiometricData;"
        + "2123:XamD3DResourceDescriptorCreate;2124:XamD3DResourceDescriptorAddRef;"
        + "2125:XamD3DResourceDescriptorRelease;2126:XamD3DResourceAddRef;2127:XamD3DResourceSet;"
        + "2128:XamD3DResourceIsBusy;2129:XamD3DResourceRelease;2130:ControlPackGetCursorPosition;"
        + "2131:ControlPackShouldShowCursor;2136:XamFlushAgraTemperatureReport;"
        + "2137:XamNatalDeviceAudioCalibrate;2138:XamNuiIdentityGetEnrollmentInfo;2139:XamNuiIdentityUnenroll;"
        + "2140:XamNuiIdentityGetColorTexture;2141:XamReportKinectSettingsChangedEvent;2142:XamNuiEnableChatMic;"
        + "2143:XamNuiIsChatMicEnabled;2144:XamNuiGetDepthCalibration;2145:XamNuiStoreDepthCalibration;"
        + "2146:XamUserNuiIsBiometricEnabled;2147:XamUserNuiEnableBiometric;2148:XamNuiCameraSetFlags;"
        + "2149:XamNuiCameraRememberFloor;2150:XamUserNuiGetUserIndexForBind;"
        + "2151:XamUserNuiGetUserIndexForSignin;2152:XamUserNuiBind;2153:XamUserNuiGetUserIndex;"
        + "2154:XamUserNuiGetEnrollmentIndex;2155:XamUserNuiUnbind;2156:XamNuiIdentityGetQualityFlagsMessage;"
        + "2157:XamNuiCameraTiltSetCallback;2158:XamNuiHudIsEnabled;2159:XamNuiCameraGetTiltControllerType;"
        + "2160:XamNuiCameraTiltGetStatus;2161:XamNuiIdentityGetQualityFlags;2162:XamNuiIdentityEnrollForSignIn;"
        + "2163:XamNuiIdentityGetSessionId;2164:XamNuiIdentityIdentifyWithBiometric;"
        + "2165:ControlPackGetHandleManager;2166:XamEnableNuiAutomation;2167:XamNuiGetSystemGestureControl;"
        + "2168:XamGetPasscodeKeyFromVirtualKey;2169:XamEnableNatalPlayback;2170:XamIsNuiAutomationEnabled;"
        + "2171:XamIsNatalPlaybackEnabled;2172:XamNuiHudInterpretFrame;2173:XamNuiHudEnableInputFilter;"
        + "2174:ControlpackNuiCursorSetTrackingId;2175:XamNuiHudGetInitializeFlags;"
        + "2176:XamNuiCameraElevationSetAngle;2177:XamNuiCameraElevationGetAngle;"
        + "2178:XamNuiCameraElevationAutoTilt;2179:XamNuiCameraElevationStopMovement;"
        + "2180:XamNuiCameraElevationSetCallback;2181:XamNuiGetDeviceStatus;"
        + "2182:XamNuiNatalCameraUpdateStarting;2183:XamNuiNatalCameraUpdateComplete;2184:XamNuiHudGetVersions;"
        + "2185:XamGetHUDElementByPath;2186:XamGetHUDElementByAutoId;2187:XuiElementGetScreenPositionCenter;"
        + "2188:XamNuiCameraElevationReverseAutoTilt;2189:ControlPackSimpleCursorGetRayFromScreenPosition;"
        + "2190:ControlPackSideNavControlGetNuiHandle;2191:XamFindHUDElementByXuiId;2192:XamNuiIsDeviceReady;"
        + "2193:XamNuiSetForceDeviceOff;2194:XamNuiPlayerEngagementUpdate;"
        + "2195:XamNuiSkeletonGetBestSkeletonIndex;2196:XamNuiSkeletonScoreUpdate;"
        + "2197:XamNuiCameraTiltReportStatus;2198:XamNuiCameraAdjustTilt;2199:XamNuiIdentityAbort;"
        + "2200:D3DDevice_CreateVertexShader;2201:D3DDevice_CreatePixelShader;2202:D3DDevice_CreateTexture;"
        + "2203:D3DDevice_CreateVertexBuffer;2204:D3DDevice_CreateIndexBuffer;"
        + "2205:D3DDevice_CreateVertexDeclaration;2206:D3DVertexBuffer_Unlock;2207:D3DVertexBuffer_Lock;"
        + "2208:D3DIndexBuffer_Unlock;2209:D3DIndexBuffer_Lock;2210:D3DTexture_UnlockRect;"
        + "2211:D3DTexture_LockRect;2212:D3DDevice_Clear;2213:D3DDevice_SetViewport;2214:D3DDevice_GetViewport;"
        + "2215:D3DVertexShader_Release;2216:D3DPixelShader_Release;2217:D3DVertexDeclaration_Release;"
        + "2218:D3DResource_Release;2219:D3DDevice_Release;2220:D3DDevice_SetVertexShader;"
        + "2221:D3DDevice_SetPixelShader;2222:D3DDevice_SetTexture;2223:D3DDevice_SetVertexDeclaration;"
        + "2224:D3DDevice_SetIndices;2225:D3DDevice_SetStreamSource;2226:D3DDevice_DrawVertices;"
        + "2227:D3DDevice_DrawVerticesUP;2228:D3DDevice_DrawIndexedVertices;"
        + "2229:D3DDevice_DrawIndexedVerticesUP;2230:D3DDevice_SetVertexShaderConstantF_ParameterCheck;"
        + "2231:D3DDevice_SetPixelShaderConstantF_ParameterCheck;2232:D3DDevice_SetSamplerState_ParameterCheck;"
        + "2233:D3DDevice_SetRenderState_ParameterCheck;2234:D3DDevice_GetRenderState_ParameterCheck;"
        + "2235:D3DDevice_SetVertexShaderConstantFN;2236:D3DDevice_SetPixelShaderConstantFN;"
        + "2237:D3DDevice_GetRenderState_ZEnable;2238:D3DDevice_GetRenderState_CullMode;"
        + "2239:D3DDevice_GetRenderState_AlphaBlendEnable;2240:D3DDevice_GetRenderState_SrcBlendAlpha;"
        + "2241:D3DDevice_GetRenderState_DestBlendAlpha;2242:D3DDevice_GetRenderState_BlendOp;"
        + "2243:D3DDevice_GetRenderState_ViewportEnable;2244:D3DDevice_SetRenderState_ZEnable;"
        + "2245:D3DDevice_SetRenderState_CullMode;2246:D3DDevice_SetRenderState_AlphaBlendEnable;"
        + "2247:D3DDevice_SetRenderState_SrcBlendAlpha;2248:D3DDevice_SetRenderState_DestBlendAlpha;"
        + "2249:D3DDevice_SetRenderState_BlendOp;2250:D3DDevice_SetRenderState_ViewportEnable;"
        + "2251:D3DDevice_SetSamplerState_MagFilter;2252:D3DDevice_SetSamplerState_MinFilter;"
        + "2253:D3DDevice_SetSamplerState_AddressU;2254:D3DDevice_SetSamplerState_AddressV;"
        + "2255:XGSetTextureHeader;2256:XGGetTextureDesc;2257:XGOffsetResourceAddress;2258:D3DResource_AddRef;"
        + "2259:D3DVertexShader_AddRef;2260:D3DPixelShader_AddRef;2261:D3DVertexDeclaration_AddRef;"
        + "2262:XGSetTextureHeaderEx;2263:D3DDevice_GetRenderTarget;2264:D3DDevice_SetRenderTarget;"
        + "2265:D3DDevice_GetDepthStencilSurface;2266:D3DDevice_SetDepthStencilSurface;2267:D3DDevice_Resolve;"
        + "2268:D3DDevice_SetPixelShaderConstantB;2269:XamNuiGetDeviceSerialNumber;"
        + "2270:XamNuiGetLoadedDepthCalibration;2271:XamNuiGetTrueColorInfo;2272:XamNuiGetCameraIntrinsics;"
        + "2273:XamNuiGetFanRate;2274:XamNuiGetSupportString;2275:XamKinectGetHardwareType;"
        + "2300:XamXtwManagerGetVariableCount;2301:XamXtwManagerGetId;2302:XamXtwManagerGetValue;"
        + "2303:XamXtwManagerSetValue;2304:XamXtwManagerIncrement;2305:XamXtwManagerDecrement;"
        + "2306:XamXtwManagerResetValue;2307:XamXtwManagerResetAll;2308:XamXtwManagerGetDataFilePath;"
        + "2309:XamXtwManagerDeleteDataFile;2310:XamXtwManagerSave;2311:XamXtwManagerLoad;"
        + "2312:XamGetXTweakManager;2491:XamMediaVerificationCreate;2492:XamMediaVerificationClose;"
        + "2493:XamMediaVerificationVerify;2494:XamMediaVerificationFailedBlocks;"
        + "2495:XamMediaVerificationInject;2496:XamShowBadDiscErrorUI;2500:XamBackgroundDownloadSetMode;"
        + "2501:XamBackgroundDownloadIsEnabled;2502:XamBackgroundDownloadGetActiveItem;"
        + "2503:XamBackgroundDownloadGetItems;2504:XamBackgroundDownloadClearItems;"
        + "2505:XamBackgroundDownloadItemAdd;2506:XamBackgroundDownloadItemRemove;"
        + "2507:XamBackgroundDownloadItemMakeFirst;2508:XamBackgroundDownloadSetForegroundPriority;"
        + "2509:XamBackgroundDownloadGetForegroundPriority;2510:XamBackgroundDownloadItemToContentData;"
        + "2511:XamBackgroundDownloadItemGetStatus;2512:XamBackgroundDownloadHistoryGetItem;"
        + "2513:XamBackgroundDownloadItemGetHistoryStatus;2514:XamBackgroundDownloadItemSetHistoryStatus;"
        + "2515:XamBackgroundDownloadItemGetStatusAsync;2516:XamBackgroundDownloadItemGetStatusEx;"
        + "2517:XamBackgroundDownloadItemGetHistoryStatusEx;2518:XamBackgroundDownloadBindItems;"
        + "2519:XamBackgroundDownloadSetPollingActive;2520:XamBackgroundDownloadGetPollingActive;"
        + "2521:XamBackgroundDownloadGetMode;2522:XamBackgroundDownloadGetUnexpectedChangeCount;"
        + "2523:XamBackgroundDownloadIsItemForThisConsole;2524:XamBackgroundDownloadSelectDevice;"
        + "2525:XamBackgroundDownloadItemModify;2526:XamBackgroundDownloadCacheLegacyMappingInfo;"
        + "2527:XamBackgroundDownloadGetLegacyMappingInfo;2528:XamBackgroundDownloadGetLegacyId;"
        + "2529:XamBackgroundDownloadDoFail;2530:XamDownloadSingleItem;2531:XamDownloadInSingleItemMode;"
        + "2600:XamSwapDisc;2601:XamSwapDiscPatchAddress;2602:XamSwapCancel;2603:XamContentSetAttributes;"
        + "2610:XamRamDriveCreate;2611:XamRamDriveDestroy;2650:XamPlayTimerGetData;2651:XamPlayTimerSetData;"
        + "2652:XamPlayTimerResume;2653:XamPlayTimerSuspend;2654:XamPlayTimerIsRunning;"
        + "2655:XamPlayTimerIsEnabled;2656:XamPlayTimerGetNextResetDate;2657:XamPlayTimerFormatDurationString;"
        + "2658:XamPlayTimerGetTimeRemaining;2659:XamPlayTimerUpdateTimeRemaining;"
        + "2660:XamPlayTimerForceNotification;2661:XamPlayTimerRefreshResetDate;"
        + "2662:XuiResourceOpenAndVerifyNoLoc;2670:UpnpAVServerSearchInitialize;2671:UpnpAVServerSearchDestroy;"
        + "2672:UpnpAVServerSearchStart;2673:Destroy;2674:UpnpAVServerSearchDoWork;"
        + "2675:UpnpAVServerSearchGetNextServer;2700:XCustomBroadcastGamercardEvent;"
        + "2701:XamCustomGetCurrentActions;2720:XamInstrumentationLogEvent;2721:XamRegisterSMCNotification;"
        + "2728:XamIsScreenSaverActive;2730:XamInstrumentationLogEventEx;2731:XamInstrumentationGetSourceConfig;"
        + "2732:XamInstrumentationDebugConfig;2780:CurlCreateCacheEntry;2781:CurlOpenCacheEntry;"
        + "2782:CurlSetCacheEntryExpireTime;2783:CurlReadCacheEntryHeaders;2784:CurlReadCacheEntryContent;"
        + "2785:CurlWriteCacheEntryContent;2786:CurlCloseCacheEntry;2787:CurlEnumerateCacheEntry;"
        + "2789:CurlWipeBackingFiles;2791:CurlOpenTitleBackingFile;2794:XamUserIsPartialProfile;"
        + "2795:XamLocateTitle;2796:XamProfileGetLocalTitleCount;2797:XamContentRemoveCacheDevice;"
        + "2798:XamContentAddCacheDevice;2800:XamSetSecurityViolationDetected;"
        + "2801:XamIsSecurityViolationDetected;2802:XamIsAnySecurityViolationDetected;"
        + "2803:XamGetSecurityViolationsDetected;2804:XamActivateCounterMeasure;"
        + "2805:XamDeactivateCounterMeasure;2806:XamIsCounterMeasureActivated;2807:XamGetActiveCounterMeasures;"
        + "2808:XamPmdIdentify;2809:XamPmdSendCommand;2810:XamPmdReadReport;2812:XamPartyCreate;"
        + "2813:XamPartyLeave;2814:XamPartySendInviteDeprecated;2815:XamPartyGetUserList;"
        + "2816:XamPartySendGameInvites;2817:XamPartyJoin;2818:XamPartyKickUser;2819:XamPartyAddLocalUsers;"
        + "2820:XamConvertEmoticons;2821:XamGetLocaleTimeFormat;2822:XamPartyRemoveLocalUsers;"
        + "2823:XamPartyGetUserListInternal;2824:XamPartySetJoinable;2825:XamPartyGetJoinable;"
        + "2826:XamPartyGetInfo;2827:XamPartySetCustomData;2828:XamPartySetConnectivityGraph;"
        + "2829:XamPartyGetRoutingTable;2830:XamPartyAutomationInprocCall;2831:XamPartyGetState;"
        + "2832:XamPartyGetBandwidth;2833:XamPartyGetNetworkCounters;2834:XamShowQuickLaunchUI;"
        + "2835:XamPartyIsCoordinator;2836:XamPartyGetFormation;2837:XamPartySendInvite;"
        + "2838:XamPartySetTestDelay;2839:XamPartyOverrideNatType;2840:XamPartyGetAccessLevel;"
        + "2841:XamPartySetTestFlags;2842:XamIsSystemExperienceTitleId;2843:XamPartyJoinEx;"
        + "2844:XamPartyGetInfoEx;2848:XamIsCurrentTitleDatacenterClient;2850:XamTaskSetCancelSubTasks;"
        + "2851:XamTaskGetCompletionStatus;2852:XamTaskCancelWaitAndCloseWaitTask;2855:XamDataCenterLog;"
        + "2856:XamDataCenterGetDhcpOptionResponseHostnameAndPort;2857:XamDataCenterLogEvent;"
        + "2858:XamDataCenterShowForceSignInMessage;2860:XamWebInstrumentationCreateReport;"
        + "2861:XamWebInstrumentationSetUserVar;2862:XamWebInstrumentationSetUserVarNoEscape;"
        + "2863:XamWebInstrumentationGetURL;2864:XamWebInstrumentationSendReport;"
        + "2865:XamWebInstrumentationDestroyReport;2866:XamWebInstrumentationCreateSampledReport;"
        + "2867:XampSetSamplingRandomValue;2868:XampWebInstrumentationSetProfileCounts;"
        + "2869:XamWebInstrumentationGetURLEx;2870:XampSetOmnitureCallbackFunction;2871:XamShowQuickChatUIp;"
        + "2872:XamShowSocialPostUI;2873:XamShowBeaconsUI;2874:XamShowMarketplacePurchaseOrderUI;"
        + "2875:XamShowMarketplaceGetOrderReceipts;2876:XamShowGenericOnlineAppUI;"
        + "2877:XamUserAllowedToPostToSocialNetwork;2878:XamShowMarketplacePurchaseOrderUIEx;"
        + "2879:DebugXamShowMessageBoxUI_Wait;2883:XamSetCountry;2884:XamIsCurrentTitleDatacenterDash;"
        + "2885:XamLoaderRebootToServerDash;2886:XamIsDataCenterMode;2888:XamUserGetXUIDForTFA;"
        + "2890:XamVerifyXSignerSignature;")
    static func exportName(library: String, ordinal: UInt32) -> String {
        let lib = library.lowercased()
        if lib.hasPrefix("xboxkrnl") { return krnlNames[ordinal] ?? "" }
        if lib.hasPrefix("xam") { return xamNames[ordinal] ?? "" }
        return ""
    }
    /// Exports with a real implementation in the generated core.
    static let implementedNames: Set<String> = [
        "AniBlockOnAnimation",
        "AniSetLogo",
        "AniStartBootAnimation",
        "AniTerminateAnimation",
        "CancelWaitableTimer",
        "CloseHandle",
        "CompareFileTime",
        "ControlPackGetCursorPosition",
        "ControlPackGetHandleManager",
        "ControlPackShouldShowCursor",
        "ControlPackSideNavControlGetNuiHandle",
        "ControlPackSimpleCursorGetRayFromScreenPosition",
        "ControlpackNuiCursorSetTrackingId",
        "CopyFileA",
        "CreateDirectoryA",
        "CreateEventA",
        "CreateFileA",
        "CreateMutexA",
        "CreateThread",
        "CreateWaitableTimerA",
        "CurlCloseCacheEntry",
        "CurlCreateCacheEntry",
        "CurlEnumerateCacheEntry",
        "CurlOpenCacheEntry",
        "CurlOpenTitleBackingFile",
        "CurlReadCacheEntryContent",
        "CurlReadCacheEntryHeaders",
        "CurlSetCacheEntryExpireTime",
        "CurlWipeBackingFiles",
        "CurlWriteCacheEntryContent",
        "DbgLoadImageSymbols",
        "DbgUnLoadImageSymbols",
        "DebugBreak",
        "DebugXamShowMessageBoxUI_Wait",
        "DeleteFileA",
        "Destroy",
        "DetroitDeviceRequest",
        "DevAuthGetStatistics",
        "DevAuthShouldAlwaysEnforce",
        "DmPrintData",
        "DrvBindToUser",
        "DrvDeviceConfigChange",
        "DrvGetContentStorageNotification",
        "DrvSetAudioLatencyCallback",
        "DrvSetAutobind",
        "DrvSetContentStorageCallback",
        "DrvSetDeviceConfigChangeCallback",
        "DrvSetMicArrayStartCallback",
        "DrvSetSysReqCallback",
        "DrvSetUserBindingCallback",
        "DrvXenonButtonPressed",
        "DumpGetRawDumpInfo",
        "DumpRegisterDedicatedDataBlock",
        "DumpSetCollectionFacility",
        "DumpUpdateDumpSettings",
        "DumpWriteDump",
        "DumpXitThread",
        "DuplicateHandle",
        "EmaExecute",
        "EnumerateMediaObjects",
        "EnumerateMediaObjects_",
        "EnumerateMediaObjects_0",
        "EnumerateMediaObjects_1",
        "EnumerateMediaObjects_2",
        "EtxBufferRegister",
        "EtxBufferUnregister",
        "EtxConsumerDisableEventType",
        "EtxConsumerEnableEventType",
        "EtxConsumerFlushBuffers",
        "EtxConsumerProcessLogs",
        "EtxConsumerRegister",
        "EtxConsumerUnregister",
        "EtxProducerLog",
        "EtxProducerLogV",
        "EtxProducerLogXwpp",
        "EtxProducerLogXwppV",
        "EtxProducerRegister",
        "EtxProducerUnregister",
        "ExCancelAlarm",
        "ExDebugMonitorService",
        "ExExpansionCall",
        "ExExpansionInstall",
        "ExFreeDebugPool",
        "ExInitializeAlarm",
        "ExIsBetaFeatureEnabled",
        "ExReadModifyWriteXConfigSettingUlong",
        "ExRegisterXConfigNotification",
        "ExSetAlarm",
        "ExSetBetaFeaturesEnabled",
        "ExTryToAcquireReadWriteLockExclusive",
        "ExTryToAcquireReadWriteLockShared",
        "ExitThread",
        "FileTimeToLocalFileTime",
        "FileTimeToSystemTime",
        "FindFirstFileA",
        "FindNextFileA",
        "FlushFileBuffers",
        "FscGetCacheElementCount",
        "FscSetCacheElementCount",
        "GamerCardCleanup",
        "GamerCardRegisterControls",
        "GamerCardStartup",
        "GamerCardUnregisterControls",
        "GetCodecVersion",
        "GetCurrentThreadId",
        "GetDiskFreeSpaceExA",
        "GetFileAttributesA",
        "GetFileAttributesExA",
        "GetFileSize",
        "GetFileSizeEx",
        "GetLastError",
        "GetLocalTime",
        "GetModuleHandleA",
        "GetOverlappedResult",
        "GetProcessHeap",
        "GetSystemTime",
        "GetSystemTimeAsFileTime",
        "GetTickCount",
        "GetTimeZoneInformation",
        "HalCallBackgroundModeNotificationRoutines",
        "HalClampUnclampOutputDACs",
        "HalConfigureVeDevice",
        "HalFinalizePowerLossRecovery",
        "HalGetCurrentAVPack",
        "HalGetMemoryInformation",
        "HalGetNotedArgonErrors",
        "HalGetPowerUpCause",
        "HalGpioControl",
        "HalIsExecutingPowerDownDpc",
        "HalNotifyAddRemoveBackgroundTask",
        "HalNotifyBackgroundModeTransitionComplete",
        "HalOpenCloseODDTray",
        "HalPowerDownToBackgroundMode",
        "HalReadArgonEeprom",
        "HalReadWritePCISpace",
        "HalRegisterBackgroundModeTransitionCallback",
        "HalRegisterHdDvdRomNotification",
        "HalRegisterPowerDownCallback",
        "HalRegisterPowerDownNotification",
        "HalRegisterSMCNotification",
        "HalRegisterXamPowerDownCallback",
        "HalSendSMCMessage",
        "HalSetAudioEnable",
        "HalSetPowerLossRecovery",
        "HalWriteArgonEeprom",
        "HidGetCapabilities",
        "HidGetLastInputTime",
        "HidReadKeys",
        "HidReadMouseChanges",
        "InjectConnectionServerNotification",
        "IoAcquireCancelSpinLock",
        "IoAcquireDeviceObjectLock",
        "IoAllocateIrp",
        "IoBuildAsynchronousFsdRequest",
        "IoBuildDeviceIoControlRequest",
        "IoBuildSynchronousFsdRequest",
        "IoCallDriver",
        "IoCompleteRequest",
        "IoCreateDevice",
        "IoDeleteDevice",
        "IoDismountVolumeByFileHandle",
        "IoFreeIrp",
        "IoInitializeIrp",
        "IoInvalidDeviceRequest",
        "IoQueueThreadIrp",
        "IoReleaseCancelSpinLock",
        "IoReleaseDeviceObjectLock",
        "IoSetIoCompletion",
        "IoStartNextPacket",
        "IoStartNextPacketByKey",
        "IoStartPacket",
        "IoSynchronousDeviceIoControlRequest",
        "IoSynchronousFsdRequest",
        "IptvGetAesCtrTransform",
        "IptvGetSessionKeyHash",
        "IptvSetBoundaryKey",
        "IptvSetSessionKey",
        "IptvVerifyOmac1Signature",
        "IsBadReadPtr",
        "IsBadWritePtr",
        "KeAlertResumeThread",
        "KeAlertThread",
        "KeBlowFuses",
        "KeBoostPriorityThread",
        "KeBugCheck",
        "KeBugCheckEx",
        "KeCallAndBlockOnDpcRoutine",
        "KeCallAndWaitForDpcRoutine",
        "KeConnectInterrupt",
        "KeContextFromKframes",
        "KeContextToKframes",
        "KeCreateUserMode",
        "KeDeleteUserMode",
        "KeDisablePFMInterrupt",
        "KeDisconnectInterrupt",
        "KeEnableFpuExceptions",
        "KeEnablePFMInterrupt",
        "KeEnablePPUPerformanceMonitor",
        "KeEnterUserMode",
        "KeExecuteOnProtectedStack",
        "KeFlushMultipleTb",
        "KeGetImagePageTableEntry",
        "KeGetPMWRegister",
        "KeGetPRVRegister",
        "KeGetSocRegister",
        "KeGetSpecialPurposeRegister",
        "KeGetVidInfo",
        "KeInitializeApc",
        "KeInitializeDeviceQueue",
        "KeInitializeDpc",
        "KeInitializeInterrupt",
        "KeInitializeQueue",
        "KeInsertByKeyDeviceQueue",
        "KeInsertDeviceQueue",
        "KeInsertHeadQueue",
        "KeInsertQueue",
        "KeInsertQueueApc",
        "KeInsertQueueDpc",
        "KeIpiGenericCall",
        "KeLeaveUserMode",
        "KeLockL2",
        "KeQueryBackgroundProcessors",
        "KeRaiseIrqlToDpcLevel",
        "KeRegisterDriverNotification",
        "KeRegisterSwapNotification",
        "KeRemoveByKeyDeviceQueue",
        "KeRemoveDeviceQueue",
        "KeRemoveEntryDeviceQueue",
        "KeRemoveQueue",
        "KeRemoveQueueApc",
        "KeRemoveQueueDpc",
        "KeRestoreFloatingPointState",
        "KeRestoreVectorUnitState",
        "KeRetireDpcList",
        "KeRundownQueue",
        "KeSaveFloatingPointState",
        "KeSaveVectorUnitState",
        "KeSetAffinityThread",
        "KeSetBackgroundProcessors",
        "KeSetCurrentProcessType",
        "KeSetCurrentStackPointers",
        "KeSetDisableBoostThread",
        "KeSetEventBoostPriority",
        "KeSetPMWRegister",
        "KeSetPRVRegister",
        "KeSetPageRelocationCallback",
        "KeSetPowerMode",
        "KeSetPriorityClassThread",
        "KeSetProfilerISR",
        "KeSetSocRegister",
        "KeSetSpecialPurposeRegister",
        "KeSuspendThread",
        "KeTestAlertThread",
        "KeUnlockL2",
        "KiApcNormalRoutineNop",
        "KiApcNormalRoutineNop_",
        "LDICreateDecompression",
        "LDIDecompress",
        "LDIDestroyDecompression",
        "LDIResetDecompression",
        "LocalAlloc",
        "LocalFree",
        "McaDeviceRequest",
        "MicDeviceRequest",
        "MmDbgReadCheck",
        "MmDbgReleaseAddress",
        "MmDbgWriteCheck",
        "MmDoubleMapMemory",
        "MmGetPoolPagesType",
        "MmLockAndMapSegmentArray",
        "MmLockUnlockBufferPages",
        "MmMapIoSpace",
        "MmPersistPhysicalMemoryAllocation",
        "MmQueryStatistics",
        "MmResetLowestAvailablePages",
        "MmSplitPhysicalMemoryAllocation",
        "MmUnlockAndUnmapSegmentArray",
        "MmUnmapIoSpace",
        "MmUnmapMemory",
        "MtpdBeginTransaction",
        "MtpdCancelTransaction",
        "MtpdEndTransaction",
        "MtpdGetCurrentDevices",
        "MtpdReadData",
        "MtpdReadEvent",
        "MtpdResetDevice",
        "MtpdSendData",
        "MtpdVerifyProximity",
        "MultiByteToWideChar",
        "NetDll_UpnpActionCalculateWorkBufferSize",
        "NetDll_UpnpActionCreate",
        "NetDll_UpnpActionGetResults",
        "NetDll_UpnpCleanup",
        "NetDll_UpnpCloseHandle",
        "NetDll_UpnpDescribeCreate",
        "NetDll_UpnpDescribeGetResults",
        "NetDll_UpnpDoWork",
        "NetDll_UpnpEventCreate",
        "NetDll_UpnpEventGetCurrentState",
        "NetDll_UpnpEventUnsubscribe",
        "NetDll_UpnpSearchCreate",
        "NetDll_UpnpSearchGetDevices",
        "NetDll_UpnpStartup",
        "NetDll_WSACancelOverlappedIO",
        "NetDll_WSACloseEvent",
        "NetDll_WSACreateEvent",
        "NetDll_WSAEventSelect",
        "NetDll_WSAGetOverlappedResult",
        "NetDll_WSARecv",
        "NetDll_WSARecvFrom",
        "NetDll_WSAResetEvent",
        "NetDll_WSASend",
        "NetDll_WSASendTo",
        "NetDll_WSASetEvent",
        "NetDll_WSAStartupEx",
        "NetDll_WSAWaitForMultipleEvents",
        "NetDll_XHttpCloseHandle",
        "NetDll_XHttpConnect",
        "NetDll_XHttpCrackUrl",
        "NetDll_XHttpCrackUrlW",
        "NetDll_XHttpCreateUrl",
        "NetDll_XHttpCreateUrlW",
        "NetDll_XHttpDoWork",
        "NetDll_XHttpGetPerfCounters",
        "NetDll_XHttpOpen",
        "NetDll_XHttpOpenRequest",
        "NetDll_XHttpOpenRequestUsingMemory",
        "NetDll_XHttpQueryAuthSchemes",
        "NetDll_XHttpQueryHeaders",
        "NetDll_XHttpQueryOption",
        "NetDll_XHttpReadData",
        "NetDll_XHttpReceiveResponse",
        "NetDll_XHttpResetPerfCounters",
        "NetDll_XHttpSendRequest",
        "NetDll_XHttpSetCredentials",
        "NetDll_XHttpSetOption",
        "NetDll_XHttpSetStatusCallback",
        "NetDll_XHttpShutdown",
        "NetDll_XHttpStartup",
        "NetDll_XHttpWriteData",
        "NetDll_XNetConnect",
        "NetDll_XNetCreateKey",
        "NetDll_XNetDnsLookup",
        "NetDll_XNetDnsRelease",
        "NetDll_XNetDnsReverseLookup",
        "NetDll_XNetDnsReverseRelease",
        "NetDll_XNetGetBroadcastVersionStatus",
        "NetDll_XNetGetConnectStatus",
        "NetDll_XNetGetDebugXnAddr",
        "NetDll_XNetGetSystemLinkPort",
        "NetDll_XNetGetTitleXnAddr",
        "NetDll_XNetGetXnAddrPlatform",
        "NetDll_XNetInAddrToServer",
        "NetDll_XNetInAddrToString",
        "NetDll_XNetInAddrToXnAddr",
        "NetDll_XNetQosGetListenStats",
        "NetDll_XNetQosListen",
        "NetDll_XNetQosLookup",
        "NetDll_XNetQosRelease",
        "NetDll_XNetQosServiceLookup",
        "NetDll_XNetRegisterKey",
        "NetDll_XNetReplaceKey",
        "NetDll_XNetServerToInAddr",
        "NetDll_XNetSetSystemLinkPort",
        "NetDll_XNetStartupEx",
        "NetDll_XNetTsAddrToInAddr",
        "NetDll_XNetUnregisterInAddr",
        "NetDll_XNetUnregisterKey",
        "NetDll_XNetXnAddrToInAddr",
        "NetDll_XNetXnAddrToMachineId",
        "NetDll_XmlDownloadContinue",
        "NetDll_XmlDownloadGetParseTime",
        "NetDll_XmlDownloadGetReceivedDataSize",
        "NetDll_XmlDownloadStart",
        "NetDll_XmlDownloadStop",
        "NetDll_XnpCapture",
        "NetDll_XnpConfig",
        "NetDll_XnpConfigUPnP",
        "NetDll_XnpConfigUPnPPortAndExternalAddr",
        "NetDll_XnpEthernetInterceptRecv",
        "NetDll_XnpEthernetInterceptSetCallbacks",
        "NetDll_XnpEthernetInterceptSetExtendedReceiveCallback",
        "NetDll_XnpEthernetInterceptXmit",
        "NetDll_XnpEthernetInterceptXmitAsIp",
        "NetDll_XnpGetActiveSocketList",
        "NetDll_XnpGetConfigStatus",
        "NetDll_XnpGetKeyList",
        "NetDll_XnpGetQosLookupList",
        "NetDll_XnpGetSecAssocList",
        "NetDll_XnpGetVlanXboxName",
        "NetDll_XnpLoadConfigParams",
        "NetDll_XnpLoadMachineAccount",
        "NetDll_XnpLogonClearChallenge",
        "NetDll_XnpLogonClearQEvent",
        "NetDll_XnpLogonGetChallenge",
        "NetDll_XnpLogonGetQFlags",
        "NetDll_XnpLogonGetQVals",
        "NetDll_XnpLogonGetStatus",
        "NetDll_XnpLogonSetChallengeResponse",
        "NetDll_XnpLogonSetPState",
        "NetDll_XnpLogonSetQEvent",
        "NetDll_XnpLogonSetQFlags",
        "NetDll_XnpLogonSetQVals",
        "NetDll_XnpNoteSystemTime",
        "NetDll_XnpPersistTitleState",
        "NetDll_XnpQosHistoryGetAggregateMeasurement",
        "NetDll_XnpQosHistoryGetEntries",
        "NetDll_XnpQosHistoryLoad",
        "NetDll_XnpQosHistorySaveMeasurements",
        "NetDll_XnpRegisterKeyForCallerType",
        "NetDll_XnpReplaceKeyForCallerType",
        "NetDll_XnpSaveConfigParams",
        "NetDll_XnpSaveMachineAccount",
        "NetDll_XnpSetVlanXboxName",
        "NetDll_XnpToolIpProxyInject",
        "NetDll_XnpToolSetCallbacks",
        "NetDll_XnpUnregisterKeyForCallerType",
        "NetDll_XnpUpdateConfigParams",
        "NetDll___WSAFDIsSet",
        "NetDll_accept",
        "NetDll_bind",
        "NetDll_closesocket",
        "NetDll_connect",
        "NetDll_getpeername",
        "NetDll_getsockname",
        "NetDll_getsockopt",
        "NetDll_ioctlsocket",
        "NetDll_listen",
        "NetDll_recv",
        "NetDll_recvfrom",
        "NetDll_select",
        "NetDll_send",
        "NetDll_sendto",
        "NetDll_setsockopt",
        "NetDll_shutdown",
        "NetDll_socket",
        "NicAttach",
        "NicDetach",
        "NicFlushXmitQueue",
        "NicGetLinkState",
        "NicGetOpt",
        "NicGetStats",
        "NicRegisterDevice",
        "NicSetOpt",
        "NicSetUnicastAddress",
        "NicShutdown",
        "NicUnregisterDevice",
        "NicUpdateMcastMembership",
        "NicXmit",
        "NomnilGetExtension",
        "NomnilSetLed",
        "NomnilStartCloseDevice",
        "NtAllocateEncryptedMemory",
        "NtCancelIoFile",
        "NtCancelIoFileEx",
        "NtFreeEncryptedMemory",
        "NtQueryDirectoryObject",
        "NtSuspendThread",
        "NullCableRequest",
        "ObOpenObjectByName",
        "ObReferenceObjectByName",
        "OnReconnect",
        "OpenMutexA",
        "OutputDebugStringA",
        "OutputDebugStringW",
        "PIXAddCounter",
        "PIXBeginCapture",
        "PIXEndCapture",
        "PIXGetGPUSlot",
        "PsCamDeviceRequest",
        "QueryPerformanceCounter",
        "QueryPerformanceFrequency",
        "RaiseException",
        "ReadFile",
        "Refresh",
        "Refresh_",
        "Refresh_0",
        "Refresh_1",
        "ReleaseMutex",
        "ResetEvent",
        "ResumeThread",
        "RmcDeviceRequest",
        "RtlAllocateHeap",
        "RtlAllocateHeapSlowly",
        "RtlCaptureContext",
        "RtlCaptureStackBackTrace",
        "RtlClearVectoredExceptionHandler",
        "RtlCompactHeap",
        "RtlCompareUtf8ToUnicode",
        "RtlComputeCrc32",
        "RtlCreateHeap",
        "RtlDebugCompactHeap",
        "RtlDebugEntry",
        "RtlDebugError",
        "RtlDebugExit",
        "RtlDebugPrint",
        "RtlDebugSetLevel",
        "RtlDebugTrace",
        "RtlDebugWalkHeap",
        "RtlDestroyHeap",
        "RtlFindFirstFile",
        "RtlFindNextFile",
        "RtlFreeHeap",
        "RtlFreeHeapSlowly",
        "RtlGetAttributesOnHeapAlloc",
        "RtlGetCallersAddress",
        "RtlGetLastError",
        "RtlGetModuleFileName",
        "RtlImageDirectoryEntryToData",
        "RtlImageNtHeader",
        "RtlImageXexHeaderField",
        "RtlLockHeap",
        "RtlLookupFunctionEntry",
        "RtlOutputDebugString",
        "RtlRaiseException",
        "RtlRaiseStatus",
        "RtlRandom",
        "RtlReAllocateHeap",
        "RtlRemoveDirectory",
        "RtlRip",
        "RtlSetAttributesOnHeapAlloc",
        "RtlSetLastError",
        "RtlSetLastNTError",
        "RtlSetVectoredExceptionHandler",
        "RtlSizeHeap",
        "RtlSleep",
        "RtlUniform",
        "RtlUnlockHeap",
        "RtlUnwind",
        "RtlUnwind2",
        "RtlValidateHeap",
        "RtlWalkHeap",
        "RtlZeroHeap",
        "SataCdRomRecordReset",
        "SetEndOfFile",
        "SetEvent",
        "SetFilePointer",
        "SetFilePointerEx",
        "SetFileTime",
        "SetLastError",
        "SetUnhandledExceptionFilter",
        "SetWaitableTimer",
        "Sleep",
        "SleepEx",
        "StfsControlDevice",
        "StfsCreateDevice",
        "SvodCreateDevice",
        "SystemTimeToFileTime",
        "TidDeviceRequest",
        "TitleDeviceAuthRequest",
        "UnhandledExceptionFilter",
        "UpnpAVServerSearchDestroy",
        "UpnpAVServerSearchDoWork",
        "UpnpAVServerSearchGetNextServer",
        "UpnpAVServerSearchInitialize",
        "UpnpAVServerSearchStart",
        "UsbdAddDeviceComplete",
        "UsbdCallAndBlockOnDpcRoutine",
        "UsbdCancelAsyncTransfer",
        "UsbdCancelTimer",
        "UsbdEnableDisableRootHubPort",
        "UsbdGetDeviceDescriptor",
        "UsbdGetDeviceRootPortType",
        "UsbdGetDeviceSpeed",
        "UsbdGetDeviceTopology",
        "UsbdGetEndpointDescriptor",
        "UsbdGetNatalHardwareVersion",
        "UsbdGetNatalHub",
        "UsbdGetPortDeviceNode",
        "UsbdGetRequiredDrivers",
        "UsbdGetRootHubDeviceNode",
        "UsbdIsDeviceAuthenticated",
        "UsbdNatalHubRegisterNotificationCallback",
        "UsbdOpenDefaultEndpoint",
        "UsbdOpenEndpoint",
        "UsbdQueueAsyncTransfer",
        "UsbdQueueCloseDefaultEndpoint",
        "UsbdQueueCloseEndpoint",
        "UsbdQueueIsochTransfer",
        "UsbdRegisterDriverObject",
        "UsbdRemoveDeviceComplete",
        "UsbdResetDevice",
        "UsbdResetEndpoint",
        "UsbdSetTimer",
        "UsbdTitleDriverResetAllUnrecognizedPorts",
        "UsbdTitleDriverSetUnrecognizedPort",
        "UsbdUnregisterDriverObject",
        "VdEnableClosedCaption",
        "VdEnableHDCP",
        "VdEnableWMAProOverHDMI",
        "VdEnumerateVideoModes",
        "VdGenerateGPUCSCCoefficients",
        "VdGet3dVideoFormat",
        "VdGetClosedCaptionReadyStatus",
        "VdGetDisplayDiscoveryData",
        "VdGetOption",
        "VdGetWSS2Data",
        "VdQueryRealVideoMode",
        "VdQueryVideoCapabilities",
        "VdReadEEDIDBlock",
        "VdReadWriteHSIOCalibrationFlag",
        "VdRegisterHDCPNotification",
        "VdRegisterXamGraphicsNotification",
        "VdSendClosedCaptionData",
        "VdSet3dVideoFormat",
        "VdSetCGMSState",
        "VdSetHDCPRevocationList",
        "VdSetOption",
        "VdSetSCMSState",
        "VdSetStudioRGBMode",
        "VdSetWSS2Data",
        "VdStartDisplayDiscovery",
        "VeSetHandlers",
        "VgcHandler_SetHandlers",
        "VvcHandlerCancelTransfers",
        "VvcHandlerRetrieveVoiceExtension",
        "WaitForSingleObject",
        "WaitForSingleObjectEx",
        "WideCharToMultiByte",
        "WifiBeginAuthentication",
        "WifiCalculateRegulatoryDomain",
        "WifiChannelToFrequency",
        "WifiCheckCounterMeasures",
        "WifiChooseAuthenCipherSetFromBSSID",
        "WifiCompleteAuthentication",
        "WifiDeduceNetworkType",
        "WifiGetAssociationIE",
        "WifiOnMICError",
        "WifiPrepareAuthenticationContext",
        "WifiRecvEAPOLPacket",
        "WifiSelectAdHocChannel",
        "WriteFile",
        "XAudioBeginDigitalBypassMode",
        "XAudioCaptureRenderDriverFrame",
        "XAudioEnableDucker",
        "XAudioEndDigitalBypassMode",
        "XAudioGetDuckerAttackTime",
        "XAudioGetDuckerHoldTime",
        "XAudioGetDuckerLevel",
        "XAudioGetDuckerReleaseTime",
        "XAudioGetDuckerThreshold",
        "XAudioGetRenderDriverThread",
        "XAudioGetRenderDriverTic",
        "XAudioGetSpeakerConfig",
        "XAudioGetUnderrunCount",
        "XAudioGetVoiceCategoryVolume",
        "XAudioGetVoiceCategoryVolumeChangeMask",
        "XAudioIsDuckerEnabled",
        "XAudioOverrideSpeakerConfig",
        "XAudioQueryDriverPerformance",
        "XAudioRegisterRenderDriverClient",
        "XAudioRegisterRenderDriverMECClient",
        "XAudioRenderDriverInitialize",
        "XAudioRenderDriverLock",
        "XAudioSetDuckerAttackTime",
        "XAudioSetDuckerHoldTime",
        "XAudioSetDuckerLevel",
        "XAudioSetDuckerReleaseTime",
        "XAudioSetDuckerThreshold",
        "XAudioSetProcessFrameCallback",
        "XAudioSetSpeakerConfig",
        "XAudioSetVoiceCategoryVolume",
        "XAudioSubmitDigitalPacket",
        "XAudioSubmitRenderDriverFrame",
        "XAudioSuspendRenderDriverClients",
        "XAudioUnregisterRenderDriverClient",
        "XAudioUnregisterRenderDriverMECClient",
        "XAutomationpBindController",
        "XAutomationpInputPress",
        "XAutomationpInputSetState",
        "XAutomationpInputXenonButton",
        "XAutomationpUnbindController",
        "XCustomBroadcastActionEvent",
        "XCustomBroadcastGamercardEvent",
        "XCustomGetBannerImage",
        "XCustomGetCurrentGamercard",
        "XCustomGetLastActionPress",
        "XCustomGetLastActionPressEx",
        "XCustomRegisterDynamicActions",
        "XCustomSetAction",
        "XCustomSetDynamicActions",
        "XCustomUnregisterDynamicActions",
        "XDebugError",
        "XDebugWarning",
        "XDebugWarning_",
        "XFriendsCreateEnumerator",
        "XGetAVPack",
        "XGetDisplaySize",
        "XGetGameRegion",
        "XGetLanguage",
        "XGetOverlappedExtendedError",
        "XGetOverlappedResult",
        "XGetSSLCertBypassEnabled",
        "XGetVideoCapabilities",
        "XGetVideoFlags",
        "XGetVideoStandard",
        "XInputdControl",
        "XInputdFFCancelIo",
        "XInputdFFDeviceControl",
        "XInputdFFEffectOperation",
        "XInputdFFGetDeviceInfo",
        "XInputdFFSetDeviceGain",
        "XInputdFFSetEffect",
        "XInputdFFSetRumble",
        "XInputdFFUpdateEffect",
        "XInputdGetDevicePid",
        "XInputdGetDeviceStats",
        "XInputdGetFailedConnectionOrBind",
        "XInputdGetLastTextInputTime",
        "XInputdGetTextDeviceKeyLocks",
        "XInputdNotify",
        "XInputdPassThroughRFCommand",
        "XInputdPowerDownDevice",
        "XInputdRawState",
        "XInputdReadTextKeystroke",
        "XInputdResetDevice",
        "XInputdSendStayAliveRequest",
        "XInputdSetFailedConnectionOrBindCallback",
        "XInputdSetMinMaxAuthDelay",
        "XInputdSetRFPowerMode",
        "XInputdSetRadioFrequency",
        "XInputdSetRingOfLight",
        "XInputdSetTextDeviceKeyLocks",
        "XInputdSetTextMessengerIndicator",
        "XInputdSetWifiChannel",
        "XMABlockWhileInUse",
        "XMACreateContext",
        "XMADisableContext",
        "XMAEnableContext",
        "XMAGetInputBufferReadOffset",
        "XMAGetOutputBufferReadOffset",
        "XMAGetOutputBufferWriteOffset",
        "XMAGetPacketMetadata",
        "XMAInitializeContext",
        "XMAIsInputBuffer0Valid",
        "XMAIsInputBuffer1Valid",
        "XMAIsOutputBufferValid",
        "XMAReleaseContext",
        "XMASetInputBuffer0",
        "XMASetInputBuffer0Valid",
        "XMASetInputBuffer1",
        "XMASetInputBuffer1Valid",
        "XMASetInputBufferReadOffset",
        "XMASetLoopData",
        "XMASetOutputBufferReadOffset",
        "XMASetOutputBufferValid",
        "XMPRegisterCodec",
        "XMemAlloc",
        "XMemCpy",
        "XMemCpyStreaming",
        "XMemFree",
        "XMemSet",
        "XMemSize",
        "XMsgAcquireAsyncMessageFromOverlapped",
        "XMsgInProcessCall",
        "XMsgProcessRequest",
        "XMsgReleaseAsyncMessageToOverlapped",
        "XMsgStartIORequestEx",
        "XMsgSystemProcessCall",
        "XNetLogonClearTicketCaches",
        "XNetLogonGetDnsString",
        "XNetLogonGetExtendedStatus",
        "XNetLogonGetFlowToken",
        "XNetLogonGetLastUPnPStatus",
        "XNetLogonGetLoggedOnUsers",
        "XNetLogonGetMachineID",
        "XNetLogonGetNatType",
        "XNetLogonGetServiceInfo",
        "XNetLogonGetServiceNetworkID",
        "XNetLogonGetState",
        "XNetLogonGetTicketOpt",
        "XNetLogonGetTitleID",
        "XNetLogonGetTitleVersion",
        "XNetLogonGetUserPrivileges",
        "XNetLogonInitOverrideInfo",
        "XNetLogonSetConsoleCertificate",
        "XNetLogonSetTicketOpt",
        "XNetLogonSetTitleID",
        "XNetLogonTaskClose",
        "XNetLogonTaskContinue",
        "XNetLogonTaskStart",
        "XNotifyBroadcast",
        "XNotifyQueueUIEx",
        "XNotifyRegisterArea",
        "XOnlinepFriendsAcceptRequest",
        "XOnlinepFriendsRejectRequest",
        "XOnlinepFriendsRemove",
        "XOnlinepFriendsRequest",
        "XRegisterThreadNotifyRoutine",
        "XTLGetLanguageV2",
        "XTLGetLocaleV1",
        "XTestOnlineIsConnectedToLive",
        "XUsbcamCreate",
        "XUsbcamDestroy",
        "XUsbcamGetConfig",
        "XUsbcamGetState",
        "XUsbcamGetView",
        "XUsbcamReadFrame",
        "XUsbcamReset",
        "XUsbcamSetCaptureMode",
        "XUsbcamSetConfig",
        "XUsbcamSetView",
        "XUsbcamSnapshot",
        "XVoicedActivate",
        "XVoicedClose",
        "XVoicedGetBatteryStatus",
        "XVoicedGetDirectionalData",
        "XVoicedIsActiveProcess",
        "XVoicedSendVPort",
        "XVoicedSubmitPacket",
        "XamAccountRecoveryGetProgress",
        "XamAccountRecoveryGetSetTitleSyncTime",
        "XamAccountRecoveryRecoverAllProfileData",
        "XamAccountRecoveryRecoverTitle",
        "XamActivateCounterMeasure",
        "XamAllocDevkitHeapAvailable",
        "XamAllocFreeIPTVHeap",
        "XamAllocHeapFreeSpace",
        "XamAllocMountIPTVHeap",
        "XamAllocUnmountIPTVHeap",
        "XamAppAllocateInterappWorkspace",
        "XamAppAllocateInterappWorkspaceEx",
        "XamAppFreeInterappWorkspace",
        "XamAppGetInterappWorkspace",
        "XamAppGetSessionId",
        "XamAppLoad",
        "XamAppLoadPass2SysApps",
        "XamAppReinitialize",
        "XamAppReportError",
        "XamAppRequestLoad",
        "XamAppRequestLoadEx",
        "XamAppSetTestOption",
        "XamAppUnloadSelf",
        "XamAppUnloadStack",
        "XamAppUnrequestLoad",
        "XamAskUserForCSVDrainagePermission",
        "XamAvatarBeginEnumAssets",
        "XamAvatarEndEnumAssets",
        "XamAvatarEnumAssets",
        "XamAvatarGenerateMipMaps",
        "XamAvatarGetAssetBinary",
        "XamAvatarGetAssetIcon",
        "XamAvatarGetAssets",
        "XamAvatarGetAssetsResultSize",
        "XamAvatarGetInstalledAssetPackageDescription",
        "XamAvatarGetInstrumentation",
        "XamAvatarGetManifestLocalUser",
        "XamAvatarGetManifestsByXuid",
        "XamAvatarGetMetadataRandom",
        "XamAvatarGetMetadataSignedOutProfile",
        "XamAvatarGetMetadataSignedOutProfileCount",
        "XamAvatarInitialize",
        "XamAvatarLoadAnimation",
        "XamAvatarManifestGetBodyType",
        "XamAvatarReinstallAwardedAsset",
        "XamAvatarSetCustomAsset",
        "XamAvatarSetManifest",
        "XamAvatarSetMocks",
        "XamAvatarShutdown",
        "XamAvatarWearNow",
        "XamBackgroundDownloadBindItems",
        "XamBackgroundDownloadCacheLegacyMappingInfo",
        "XamBackgroundDownloadClearItems",
        "XamBackgroundDownloadDoFail",
        "XamBackgroundDownloadGetActiveItem",
        "XamBackgroundDownloadGetForegroundPriority",
        "XamBackgroundDownloadGetItems",
        "XamBackgroundDownloadGetLegacyId",
        "XamBackgroundDownloadGetLegacyMappingInfo",
        "XamBackgroundDownloadGetMode",
        "XamBackgroundDownloadGetPollingActive",
        "XamBackgroundDownloadGetUnexpectedChangeCount",
        "XamBackgroundDownloadHistoryGetItem",
        "XamBackgroundDownloadIsEnabled",
        "XamBackgroundDownloadIsItemForThisConsole",
        "XamBackgroundDownloadItemAdd",
        "XamBackgroundDownloadItemGetHistoryStatus",
        "XamBackgroundDownloadItemGetHistoryStatusEx",
        "XamBackgroundDownloadItemGetStatus",
        "XamBackgroundDownloadItemGetStatusAsync",
        "XamBackgroundDownloadItemGetStatusEx",
        "XamBackgroundDownloadItemMakeFirst",
        "XamBackgroundDownloadItemModify",
        "XamBackgroundDownloadItemRemove",
        "XamBackgroundDownloadItemSetHistoryStatus",
        "XamBackgroundDownloadItemToContentData",
        "XamBackgroundDownloadNetworkStorageEnable",
        "XamBackgroundDownloadNetworkStorageGetProgress",
        "XamBackgroundDownloadNetworkStorageIsEnabled",
        "XamBackgroundDownloadNetworkStorageIsRunning",
        "XamBackgroundDownloadNetworkStorageOnContentChange",
        "XamBackgroundDownloadNetworkStorageRegisterChangeCallback",
        "XamBackgroundDownloadSelectDevice",
        "XamBackgroundDownloadSetForegroundPriority",
        "XamBackgroundDownloadSetMode",
        "XamBackgroundDownloadSetPollingActive",
        "XamBase64Decode",
        "XamBeginDemand",
        "XamBuildDynamicResourceLocator",
        "XamBuildGamercardResourceLocator",
        "XamBuildLegacySystemResourceLocator",
        "XamBuildResourceLocator",
        "XamBuildSharedSystemResourceLocator",
        "XamBuildXamResourceLocator",
        "XamCacheCloseFile",
        "XamCacheDeleteFile",
        "XamCacheDeleteFileByString",
        "XamCacheFetchFile",
        "XamCacheFetchFileByString",
        "XamCacheIntegrityCheck",
        "XamCacheOpenFile",
        "XamCacheRenameFile",
        "XamCacheReset",
        "XamCacheStoreFile",
        "XamCacheStoreFileByString",
        "XamCertDecode",
        "XamCertDecodeRsaPublicKey",
        "XamCertGetSerialNumber",
        "XamCertValidateStruct",
        "XamClearTitle",
        "XamCodeCoverageFileClose",
        "XamCodeCoverageFileLseek",
        "XamCodeCoverageFileOpen",
        "XamCodeCoverageFileRead",
        "XamCodeCoverageFileWrite",
        "XamCompleteDemand",
        "XamContentAddCacheDevice",
        "XamContentAggregateCreateEnumerator",
        "XamContentClose",
        "XamContentClosePackageFile",
        "XamContentCopyInternal",
        "XamContentCreate",
        "XamContentCreateAndMountPackage",
        "XamContentCreateEnumeratorInternal",
        "XamContentCreateEx",
        "XamContentCreateInternal",
        "XamContentDelete",
        "XamContentDeleteInternal",
        "XamContentDeviceCheckUpdates",
        "XamContentDismountAndClosePackage",
        "XamContentDuplicateFileHandle",
        "XamContentExistsOnDeviceInternal",
        "XamContentFlushPackage",
        "XamContentGetAttributesInternal",
        "XamContentGetDeviceData",
        "XamContentGetDeviceSerialNumber",
        "XamContentGetDeviceVolumePath",
        "XamContentGetHeaderInternal",
        "XamContentGetLocalizedDeviceData",
        "XamContentGetLocalizedString",
        "XamContentGetMetaDataInternal",
        "XamContentGetMountedPackageByRootName",
        "XamContentGetOnlineCreator",
        "XamContentInstall",
        "XamContentInstallInternal",
        "XamContentIsGameInstalledToHDD",
        "XamContentLaunchImage",
        "XamContentLaunchImageFromFileInternal",
        "XamContentLaunchImageInternal",
        "XamContentLaunchImageInternalEx",
        "XamContentLockUnlockPackageHeaders",
        "XamContentMountInstalledGame",
        "XamContentMountPackage",
        "XamContentMoveInternal",
        "XamContentOpenFile",
        "XamContentOpenFileInternal",
        "XamContentOpenPackageFile",
        "XamContentQueryLicenseInternal",
        "XamContentRegisterChangeCallback",
        "XamContentRemoveCacheDevice",
        "XamContentResolveInternal",
        "XamContentSetAttributes",
        "XamContentSetMediaMetaDataInternal",
        "XamContentSetThumbnailInternal",
        "XamContentWritePackageHeader",
        "XamConvertEmoticons",
        "XamCopyFile",
        "XamCreateEnumeratorHandle",
        "XamCustomGetCurrentActions",
        "XamDataCenterGetDhcpOptionResponseHostnameAndPort",
        "XamDataCenterLog",
        "XamDataCenterLogEvent",
        "XamDataCenterShowForceSignInMessage",
        "XamDbgSetBreakLevel",
        "XamDbgSetOutputLevel",
        "XamDeactivateCounterMeasure",
        "XamDebugGetBackURI",
        "XamDebugGetURISchemeCount",
        "XamDebugGetURISchemeInfo",
        "XamDecompressPNGToTexture",
        "XamDeleteFile",
        "XamDemand",
        "XamDestroyGameTileCache",
        "XamDevAuthSetFault",
        "XamDevAuthSetFaultEx",
        "XamDeviceRemap",
        "XamDoesOmniNeedConfiguration",
        "XamDownloadInSingleItemMode",
        "XamDownloadMarketplaceStoresList",
        "XamDownloadSingleItem",
        "XamEnableInactivityProcessing",
        "XamEnableNatalPlayback",
        "XamEnableNuiAutomation",
        "XamEnableOverdraw",
        "XamEnableSystemAppInput",
        "XamEtxFlushLogs",
        "XamExecuteChallenge",
        "XamExecutingOnBehalfOfTitle",
        "XamFamilyAddParentalExemptionToList",
        "XamFamilyGetMembers",
        "XamFamilyIsParentalValidationRequired",
        "XamFeatureEnableDisable",
        "XamFeatureEnforceImageBudget",
        "XamFeatureSetMask",
        "XamFindHUDElementByXuiId",
        "XamFindOrCreateInternalPassportAccount",
        "XamFirstRunExperienceShouldRun",
        "XamFitnessAddBodyProfileRecord",
        "XamFitnessAddFitnessEvent",
        "XamFitnessClearAll",
        "XamFitnessClearBodyProfileRecords",
        "XamFitnessContainsFitnessData",
        "XamFitnessConvertByteMetToFloatMet",
        "XamFitnessConvertFloatMetToByteMet",
        "XamFitnessCreateFitnessEventEnumerator",
        "XamFitnessGetAllBodyProfileRecords",
        "XamFitnessGetAllTitleSummaries",
        "XamFitnessGetCurrentBodyProfileRecord",
        "XamFitnessGetOverallSummary",
        "XamFitnessGetPrivacySettings",
        "XamFitnessGetSuggestedPrivacySettings",
        "XamFitnessGetSyncStatus",
        "XamFitnessGetTitleSummaries",
        "XamFitnessGetTitleSummary",
        "XamFitnessInitialize",
        "XamFitnessInitializeForOneUser",
        "XamFitnessMsgTimeToSystemTime",
        "XamFitnessSystemTimeToMsgTime",
        "XamFitnessUnInitialize",
        "XamFlushAgraTemperatureReport",
        "XamFormatCurrency",
        "XamFormatDateString",
        "XamFormatMessage",
        "XamFormatSystemDateString",
        "XamFormatTimeString",
        "XamFreeToken",
        "XamGetActiveCounterMeasures",
        "XamGetActiveDashAppInfo",
        "XamGetAdaptersCollection",
        "XamGetAppliesTo",
        "XamGetCachedGamerTag",
        "XamGetCachedGamerTagW",
        "XamGetCachedTitleName",
        "XamGetCachedTitleNameEx",
        "XamGetClosedCaptioningSettings",
        "XamGetClosedCaptioningState",
        "XamGetConsoleFriendlyName",
        "XamGetCountry",
        "XamGetCountryFromOnlineCountry",
        "XamGetCountryString",
        "XamGetCurrencyFormat",
        "XamGetCurrentDemand",
        "XamGetCurrentSystemOnlineManifestRevision",
        "XamGetCurrentTitleId",
        "XamGetDashBackstackData",
        "XamGetDashBackstackNodesCount",
        "XamGetDashContext",
        "XamGetDashContextEx",
        "XamGetDefaultImage",
        "XamGetDefaultSystemImage",
        "XamGetDvrStorage",
        "XamGetErrorStringFromWebService",
        "XamGetExecutionId",
        "XamGetGameRatings",
        "XamGetGamerTileKeyFromGamertag",
        "XamGetHUDElementByAutoId",
        "XamGetHUDElementByPath",
        "XamGetHudContext",
        "XamGetLanguage",
        "XamGetLanguageFromOnlineLanguage",
        "XamGetLanguageLocaleFallbackString",
        "XamGetLanguageLocaleString",
        "XamGetLanguageString",
        "XamGetLanguageTypeface",
        "XamGetLanguageTypefacePatch",
        "XamGetLastActiveUserData",
        "XamGetLiveHiveValueA",
        "XamGetLiveHiveValueDuringLogonAttemptA",
        "XamGetLiveHiveValueDuringLogonAttemptExA",
        "XamGetLiveHiveValueW",
        "XamGetLocale",
        "XamGetLocaleDateFormat",
        "XamGetLocaleEx",
        "XamGetLocaleFromOnlineCountry",
        "XamGetLocaleString",
        "XamGetLocaleTimeFormat",
        "XamGetModernPresence",
        "XamGetModernPresenceImageUrl",
        "XamGetModernPresenceWorkspaceSize",
        "XamGetOnlineCountryFeatures",
        "XamGetOnlineCountryFromLocale",
        "XamGetOnlineCountryString",
        "XamGetOnlineLanguageAndCountry",
        "XamGetOnlineLanguageAndCountryString",
        "XamGetOnlineLanguageString",
        "XamGetOnlineSchema",
        "XamGetPasscodeKeyFromVirtualKey",
        "XamGetPrivateEnumStructureFromHandle",
        "XamGetRootObj",
        "XamGetSTSTokenCache",
        "XamGetSecurityViolationsDetected",
        "XamGetServiceEndpoint",
        "XamGetSingleModernPresence",
        "XamGetStagingMode",
        "XamGetStoreFront",
        "XamGetTLSConfig",
        "XamGetToken",
        "XamGetUserBalance",
        "XamGetUserInMemoryWindowsLiveCreds",
        "XamGetUserNeedTFA",
        "XamGetUserPresetWindowsLiveCreds",
        "XamGetUserShowMessengerFriends",
        "XamGetWCNConfigFile",
        "XamGetXSTSTokenExpiryPeriodMS",
        "XamGetXTweakManager",
        "XamHudGetUserIndex",
        "XamHudSetUserIndex",
        "XamInactivityEnablePowerDown",
        "XamInactivityGetInactivityInterruptTime",
        "XamInactivityGetLastActivityTime",
        "XamInactivitySetDetectionTaskPeriod",
        "XamInactivitySetInactivityInterruptTime",
        "XamInitializeGameTileCache",
        "XamInputControl",
        "XamInputGetCapabilitiesEx",
        "XamInputGetDeviceStats",
        "XamInputGetFailedConnectionOrBind",
        "XamInputGetKeyLocks",
        "XamInputGetKeystrokeEx",
        "XamInputGetKeystrokeHud",
        "XamInputGetKeystrokeHudEx",
        "XamInputNonControllerGetRaw",
        "XamInputNonControllerGetRawEx",
        "XamInputNonControllerSetRaw",
        "XamInputNonControllerSetRawEx",
        "XamInputRawState",
        "XamInputResetLayoutKeyboard",
        "XamInputSendStayAliveRequest",
        "XamInputSendXenonButtonPress",
        "XamInputSetKeyLocks",
        "XamInputSetKeyboardTranslationHud",
        "XamInputSetLayoutKeyboard",
        "XamInputSetMinMaxAuthDelay",
        "XamInputSetTextMessengerIndicator",
        "XamInputToggleKeyLocks",
        "XamInstrumentationDebugConfig",
        "XamInstrumentationGetSourceConfig",
        "XamInstrumentationLogEvent",
        "XamInstrumentationLogEventEx",
        "XamIptvGetServiceName",
        "XamIptvUninstall",
        "XamIsAnySecurityViolationDetected",
        "XamIsBackgroundSceneInTransition",
        "XamIsCSVDrainageSupported",
        "XamIsCounterMeasureActivated",
        "XamIsCurrentTitleDash",
        "XamIsCurrentTitleDatacenterClient",
        "XamIsCurrentTitleDatacenterDash",
        "XamIsCurrentTitleIptv",
        "XamIsDataCenterMode",
        "XamIsDvrRecording",
        "XamIsGuideDisabled",
        "XamIsIptvEnabled",
        "XamIsMessageBoxActive",
        "XamIsNatalPlaybackEnabled",
        "XamIsNetworkCaptivePortal",
        "XamIsNuiAutomationEnabled",
        "XamIsNuiUIActive",
        "XamIsOnPrivateNetwork",
        "XamIsOptionalMediaUpdateInstalled",
        "XamIsScreenSaverActive",
        "XamIsSecurityViolationDetected",
        "XamIsSysUiInvokedByTitle",
        "XamIsSysUiInvokedByXenonButton",
        "XamIsSystemExperienceTitleId",
        "XamIsSystemTitleId",
        "XamIsUIThread",
        "XamIsUserUsingMetricSystem",
        "XamIsXbox1TitleId",
        "XamKinectGetHardwareType",
        "XamLaunchAvatarEditor",
        "XamLaunchURI",
        "XamLiveBaseConfigureInMemoryMockResponse",
        "XamLoadExtraAVCodecs2",
        "XamLoadSysApp",
        "XamLoaderGetClearCache",
        "XamLoaderGetCurrentTitleD3DVersion",
        "XamLoaderGetGameInfo",
        "XamLoaderGetLogonTitle",
        "XamLoaderGetMediaInfo",
        "XamLoaderGetMediaInfoEx",
        "XamLoaderGetPriorTitleId",
        "XamLoaderGetState",
        "XamLoaderIsKinectUIPreferredForLogonTitle",
        "XamLoaderIsTitleTerminatePending",
        "XamLoaderLaunchTitleForReason",
        "XamLoaderLaunchTitleOnDvd",
        "XamLoaderRebootToDash",
        "XamLoaderRebootToServerDash",
        "XamLoaderRegisterLaunchRequestCallback",
        "XamLoaderSetClearCache",
        "XamLoaderSetGameInfo",
        "XamLoaderSetSpindleSpeed",
        "XamLoaderShouldConfirmReboot",
        "XamLocateTitle",
        "XamLogLocalizationEtx",
        "XamLookupCommonStringByIndex",
        "XamLrcEncryptDecryptTitleMessage",
        "XamLrcGetInput",
        "XamLrcGetInputWithSeek",
        "XamLrcKeyboardApplyTextChange",
        "XamLrcKeyboardGetInput",
        "XamLrcKeyboardGetRequiredBufferSize",
        "XamLrcKeyboardRegister",
        "XamLrcKeyboardUnregister",
        "XamLrcKeyboardUpdateText",
        "XamLrcKeyboardValidateTextChange",
        "XamLrcLogError",
        "XamLrcLogSessionSummary",
        "XamLrcSetMediaState",
        "XamLrcSetTitlePort",
        "XamLrcVerifyClientId",
        "XamMarkInternalAccountTrustedOnConsole",
        "XamMarketplaceAcquireFreeContent",
        "XamMediaVerificationClose",
        "XamMediaVerificationCreate",
        "XamMediaVerificationFailedBlocks",
        "XamMediaVerificationInject",
        "XamMediaVerificationVerify",
        "XamMoveFile",
        "XamMuteSound",
        "XamNatalDeviceAudioCalibrate",
        "XamNavigate",
        "XamNavigateBack",
        "XamNetworkStatusAddAddress",
        "XamNetworkStatusGetInformation",
        "XamNetworkStorageAppLauncherLaunchIfRunning",
        "XamNetworkStorageCheckOutTitle",
        "XamNetworkStorageCreateCacheOnDevice",
        "XamNetworkStorageDeleteCacheOnDevice",
        "XamNetworkStorageDeviceHasCacheFile",
        "XamNetworkStorageGetBackingDevice",
        "XamNetworkStorageGetLastSyncTime",
        "XamNetworkStorageGetNetworkDevice",
        "XamNetworkStorageGetStatus",
        "XamNetworkStorageGetTitleProperties",
        "XamNetworkStorageGetUserLastError",
        "XamNetworkStorageGetUserNetworkSyncTime",
        "XamNetworkStorageGetUserProperties",
        "XamNetworkStorageHasUserEnabledStorage",
        "XamNetworkStorageIsCheckingSyncStates",
        "XamNetworkStorageIsEnabledInLiveHive",
        "XamNetworkStorageIsSupportedContentType",
        "XamNetworkStorageIsTitleExempt",
        "XamNetworkStorageIsUserInSync",
        "XamNetworkStorageLockFile",
        "XamNetworkStorageOnSigninChanged",
        "XamNetworkStorageOnUserSyncChange",
        "XamNetworkStorageSetTestMock",
        "XamNetworkStorageSetTitleProperties",
        "XamNetworkStorageSetUserInSync",
        "XamNetworkStorageShouldHideFromTitle",
        "XamNetworkStorageSignInTestMock",
        "XamNetworkStorageUserHasPrivilege",
        "XamNetworkStorageUserNeedsToSync",
        "XamNotifyCreateListenerInternal",
        "XamNotifyCreateListenerRangeInternal",
        "XamNotifyDelayUIInternal",
        "XamNuiCameraAdjustTilt",
        "XamNuiCameraElevationAutoTilt",
        "XamNuiCameraElevationGetAngle",
        "XamNuiCameraElevationReverseAutoTilt",
        "XamNuiCameraElevationSetAngle",
        "XamNuiCameraElevationSetCallback",
        "XamNuiCameraElevationStopMovement",
        "XamNuiCameraGetTiltControllerType",
        "XamNuiCameraRememberFloor",
        "XamNuiCameraSetFlags",
        "XamNuiCameraTiltGetStatus",
        "XamNuiCameraTiltReportStatus",
        "XamNuiCameraTiltSetCallback",
        "XamNuiEnableChatMic",
        "XamNuiGetCameraIntrinsics",
        "XamNuiGetDepthCalibration",
        "XamNuiGetDeviceSerialNumber",
        "XamNuiGetDeviceStatus",
        "XamNuiGetFanRate",
        "XamNuiGetLoadedDepthCalibration",
        "XamNuiGetSupportString",
        "XamNuiGetSystemGestureControl",
        "XamNuiGetTrueColorInfo",
        "XamNuiHudEnableInputFilter",
        "XamNuiHudGetEngagedEnrollmentIndex",
        "XamNuiHudGetEngagedTrackingID",
        "XamNuiHudGetInitializeFlags",
        "XamNuiHudGetVersions",
        "XamNuiHudInterpretFrame",
        "XamNuiHudIsEnabled",
        "XamNuiHudSetEngagedTrackingID",
        "XamNuiIdentityAbort",
        "XamNuiIdentityEnrollForSignIn",
        "XamNuiIdentityGetColorTexture",
        "XamNuiIdentityGetEnrollmentInfo",
        "XamNuiIdentityGetQualityFlags",
        "XamNuiIdentityGetQualityFlagsMessage",
        "XamNuiIdentityGetSessionId",
        "XamNuiIdentityIdentifyWithBiometric",
        "XamNuiIdentityUnenroll",
        "XamNuiIsChatMicEnabled",
        "XamNuiIsDeviceReady",
        "XamNuiNatalCameraUpdateComplete",
        "XamNuiNatalCameraUpdateStarting",
        "XamNuiPlayerEngagementUpdate",
        "XamNuiSetForceDeviceOff",
        "XamNuiSkeletonGetBestSkeletonIndex",
        "XamNuiSkeletonScoreUpdate",
        "XamNuiStoreDepthCalibration",
        "XamOfflineTimerForceQuery",
        "XamOfflineTimerGetContractData",
        "XamOfflineTimerGetData",
        "XamOfflineTimerGetTimeRemaining",
        "XamOfflineTimerInitialize",
        "XamOfflineTimerIsEnabled",
        "XamOfflineTimerIsRunning",
        "XamOfflineTimerResume",
        "XamOfflineTimerSetData",
        "XamOfflineTimerShutdown",
        "XamOfflineTimerSuspend",
        "XamOverrideHudOpenType",
        "XamPackageManagerDeleteExtendedPartition",
        "XamPackageManagerFindPackageContainingIndexedXEX",
        "XamPackageManagerGetAuthoritativeManifestVersion",
        "XamPackageManagerGetExperienceMode",
        "XamPackageManagerGetFeatureRequiresUpdateStrings",
        "XamPackageManagerGetFilePathW",
        "XamPackageManagerGetFileSize",
        "XamPackageManagerHasExtendedPartition",
        "XamPackageManagerReinitialize",
        "XamParseGamerTileKey",
        "XamPartyAddLocalUsers",
        "XamPartyAutomationInprocCall",
        "XamPartyCreate",
        "XamPartyGetAccessLevel",
        "XamPartyGetBandwidth",
        "XamPartyGetFormation",
        "XamPartyGetInfo",
        "XamPartyGetInfoEx",
        "XamPartyGetJoinable",
        "XamPartyGetNetworkCounters",
        "XamPartyGetRoutingTable",
        "XamPartyGetState",
        "XamPartyGetUserList",
        "XamPartyGetUserListInternal",
        "XamPartyIsCoordinator",
        "XamPartyJoin",
        "XamPartyJoinEx",
        "XamPartyKickUser",
        "XamPartyLeave",
        "XamPartyOverrideNatType",
        "XamPartyRemoveLocalUsers",
        "XamPartySendGameInvites",
        "XamPartySendInvite",
        "XamPartySendInviteDeprecated",
        "XamPartySetConnectivityGraph",
        "XamPartySetCustomData",
        "XamPartySetJoinable",
        "XamPartySetTestDelay",
        "XamPartySetTestFlags",
        "XamPixSetDirtyCounters",
        "XamPlayTimerForceNotification",
        "XamPlayTimerFormatDurationString",
        "XamPlayTimerGetData",
        "XamPlayTimerGetNextResetDate",
        "XamPlayTimerGetTimeRemaining",
        "XamPlayTimerIsEnabled",
        "XamPlayTimerIsRunning",
        "XamPlayTimerRefreshResetDate",
        "XamPlayTimerResume",
        "XamPlayTimerSetData",
        "XamPlayTimerSuspend",
        "XamPlayTimerUpdateTimeRemaining",
        "XamPlayToCancelGetRequest",
        "XamPlayToCompleteRequest",
        "XamPlayToGetRequest",
        "XamPlayToRegister",
        "XamPlayToReportPlaybackState",
        "XamPlayToUnregister",
        "XamPmdIdentify",
        "XamPmdReadReport",
        "XamPmdSendCommand",
        "XamPngDecode",
        "XamPngEncode",
        "XamPngEncodeEx",
        "XamPrepareGamerTiles",
        "XamProfileClose",
        "XamProfileControlPec",
        "XamProfileCreate",
        "XamProfileCreateEnumerator",
        "XamProfileDelete",
        "XamProfileEnumerate",
        "XamProfileFindAccount",
        "XamProfileGetCachedWindowsLiveEmail",
        "XamProfileGetCreationStatus",
        "XamProfileGetLastSync",
        "XamProfileGetLiveLegalLocale",
        "XamProfileGetLocalTitleCount",
        "XamProfileIsSaveWindowsLiveCredsEnabled",
        "XamProfileLoadAccountInfo",
        "XamProfileLoadWindowsLiveCredentials",
        "XamProfileOpen",
        "XamProfileRecoverTitle",
        "XamProfileRenameAccount",
        "XamProfileSaveAccountInfo",
        "XamProfileSaveWindowsLiveCredentials",
        "XamProfileSetCachedWindowsLiveEmail",
        "XamProfileSetSaveWindowsLiveCredsEnabled",
        "XamPushBackURI",
        "XamQueryLiveHiveA",
        "XamQueryLiveHiveW",
        "XamQueryTimeZoneInformation",
        "XamRamDriveCreate",
        "XamRamDriveDestroy",
        "XamReadBiometricData",
        "XamReadGameTileImage",
        "XamReadImage",
        "XamReadString",
        "XamReadStrings",
        "XamReadTile",
        "XamReadTileEx",
        "XamReadTileToTexture",
        "XamReadTileToTextureEx",
        "XamRegisterSMCNotification",
        "XamRegisterScreenSaverCallback",
        "XamRegisterSysApp",
        "XamReleaseCameraPreviewStuff",
        "XamReloadSysApp",
        "XamReminderClearCache",
        "XamReminderClearItems",
        "XamReminderGetItems",
        "XamReminderGetModifiedTime",
        "XamReminderGetNextItem",
        "XamReminderItemAdd",
        "XamReminderItemRemove",
        "XamRenderCameraPreviewStuff",
        "XamReportKinectSettingsChangedEvent",
        "XamReportTLSConnect",
        "XamRequestToken",
        "XamResetInactivity",
        "XamResolveURI",
        "XamRestartTitleLoadAfterUpdate",
        "XamResumeUpdaterUI",
        "XamSendMessageToLoadedApps",
        "XamSessionCreateHandle",
        "XamSessionRefObjByHandle",
        "XamSetActiveDashAppInfo",
        "XamSetAutomation",
        "XamSetClosedCaptioningState",
        "XamSetConsoleFriendlyName",
        "XamSetCountry",
        "XamSetCurrentTitleDash",
        "XamSetDashBackstackData",
        "XamSetDashContext",
        "XamSetDashContextEx",
        "XamSetDvrStorage",
        "XamSetHudContext",
        "XamSetInactivityTime",
        "XamSetInactivityTimeFromConfig",
        "XamSetLastActiveUserData",
        "XamSetPowerMode",
        "XamSetProfileReadTestHook",
        "XamSetSecurityViolationDetected",
        "XamSetStagingMode",
        "XamSetTimeZoneInformation",
        "XamSetUserNeedTFA",
        "XamSetUserPresetWindowsLiveCreds",
        "XamSetUserShowMessengerFriends",
        "XamSetupCameraPreviewStuff",
        "XamSetupTexture",
        "XamShouldThrottleAccountInfoCall",
        "XamShowAchievementDetailsUI",
        "XamShowAchievementsUIEx",
        "XamShowAndWaitForMessageBoxEx",
        "XamShowAvatarAwardGamesUI",
        "XamShowAvatarAwardsUI",
        "XamShowAvatarMiniCreatorUI",
        "XamShowBadDiscErrorUI",
        "XamShowBeaconsUI",
        "XamShowBrandedKeyboardUI",
        "XamShowChangeGamerTileUI",
        "XamShowCommunitySessionsUI",
        "XamShowComplaintUI",
        "XamShowCreateProfileUI",
        "XamShowCreateProfileUIEx",
        "XamShowCsvTransitionUI",
        "XamShowCustomMessageComposeUI",
        "XamShowCustomPlayerListUI",
        "XamShowDirectAcquireUI",
        "XamShowDirtyDiscErrorUI",
        "XamShowEditProfileUI",
        "XamShowFirstRunWelcomeUI",
        "XamShowFitnessBodyProfileUI",
        "XamShowFitnessClearUI",
        "XamShowFitnessWarnAboutPrivacyUI",
        "XamShowFitnessWarnAboutTimeUI",
        "XamShowFofUI",
        "XamShowForcedNameChangeUI",
        "XamShowFriendRequestUI",
        "XamShowFriendsUIp",
        "XamShowGameInviteUI",
        "XamShowGameVoiceChannelUI",
        "XamShowGamerCardUIForXUID",
        "XamShowGamerCardUIForXUIDp",
        "XamShowGamesUI",
        "XamShowGenericOnlineAppUI",
        "XamShowGoldUpgradeUI",
        "XamShowGraduateUserUI",
        "XamShowGuideUI",
        "XamShowJoinPartyUI",
        "XamShowJoinSessionByIdInProgressUI",
        "XamShowJoinSessionInProgressUI",
        "XamShowKeyboardUIMessenger",
        "XamShowLiveSignupUI",
        "XamShowLiveUpsellUI",
        "XamShowLiveUpsellUIEx",
        "XamShowMarketplaceDownloadItemsUI",
        "XamShowMarketplaceGetOrderReceipts",
        "XamShowMarketplacePurchaseOrderUI",
        "XamShowMarketplacePurchaseOrderUIEx",
        "XamShowMarketplaceUIEx",
        "XamShowMessageBox",
        "XamShowMessageBoxUIEx",
        "XamShowMessageComposeUI",
        "XamShowMessagesUI",
        "XamShowMessagesUIEx",
        "XamShowMessengerUI",
        "XamShowMultiplayerUpgradeUI",
        "XamShowNetworkStorageSyncUI",
        "XamShowNuiAchievementsUI",
        "XamShowNuiCommunitySessionsUI",
        "XamShowNuiControllerRequiredUI",
        "XamShowNuiDeviceSelectorUI",
        "XamShowNuiDirtyDiscErrorUI",
        "XamShowNuiFriendRequestUI",
        "XamShowNuiFriendsUI",
        "XamShowNuiGameInviteUI",
        "XamShowNuiGamerCardUIForXUID",
        "XamShowNuiGamesUI",
        "XamShowNuiGuideUI",
        "XamShowNuiHardwareRequiredUI",
        "XamShowNuiJoinSessionInProgressUI",
        "XamShowNuiMarketplaceDownloadItemsUI",
        "XamShowNuiMarketplaceUI",
        "XamShowNuiMessageBoxUI",
        "XamShowNuiMessagesUI",
        "XamShowNuiPartyUI",
        "XamShowNuiSigninUI",
        "XamShowNuiTroubleshooterUI",
        "XamShowNuiVideoRichPresenceUI",
        "XamShowOptionalMediaUpdateRequiredUI",
        "XamShowOptionalMediaUpdateRequiredUIEx",
        "XamShowOptionsUI",
        "XamShowPamUI",
        "XamShowPartyInviteUI",
        "XamShowPartyJoinInProgressUI",
        "XamShowPartyUI",
        "XamShowPasscodeVerifyUI",
        "XamShowPasscodeVerifyUIEx",
        "XamShowPaymentOptionsUI",
        "XamShowPersonalizationUI",
        "XamShowPlayerReviewUI",
        "XamShowPlayersUI",
        "XamShowPrivateChatInviteUI",
        "XamShowQuickChatUI",
        "XamShowQuickChatUIp",
        "XamShowQuickLaunchUI",
        "XamShowRecentMessageUI",
        "XamShowRecentMessageUIEx",
        "XamShowReputationUI",
        "XamShowSigninUIEx",
        "XamShowSigninUIp",
        "XamShowSignupCreditCardUI",
        "XamShowSocialPostUI",
        "XamShowStorePickerUI",
        "XamShowTFAUI",
        "XamShowTermsOfUseUI",
        "XamShowUpdaterUI",
        "XamShowVideoChatInviteUI",
        "XamShowVideoRichPresenceUI",
        "XamShowVoiceMailUI",
        "XamShowVoiceSettingsUI",
        "XamShowWhatsOnUI",
        "XamShowWordRegisterUI",
        "XamShutdown",
        "XamSwapCancel",
        "XamSwapDisc",
        "XamSysUiDisableAutoClose",
        "XamSystemUpdateInstallLocal",
        "XamSystemUpdaterLogon",
        "XamTaskCancel",
        "XamTaskCancelWaitAndCloseWaitTask",
        "XamTaskCloseHandle",
        "XamTaskCreateQueue",
        "XamTaskCreateQueueEx",
        "XamTaskGetAttributes",
        "XamTaskGetCompletionStatus",
        "XamTaskGetCurrentTask",
        "XamTaskGetStatus",
        "XamTaskModify",
        "XamTaskQueryProperty",
        "XamTaskReschedule",
        "XamTaskSchedule",
        "XamTaskSetCancelSubTasks",
        "XamTaskShouldExit",
        "XamTaskWaitOnCompletion",
        "XamTerminateTitleForUpdate",
        "XamTestShowNuiTroubleshooterUI",
        "XamUIThreadDisableFontPatching",
        "XamUIThreadEnableFontPatching",
        "XamUniSortCmpString",
        "XamUnloadExtraAVCodecs2",
        "XamUnloadSysApp",
        "XamUnregisterSysApp",
        "XamUpdateAllocateExtenderBuffer",
        "XamUpdateAttachExtenderInstance",
        "XamUpdateChainPass3FromPass2",
        "XamUpdateEtxLogUpdateTaskFailure",
        "XamUpdateEtxLogUpdateTaskStart",
        "XamUpdateEtxLogUpdateTaskSuccess",
        "XamUpdateFinish",
        "XamUpdateGetBaseSystemVersion",
        "XamUpdateGetChainMarker",
        "XamUpdateGetCurrentSystemVersion",
        "XamUpdateGetData",
        "XamUpdateGetExtenderInstance",
        "XamUpdateGetProgress",
        "XamUpdateGetTitleUpdateSizeThreshold",
        "XamUpdateStart",
        "XamUserAddRecentPlayer",
        "XamUserAllowedToPostToSocialNetwork",
        "XamUserContentRestrictionCheckAccess",
        "XamUserContentRestrictionGetFlags",
        "XamUserContentRestrictionGetRating",
        "XamUserCreateAvatarAssetEnumerator",
        "XamUserCreatePlayerEnumerator",
        "XamUserCreateTitlesPlayedEnumerator",
        "XamUserFlushLogonQueue",
        "XamUserGetAge",
        "XamUserGetAgeGroup",
        "XamUserGetDeviceContext",
        "XamUserGetDeviceId",
        "XamUserGetOnlineCountryFromXUID",
        "XamUserGetOnlineLanguageFromXUID",
        "XamUserGetOnlineXUIDFromOfflineXUID",
        "XamUserGetReportingInfo",
        "XamUserGetSubscriptionType",
        "XamUserGetUserTenure",
        "XamUserGetUsersMissingAvatars",
        "XamUserGetXUIDForTFA",
        "XamUserInvalidateProfileSetting",
        "XamUserIsLogonPreviewModeEnabled",
        "XamUserIsPartialProfile",
        "XamUserIsUnsafeProgrammingAllowed",
        "XamUserLockLogonPreviewMode",
        "XamUserLogon",
        "XamUserLogonEx",
        "XamUserLookupDevice",
        "XamUserNuiBind",
        "XamUserNuiEnableBiometric",
        "XamUserNuiGetEnrollmentIndex",
        "XamUserNuiGetUserIndex",
        "XamUserNuiGetUserIndexForBind",
        "XamUserNuiGetUserIndexForSignin",
        "XamUserNuiIsBiometricEnabled",
        "XamUserNuiUnbind",
        "XamUserOverrideBindingCallbacks",
        "XamUserOverrideDeviceBindings",
        "XamUserOverrideGlobalState",
        "XamUserOverrideUserInfo",
        "XamUserPrefetchProfileSettings",
        "XamUserProfileSync",
        "XamUserReadProfileSettingsEx",
        "XamUserReadUserPreference",
        "XamUserResetSubscriptionType",
        "XamUserUnlockLogonPreviewMode",
        "XamUserUpdateRecentPlayer",
        "XamUserValidateAvatarManifest",
        "XamUserWriteUserPreference",
        "XamValidateCountry",
        "XamVerifyPasscode",
        "XamVerifyXSignerSignature",
        "XamVoiceCreate",
        "XamVoiceDisableMicArray",
        "XamVoiceGetBatteryStatus",
        "XamVoiceGetDirectionalData",
        "XamVoiceGetMicArrayAudio",
        "XamVoiceGetMicArrayAudioEx",
        "XamVoiceGetMicArrayFilenameDesc",
        "XamVoiceGetMicArrayStatus",
        "XamVoiceGetMicArrayUnderrunStatus",
        "XamVoiceIsActiveProcess",
        "XamVoiceMuteMicArray",
        "XamVoiceRecordUserPrivileges",
        "XamVoiceSetAudioCaptureRoutine",
        "XamVoiceSetMicArrayBeamAngle",
        "XamVoiceSetMicArrayIdleUsers",
        "XamVoiceSubmitPacket",
        "XamWaitForNSAL",
        "XamWebInstrumentationCreateReport",
        "XamWebInstrumentationCreateSampledReport",
        "XamWebInstrumentationDestroyReport",
        "XamWebInstrumentationGetURL",
        "XamWebInstrumentationGetURLEx",
        "XamWebInstrumentationSendReport",
        "XamWebInstrumentationSetUserVar",
        "XamWebInstrumentationSetUserVarNoEscape",
        "XamWriteBiometricData",
        "XamWriteGamerTile",
        "XamWriteGamerTileEx",
        "XamWriteTile",
        "XamXStudioRequest",
        "XamXgiBlobTrackerSetMockInfo",
        "XamXlfsInitializeUploadQueue",
        "XamXlfsInitializeUploadQueueWithTestHooks",
        "XamXlfsMountUploadQueueInstance",
        "XamXlfsNotifyContentDeletion",
        "XamXlfsUninitializeUploadQueue",
        "XamXlfsUnmountUploadQueueInstance",
        "XamXtwManagerDecrement",
        "XamXtwManagerDeleteDataFile",
        "XamXtwManagerGetDataFilePath",
        "XamXtwManagerGetId",
        "XamXtwManagerGetValue",
        "XamXtwManagerGetVariableCount",
        "XamXtwManagerIncrement",
        "XamXtwManagerLoad",
        "XamXtwManagerResetAll",
        "XamXtwManagerResetValue",
        "XamXtwManagerSave",
        "XamXtwManagerSetValue",
        "XampCallXAccountTransitionStoredValuePointsToCurrency",
        "XampDemandUpdateCheckOnlineManifestChanged",
        "XampDemandUpdateGetAttributes",
        "XampDemandUpdateGetExtendedAttributes",
        "XampDemandUpdateGetInstance",
        "XampDemandUpdateGetManifestLocalPath",
        "XampDemandUpdateIsRefreshTestFlagSet",
        "XampDemandUpdateRefreshManifest",
        "XampDemandUpdateRefreshManifestDuringLogon",
        "XampDemandUpdateRunCacheCleaner",
        "XampDemandUpdateSetRefreshTestFlags",
        "XampFitnessLetFireAndForgetsCatchUpInternal",
        "XampHeapGetCount",
        "XampHeapGetInfo",
        "XampKioskIsSimulationMode",
        "XampKioskSetTestMock",
        "XampSetMockCallXAccountTransitionStoredValuePointsToCurrency",
        "XampSetOmnitureCallbackFunction",
        "XampSetSamplingRandomValue",
        "XampSystemInput",
        "XampWebInstrumentationSetProfileCounts",
        "XampXAuthGetTitleBuffer",
        "XampXAuthIsLocalSocketAllowed",
        "XampXAuthShutdown",
        "XampXAuthStartup",
        "XapiDirectoryInformationToFindData",
        "XapiFormatObjectAttributes",
        "XapiFormatTimeOut",
        "XapipCreateThread",
        "XapipGetLocale",
        "XdfCacheItem",
        "XdfCancelRequest",
        "XdfGetExpectedDownloadSize",
        "XdfGetItem",
        "XdfInitialize",
        "XdfLaunchNewImageFromCache",
        "XdfLoadXex",
        "XdfLoadXexFromCache",
        "XdfResumeDelayedItem",
        "XdfShutdown",
        "XeCryptAesCbc",
        "XeCryptAesCbcDecrypt",
        "XeCryptAesCbcEncrypt",
        "XeCryptAesCbcMac",
        "XeCryptAesCreateKeySchedule",
        "XeCryptAesCtr",
        "XeCryptAesDecryptOne",
        "XeCryptAesDmMac",
        "XeCryptAesEcb",
        "XeCryptAesEncryptOne",
        "XeCryptAesKey",
        "XeCryptBnDw_Copy",
        "XeCryptBnDw_SwapLeBe",
        "XeCryptBnDw_Zero",
        "XeCryptBnQwNeCompare",
        "XeCryptBnQw_Copy",
        "XeCryptBnQw_SwapDwQw",
        "XeCryptBnQw_SwapDwQwLeBe",
        "XeCryptBnQw_SwapLeBe",
        "XeCryptBnQw_Zero",
        "XeCryptSha224Init",
        "XeCryptSha256",
        "XeCryptSha256Final",
        "XeCryptSha256Init",
        "XeCryptSha256Update",
        "XeCryptSha384",
        "XeCryptSha384Final",
        "XeCryptSha384Init",
        "XeCryptSha384Update",
        "XeCryptSha512",
        "XeCryptSha512Final",
        "XeCryptSha512Init",
        "XeCryptSha512Update",
        "XeKeysAesCbc",
        "XeKeysAesCbcUsingKey",
        "XeKeysConsolePrivateKeySign",
        "XeKeysConsoleSignatureVerification",
        "XeKeysDes2Cbc",
        "XeKeysDes2CbcUsingKey",
        "XeKeysDesCbc",
        "XeKeysDesCbcUsingKey",
        "XeKeysDvdAuthAP25GetTableVersion",
        "XeKeysDvdAuthAP25InstallTable",
        "XeKeysDvdAuthExActivate",
        "XeKeysDvdAuthExInstall",
        "XeKeysDvdAuthExSave",
        "XeKeysExGetKey",
        "XeKeysExSaveKeyVault",
        "XeKeysExSetKey",
        "XeKeysExecute",
        "XeKeysFcrtLoad",
        "XeKeysFcrtSave",
        "XeKeysFcrtSet",
        "XeKeysGeneratePrivateKey",
        "XeKeysGenerateRandomKey",
        "XeKeysGetConsoleCertificate",
        "XeKeysGetConsoleID",
        "XeKeysGetConsoleType",
        "XeKeysGetDigest",
        "XeKeysGetFactoryChallenge",
        "XeKeysGetKey",
        "XeKeysGetKeyProperties",
        "XeKeysGetMediaID",
        "XeKeysGetProtectedFlag",
        "XeKeysGetStatus",
        "XeKeysGetTruncatedSecondaryConsoleId",
        "XeKeysGetUpdateSequence",
        "XeKeysGetVersions",
        "XeKeysHmacSha",
        "XeKeysHmacShaUsingKey",
        "XeKeysInitializeFuses",
        "XeKeysLoadKeyVault",
        "XeKeysLockSystemUpdate",
        "XeKeysObfuscate",
        "XeKeysObfuscateEx",
        "XeKeysObscureKey",
        "XeKeysQwNeRsaPrvCrypt",
        "XeKeysRevokeIsDeviceRevoked",
        "XeKeysRevokeSaveSettings",
        "XeKeysRevokeUpdateDynamic",
        "XeKeysSaveBootLoader",
        "XeKeysSaveBootLoaderEx",
        "XeKeysSaveKeyVault",
        "XeKeysSaveSystemUpdate",
        "XeKeysSecurityGetActivated",
        "XeKeysSecurityGetDetected",
        "XeKeysSecurityInitialize",
        "XeKeysSecurityLoadSettings",
        "XeKeysSecuritySaveSettings",
        "XeKeysSecuritySetActivated",
        "XeKeysSecuritySetDetected",
        "XeKeysSecuritySetStat",
        "XeKeysSetFactoryResponse",
        "XeKeysSetKey",
        "XeKeysSetProtectedFlag",
        "XeKeysSetRevocationList",
        "XeKeysUnObfuscate",
        "XeKeysUnObfuscateEx",
        "XeKeysVerifyPIRSSignature",
        "XeKeysVerifyRSASignature",
        "XexActivationGetNonce",
        "XexActivationSetLicense",
        "XexActivationVerifyOwnership",
        "XexCommitCodeBuffer",
        "XexDisableVerboseDbgPrint",
        "XexGetModuleImportVersions",
        "XexGetModuleSection",
        "XexImportTraceEnable",
        "XexLoadExecutable",
        "XexLoadImage",
        "XexLoadImageFromMemory",
        "XexLoadImageHeaders",
        "XexPcToFileHeader",
        "XexRegisterPatchDescriptor",
        "XexRegisterUsermodeModule",
        "XexReserveCodeBuffer",
        "XexSendDeferredNotifications",
        "XexSetExecutablePrivilege",
        "XexSetLastKdcTime",
        "XexShimDisable",
        "XexShimEnable",
        "XexShimEntryDisable",
        "XexShimEntryEnable",
        "XexShimEntryRegister",
        "XexShimLock",
        "XexStartExecutable",
        "XexTitleHash",
        "XexTitleHashClose",
        "XexTitleHashContinue",
        "XexTitleHashOpen",
        "XexTransformImageKey",
        "XexUnloadImage",
        "XexUnloadImageAndExitThread",
        "XexUnloadTitleModules",
        "XexVerifyImageHeaders",
        "XnpGetXwppMemoryLogSnapshot",
        "XnpGetXwppRuntimeFilter",
        "XuiAlloc",
        "XuiControlSetItemAssociation",
        "XuiCopyString",
        "XuiDefault_EmptyString",
        "XuiDefault_False",
        "XuiDefault_IntegerZero",
        "XuiDefault_True",
        "XuiFree",
        "XuiRealloc",
        "__C_specific_handler",
        "_scprintf",
        "_scwprintf",
        "_snprintf",
        "_snwprintf",
        "_vscprintf",
        "_vscwprintf",
        "_vsnprintf",
        "_vsnwprintf",
        "lstrcatA",
        "lstrcatW",
        "lstrcpyA",
        "lstrcpyW",
        "lstrcpynA",
        "lstrcpynW",
        "lstrlenA",
        "lstrlenW",
        "sprintf",
        "swprintf",
        "vsprintf",
        "vswprintf",
        "wsprintfA",
        "wsprintfW",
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
 * Handles: 0xF8000000 + slot*4. File roots: game data
 * $APPLEX360_GAME_DIR (default ".", read-only bundle; CdRom0/
 * game:/d: map onto it, $APPLEX360_SAVE_DIR/overlay/ copy wins)
 * and writable $APPLEX360_SAVE_DIR (cache:/hdd:/usb:/update:/
 * Harddisk0\Partition1; fallback game root when unset). */
#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <limits.h>
#include <dirent.h>
#include <strings.h>
#include <sys/statvfs.h>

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
/* Pool/physical/stack arena inside the 64KiB-page virtual window.
 * Real HW has 512MiB physical total; virtual space is far larger
 * (4KiB window 0x00000000-0x3FFFFFFF, 64KiB window
 * 0x40000000-0x7EFFFFFF). NtAllocateVirtualMemory is served by the
 * VM manager below, NOT this arena: beta-91 Deadpool faulted at
 * 0x60002000 (arena end + 0x2000) because reserve/commit requests
 * were squeezed into / failed against this 512MiB bump heap. */
#define HLE_HEAP_BASE 0x40000000u
#define HLE_HEAP_SIZE (512u * 1024u * 1024u)
static pthread_mutex_t hle_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t hle_heap_next = 0;   /* offset into arena */
static uint32_t hle_free_list = 0;   /* guest addr of free block hdr */
static uint8_t *hle_base = NULL;

/* ---- guest virtual memory manager ------------------------------- */
/* Reserved/committed bitmaps at 4KiB granularity over the whole
 * 4GiB guest space. MEM_RESERVE costs no pages; MEM_COMMIT
 * mprotects RW and zeroes only newly committed pages (re-commit
 * must never wipe live data). Host page is 16KiB on iPhone, so
 * commit/decommit host-rounds: neighbours may become mapped, the
 * bitmap stays the guest-visible truth. */
#define HLE_VM_PAGES (1u << 20)
static uint8_t hle_vm_reserved[HLE_VM_PAGES / 8];
static uint8_t hle_vm_committed[HLE_VM_PAGES / 8];
static int hle_vm_bit(const uint8_t *map, uint32_t page) {
    return (map[page >> 3] >> (page & 7)) & 1;
}
static void hle_vm_set(uint8_t *map, uint32_t page, int on) {
    if (on) map[page >> 3] |= (uint8_t)(1u << (page & 7));
    else map[page >> 3] &= (uint8_t)~(1u << (page & 7));
}
/* Caller holds hle_lock. addr/size are 4KiB-page aligned. */
static void hle_vm_mark(uint32_t addr, uint64_t size,
                        int reserved, int committed) {
    uint32_t page = addr >> 12, n = (uint32_t)(size >> 12), i;
    for (i = 0; i < n && page + i < HLE_VM_PAGES; i++) {
        if (reserved >= 0)
            hle_vm_set(hle_vm_reserved, page + i, reserved);
        if (committed >= 0)
            hle_vm_set(hle_vm_committed, page + i, committed);
    }
}
static int hle_vm_any_reserved(uint32_t addr, uint64_t size) {
    uint32_t page = addr >> 12, n = (uint32_t)(size >> 12), i;
    for (i = 0; i < n && page + i < HLE_VM_PAGES; i++)
        if (hle_vm_bit(hle_vm_reserved, page + i)) return 1;
    return 0;
}
static int hle_vm_all_reserved(uint32_t addr, uint64_t size) {
    uint32_t page = addr >> 12, n = (uint32_t)(size >> 12), i;
    for (i = 0; i < n && page + i < HLE_VM_PAGES; i++)
        if (!hle_vm_bit(hle_vm_reserved, page + i)) return 0;
    return n > 0;
}
/* First-fit free run in [lo,hi); 0 when none. Caller holds lock. */
static uint32_t hle_vm_find(uint32_t lo, uint32_t hi, uint64_t size,
                            uint32_t align, uint32_t zero_bits) {
    uint64_t cap = 0x100000000ull, addr;
    if (zero_bits && zero_bits < 32)
        cap = 1ull << (32 - zero_bits);
    if (hi > cap) hi = (uint32_t)cap;
    for (addr = lo; addr + size <= hi; addr += align) {
        if (!hle_vm_any_reserved((uint32_t)addr, size))
            return (uint32_t)addr;
    }
    return 0;
}
/* Allocation regions: ownership boundaries for VM ranges.
 * Bitmaps alone cannot tell two adjacent allocations apart, so
 * a duplicate reserve, an over-wide release, or a size-0
 * release walked straight into the neighbour and host-unmapped
 * live memory (beta-97: NtFree 0x60000000/0x840000 RELEASE,
 * then SIGBUS at 0x600672cc inside the range). Every
 * NtAllocate-created reservation is one region; commit inside
 * a region creates none; release must stay inside one region
 * (Xbox ReleaseRange) or name its exact base (size 0).
 * Caller holds hle_lock for all helpers. */
#define HLE_VM_REGIONS 4096
typedef struct { uint32_t base, size, protect; uint8_t used; }
    HleVmRegion;
static HleVmRegion hle_vm_regions[HLE_VM_REGIONS];
static HleVmRegion *hle_vm_region_at(uint32_t addr) {
    int i;
    for (i = 0; i < HLE_VM_REGIONS; i++) {
        HleVmRegion *r = &hle_vm_regions[i];
        if (r->used && addr >= r->base
            && (uint64_t)addr < (uint64_t)r->base + r->size)
            return r;
    }
    return NULL;
}
static int hle_vm_region_overlap(uint32_t addr, uint64_t size) {
    int i;
    for (i = 0; i < HLE_VM_REGIONS; i++) {
        HleVmRegion *r = &hle_vm_regions[i];
        if (r->used && (uint64_t)addr < (uint64_t)r->base + r->size
            && (uint64_t)r->base < (uint64_t)addr + size)
            return 1;
    }
    return 0;
}
static int hle_vm_region_add(uint32_t base, uint64_t size,
                             uint32_t protect) {
    int i;
    if (!size || size > 0xFFFFFFFFull) return -1;
    for (i = 0; i < HLE_VM_REGIONS; i++) {
        if (!hle_vm_regions[i].used) {
            hle_vm_regions[i].base = base;
            hle_vm_regions[i].size = (uint32_t)size;
            hle_vm_regions[i].protect = protect;
            hle_vm_regions[i].used = 1;
            return 0;
        }
    }
    return -1;
}
/* Remove [addr,addr+size) from region r (trim or split).
 * Caller verified the range is inside r. 0 on success. */
static int hle_vm_region_release(HleVmRegion *r, uint32_t addr,
                                 uint64_t size) {
    uint64_t rlo = r->base, rhi = rlo + r->size;
    uint64_t lo = addr, hi = lo + size;
    if (lo <= rlo && hi >= rhi) { r->used = 0; r->size = 0; return 0; }
    if (lo <= rlo) {
        r->base = (uint32_t)hi;
        r->size = (uint32_t)(rhi - hi);
        return 0;
    }
    if (hi >= rhi) { r->size = (uint32_t)(lo - rlo); return 0; }
    /* Middle: keep head in r, tail needs a new slot. */
    if (hle_vm_region_add((uint32_t)hi, rhi - hi, r->protect) != 0)
        return -1;
    r->size = (uint32_t)(lo - rlo);
    return 0;
}
static uint64_t hle_vm_title_reserved(void) {
    uint64_t total = 0;
    int i;
    for (i = 0; i < HLE_VM_REGIONS; i++)
        if (hle_vm_regions[i].used) total += hle_vm_regions[i].size;
    return total;
}
/* mprotect [addr,addr+size) RW (host-rounded) and zero newly
 * committed guest pages outside the heap/image/system ranges.
 * Caller holds hle_lock. 0 on success. */
static int hle_vm_host_prot(uint32_t protect) {
    /* PAGE_NOACCESS 0x01, PAGE_READONLY 0x02, PAGE_EXECUTE_READ
     * 0x20 -> no write; everything else guest-writable. Host
     * exec is never granted: guest code is translated ARM64. */
    protect &= ~0x600u; /* PAGE_NOCACHE / PAGE_WRITECOMBINE */
    if (protect == 0x01u) return PROT_NONE;
    if (protect == 0x02u || protect == 0x20u) return PROT_READ;
    return PROT_READ | PROT_WRITE;
}
static int hle_vm_commit(uint8_t *base, uint32_t addr, uint64_t size,
                         uint32_t protect) {
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t start, end;
    uint32_t p, n, i;
    if (page <= 0) page = 4096;
    start = (uintptr_t)(base + addr) & ~((uintptr_t)page - 1);
    end = (uintptr_t)(base + addr + size + page - 1)
          & ~((uintptr_t)page - 1);
    if (mprotect((void *)start, end - start,
                 PROT_READ | PROT_WRITE) != 0)
        return -1;
    p = addr >> 12;
    n = (uint32_t)(size >> 12);
    for (i = 0; i < n && p + i < HLE_VM_PAGES; i++) {
        uint32_t va = (p + i) << 12;
        if (!hle_vm_bit(hle_vm_committed, p + i)
            && va < 0x70000000u
            && !(va >= HLE_HEAP_BASE
                 && va < HLE_HEAP_BASE + HLE_HEAP_SIZE))
            memset(base + va, 0, 0x1000);
    }
    hle_vm_mark(addr, size, 1, 1);
    /* Apply requested protection after zeroing (zeroing needs
     * RW). Host-page rounding can widen this to neighbours in
     * the same 16KiB host page — bitmap remains guest truth. */
    if (hle_vm_host_prot(protect) != (PROT_READ | PROT_WRITE)
        && mprotect((void *)start, end - start,
                    hle_vm_host_prot(protect)) != 0)
        return -1;
    return 0;
}
/* Decommit/release virtual-window pages: discard host pages that
 * are fully covered (mmap MAP_FIXED PROT_NONE), clear bitmap.
 * Heap/image/system pages are never unmapped here. Lock held. */
static void hle_vm_unmap_seg(uint8_t *base, uint64_t lo,
                             uint64_t hi, long page) {
    uint64_t mlo, mhi;
    if (hi > 0x70000000ull) hi = 0x70000000ull;
    if (hi <= lo) return;
    mlo = (lo + page - 1) & ~((uint64_t)page - 1);
    mhi = hi & ~((uint64_t)page - 1);
    if (mhi > mlo)
        mmap(base + mlo, (size_t)(mhi - mlo), PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
}
static void hle_vm_unmap(uint8_t *base, uint32_t addr, uint64_t size,
                         int release) {
    long page = sysconf(_SC_PAGESIZE);
    uint64_t lo = addr, hi = addr + size;
    uint64_t heap_lo = HLE_HEAP_BASE;
    uint64_t heap_hi = HLE_HEAP_BASE + HLE_HEAP_SIZE;
    if (page <= 0) page = 4096;
    /* Host-unmap only the parts outside the heap arena; the old
     * clip only handled lo-inside-heap and unmapped the whole
     * arena for a range crossing it from below. */
    if (lo < heap_lo)
        hle_vm_unmap_seg(base, lo, hi < heap_lo ? hi : heap_lo, page);
    if (hi > heap_hi)
        hle_vm_unmap_seg(base, lo > heap_hi ? lo : heap_hi, hi, page);
    hle_vm_mark(addr, size, release ? 0 : -1, 0);
    hle_vm_mark(HLE_HEAP_BASE, HLE_HEAP_SIZE, 1, 1);
}

static void hle_ensure_heap(uint8_t *base) {
    long page;
    uintptr_t start, end;
    if (hle_base == base && hle_heap_next) return;
    page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 4096;
    start = (uintptr_t)(base + HLE_HEAP_BASE)
            & ~((uintptr_t)page - 1);
    end = (uintptr_t)(base + HLE_HEAP_BASE + HLE_HEAP_SIZE);
    if (mprotect((void *)start, end - start,
                 PROT_READ | PROT_WRITE) != 0) {
        fprintf(stderr, "[applex360] HLE heap commit failed\n");
        abort();
    }
    hle_base = base;
    if (!hle_heap_next) hle_heap_next = 0x1000;
    hle_vm_mark(HLE_HEAP_BASE, HLE_HEAP_SIZE, 1, 1);
}
/* Block header (32 bytes before payload, BE words):
 * magic, payload_size, tag, next_free, capacity. The header space
 * is reserved in bump accounting: previously it overwrote the
 * previous allocation's last 32 payload bytes on every alloc. */
#define HLE_MAGIC 0xA360B10Cu
static uint32_t hle_alloc(uint8_t *base, uint32_t size, uint32_t tag,
                          uint32_t align) {
    uint32_t prev_hdr, hdr;
    if (align < 16) align = 16;
    if ((align & (align - 1)) || align > 0x100000u) {
        fprintf(stderr, "[applex360] hle_alloc bad align=0x%x "
                        "size=0x%x\n", align, size);
        return 0;
    }
    if (size == 0) size = 16;
    pthread_mutex_lock(&hle_lock);
    hle_ensure_heap(base);
    /* First-fit free list (capacity kept across reuse). */
    prev_hdr = 0;
    hdr = hle_free_list;
    while (hdr) {
        uint32_t cap = PPC_LOAD32(base, hdr + 16);
        uint32_t next = PPC_LOAD32(base, hdr + 12);
        if (cap >= size && ((hdr + 32) & (align - 1)) == 0) {
            if (prev_hdr) PPC_STORE32(base, prev_hdr + 12, next);
            else hle_free_list = next;
            PPC_STORE32(base, hdr, HLE_MAGIC);
            PPC_STORE32(base, hdr + 4, size);
            PPC_STORE32(base, hdr + 8, tag);
            PPC_STORE32(base, hdr + 12, 0);
            memset(base + hdr + 32, 0, size);
            pthread_mutex_unlock(&hle_lock);
            return hdr + 32;
        }
        prev_hdr = hdr;
        hdr = next;
    }
    {
        uint64_t off = ((uint64_t)hle_heap_next + 32 + align - 1)
                       & ~((uint64_t)align - 1);
        uint64_t total = off + (((uint64_t)size + 15) & ~15ull);
        uint32_t payload;
        if (total > HLE_HEAP_SIZE) {
            fprintf(stderr, "[applex360] hle_alloc FAILED "
                            "size=0x%x align=0x%x tag=0x%x "
                            "heapNext=0x%x/%u\n",
                    size, align, tag, hle_heap_next,
                    HLE_HEAP_SIZE);
            pthread_mutex_unlock(&hle_lock);
            return 0;
        }
        payload = HLE_HEAP_BASE + (uint32_t)off;
        hle_heap_next = (uint32_t)total;
        PPC_STORE32(base, payload - 32, HLE_MAGIC);
        PPC_STORE32(base, payload - 28, size);
        PPC_STORE32(base, payload - 24, tag);
        PPC_STORE32(base, payload - 20, 0);
        PPC_STORE32(base, payload - 16,
                    (uint32_t)(((uint64_t)size + 15) & ~15ull));
        memset(base + payload, 0, size);
        pthread_mutex_unlock(&hle_lock);
        return payload;
    }
}
static int hle_free(uint8_t *base, uint32_t ptr) {
    if (!ptr) return 1;
    if (ptr < HLE_HEAP_BASE + 32
        || ptr >= HLE_HEAP_BASE + HLE_HEAP_SIZE) return 0;
    pthread_mutex_lock(&hle_lock);
    /* Double-free would insert the block twice -> free-list
     * cycle -> hle_alloc spins forever holding hle_lock.
     * Clear the magic so a second free is refused. */
    if (PPC_LOAD32(base, ptr - 32) != HLE_MAGIC) {
        pthread_mutex_unlock(&hle_lock);
        return 0;
    }
    PPC_STORE32(base, ptr - 32, 0);
    PPC_STORE32(base, ptr - 20, hle_free_list);
    hle_free_list = ptr - 32;
    pthread_mutex_unlock(&hle_lock);
    return 1;
}
static uint32_t hle_alloc_size(uint8_t *base, uint32_t ptr) {
    if (!ptr || ptr < HLE_HEAP_BASE + 32
        || ptr >= HLE_HEAP_BASE + HLE_HEAP_SIZE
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
    uint8_t *enum_items; /* host buffer of BE items (enumerators) */
    int enum_count, enum_index, enum_item_size;
    void *owner; /* mutant owner thread (pthread_self) */
} HleObject;
#define HLE_MAX_OBJECTS 4096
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
/* NT timeout -> relative ns: -1 infinite, 0 poll, else ns.
 * Negative = relative 100ns; positive = absolute NT system time
 * (100ns since 1601, ~1.3e17 today). Treating absolute as
 * relative overflowed int64 in *100, produced an invalid
 * deadline, pthread_cond_timedwait returned EINVAL, and the
 * wait loop spun at 100% CPU holding/starving hle_lock
 * (beta-88 hot hang shape). Cap any single wait at 1 day. */
static int64_t hle_nt_timeout_ns(int64_t timeout_100ns,
                                 int has_timeout) {
    const int64_t cap = 86400ll * 1000000000ll;
    int64_t rel;
    if (!has_timeout) return -1;
    if (timeout_100ns == 0) return 0;
    if (timeout_100ns < 0) {
        rel = timeout_100ns == INT64_MIN ? cap
              : -timeout_100ns * 100;
    } else {
        struct timespec ts;
        int64_t now_nt;
        clock_gettime(CLOCK_REALTIME, &ts);
        now_nt = ((int64_t)ts.tv_sec + 11644473600ll) * 10000000ll
                 + ts.tv_nsec / 100;
        rel = (timeout_100ns - now_nt) * 100;
        if (rel <= 0) return 0;
    }
    return rel > cap ? cap : rel;
}
static int hle_wait_object(HleObject *o, int64_t timeout_100ns,
                           int has_timeout) {
    /* Returns 0 signaled, 1 timeout. */
    struct timespec deadline;
    int64_t ns = hle_nt_timeout_ns(timeout_100ns, has_timeout);
    int timed = ns > 0 ? 1 : (ns == 0 ? 2 : 0);
    if (timed == 1) {
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += ns / 1000000000ll;
        deadline.tv_nsec += ns % 1000000000ll;
        if (deadline.tv_nsec >= 1000000000l) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000l;
        }
    }
    pthread_mutex_lock(&hle_lock);
    for (;;) {
        int ready = 0;
        if (o->kind == HLE_OBJ_SEMAPHORE) ready = o->count > 0;
        else if (o->kind == HLE_OBJ_MUTANT)
            ready = o->count == 0
                    || o->owner == (void *)pthread_self();
        else ready = o->signaled;
        if (ready) {
            if (o->kind == HLE_OBJ_SEMAPHORE) o->count--;
            else if (o->kind == HLE_OBJ_MUTANT) {
                o->owner = (void *)pthread_self();
                o->count++;
            } else if ((o->kind == HLE_OBJ_EVENT
                        || o->kind == HLE_OBJ_TIMER) && !o->manual)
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
        if (rc != 0) {
            /* EINVAL etc: never spin on a broken deadline. */
            fprintf(stderr, "[applex360] hle wait rc=%d kind=%d "
                            "timeout=%lld — returning timeout\n",
                    rc, o->kind, (long long)timeout_100ns);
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
/* Roots: game data is read-only bundle content
 * ($APPLEX360_GAME_DIR, default "."); writable mounts
 * (cache:/hdd:/usb:/update:, \Device\Harddisk0\Partition1\) land
 * in $APPLEX360_SAVE_DIR (Documents/GameSave in the guest;
 * fallback: game root when unset, e.g. Mac route). game:/d:/
 * \Device\CdRom0\ land in the game root, except a same-relpath
 * file under $APPLEX360_SAVE_DIR/overlay/ wins (patched/written
 * copy). Symbolic-link targets go through the same mount logic.
 * Relpaths are component-sanitized: "." dropped, ".." pops one
 * component and can never escape the chosen root. */
static const char *hle_game_root(void) {
    const char *root = getenv("APPLEX360_GAME_DIR");
    return root && *root ? root : ".";
}
static const char *hle_save_root(void) {
    const char *root = getenv("APPLEX360_SAVE_DIR");
    return root && *root ? root : hle_game_root();
}
static void hle_mkdir_p(char *path); /* defined with content saves */
/* Create every parent directory of a save-mount path. File-create
 * HLE (NtCreateFile/CreateFileA) open()s directly and
 * CreateDirectoryA mkdir()s one level, so without this a guest
 * creating cache:\a\b\save.dat on a fresh save dir fails ENOENT.
 * Only ever called on sanitized paths under the save root;
 * errors are ignored here, the open itself fails loudly. */
static void hle_mkdir_parents(const char *path) {
    char parent[1024];
    snprintf(parent, sizeof(parent), "%s", path);
    char *slash = strrchr(parent, '/');
    if (!slash || slash == parent) return;
    *slash = 0;
    hle_mkdir_p(parent);
}
/* Component-sanitize a guest relpath into out (no leading slash,
 * '/' separators): empty/"." dropped, ".." pops. */
static void hle_sanitize_rel(const char *rel, char *out, int cap) {
    int len = 0;
    out[0] = 0;
    const char *p = rel;
    while (*p) {
        while (*p == '\\' || *p == '/') p++;
        const char *start = p;
        while (*p && *p != '\\' && *p != '/') p++;
        int n = (int)(p - start);
        if (n == 0) break;
        if (n == 1 && start[0] == '.') continue;
        if (n == 2 && start[0] == '.' && start[1] == '.') {
            while (len > 0 && out[len - 1] != '/') len--;
            if (len > 0) len--; /* the slash */
            out[len] = 0;
            continue;
        }
        int add = n + (len ? 1 : 0);
        if (len + add >= cap) break; /* truncated: open fails */
        if (len) out[len++] = '/';
        memcpy(out + len, start, n);
        len += n;
        out[len] = 0;
    }
}
/* Classify a guest path's mount: 1 = writable save mount,
 * 0 = game mount / relative. *rel points at the tail. */
static int hle_classify_mount(const char *guest, const char **rel) {
    static const char *save_mounts[] = {
        "\\Device\\Harddisk0\\Partition1",
        "cache:", "hdd:", "usb:", "update:", NULL
    };
    static const char *game_mounts[] = {
        "\\Device\\CdRom0", "game:", "d:", NULL
    };
    const char *p = guest;
    int i;
    /* NT object prefix (backslash-??-slash; spelled per-char,
     * the slash form is a C trigraph) -> classify the rest. */
    while (p[0] == '\\' && p[1] == '?' && p[2] == '?'
           && (p[3] == '\\' || p[3] == '/'))
        p += 4;
    for (i = 0; save_mounts[i]; i++) {
        size_t n = strlen(save_mounts[i]);
        if (strncasecmp(p, save_mounts[i], n) == 0
            && (save_mounts[i][n - 1] == ':'
                || p[n] == '\\' || p[n] == '/' || p[n] == 0)) {
            *rel = p + n;
            return 1;
        }
    }
    for (i = 0; game_mounts[i]; i++) {
        size_t n = strlen(game_mounts[i]);
        if (strncasecmp(p, game_mounts[i], n) == 0
            && (game_mounts[i][n - 1] == ':'
                || p[n] == '\\' || p[n] == '/' || p[n] == 0)) {
            *rel = p + n;
            return 0;
        }
    }
    *rel = p; /* relative / bare \-rooted: game root */
    return 0;
}
static void hle_map_resolved(const char *guest, char *out, int cap) {
    const char *tail;
    int save = hle_classify_mount(guest, &tail);
    char rel[768];
    hle_sanitize_rel(tail, rel, sizeof(rel));
    if (save) {
        snprintf(out, cap, "%s/%s", hle_save_root(), rel);
        hle_mkdir_parents(out);
        return;
    }
    /* Game mount: overlay copy wins when present. A directory in
     * the overlay does not shadow an existing game directory
     * (enumeration must still see the packaged files); a patched
     * file inside it is found by its own path. */
    const char *save_root = getenv("APPLEX360_SAVE_DIR");
    if (save_root && *save_root && rel[0]) {
        char overlay[1024];
        snprintf(overlay, sizeof(overlay), "%s/overlay/%s",
                 save_root, rel);
        struct stat ost;
        if (stat(overlay, &ost) == 0) {
            int use = !S_ISDIR(ost.st_mode);
            if (!use) {
                char game[1024];
                struct stat gst;
                snprintf(game, sizeof(game), "%s/%s",
                         hle_game_root(), rel);
                use = stat(game, &gst) != 0;
            }
            if (use) {
                snprintf(out, cap, "%s", overlay);
                return;
            }
        }
    }
    snprintf(out, cap, "%s/%s", hle_game_root(), rel);
}
/* Crash diag: last guest path HLE was asked to map (e.g. the
 * .bik Bink tried to open before a BRK in BINK). Non-static +
 * weak-referenced by ax360rt_runtime.c so the crash summary can
 * name it; Mac-route hle.c defines it too, harmlessly. */
char applex360_last_hle_path[512];
unsigned applex360_hle_path_count;
static void hle_map_path(const char *guest, char *out, int cap) {
    if (guest && guest[0]) {
        snprintf(applex360_last_hle_path,
                 sizeof(applex360_last_hle_path), "%s", guest);
        __atomic_fetch_add(&applex360_hle_path_count, 1,
                           __ATOMIC_RELAXED);
    }
    /* Symbolic-link prefix substitution (one level); the joined
     * target then goes through the same mount logic, so a link
     * to cache:\... or \Device\Harddisk0\... lands in the save
     * dir, not the read-only game root. */
    const char *p = guest;
    if (p[0] == '\\' && p[1] == '?' && p[2] == '?'
        && (p[3] == '\\' || p[3] == '/')) p += 4;
    int li;
    for (li = 0; li < 64; li++) {
        const char *lname = hle_links[li].name;
        size_t ln = strlen(lname);
        if (ln && strncasecmp(p, lname, ln) == 0) {
            char joined[1024];
            snprintf(joined, sizeof(joined), "%s%s",
                     hle_links[li].target, p + ln);
            hle_map_resolved(joined, out, cap);
            return;
        }
    }
    hle_map_resolved(guest, out, cap);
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
static _Thread_local HleObject *hle_current_thread;
/* Every exit path signals the thread object: ExitThread /
 * ExTerminateThread used to pthread_exit directly, so a joiner
 * in WaitForSingleObject(thread) blocked/poll-spun forever. */
static void hle_thread_exit(uint32_t code) {
    HleObject *o = hle_current_thread;
    if (o) {
        o->exit_code = code;
        hle_signal(o);
    }
    pthread_exit(NULL);
}

/* ---- KPCR / KTHREAD (r13) ---------------------------------------
 * Beta-93 device crash: SIGBUS guestVA=0x14c in sub_82d72360.
 * That is the GetCurrentThreadId shape every Xbox title inlines:
 *   lwz r11, 0x100(r13)   ; prcb_data.current_thread (KTHREAD*)
 *   lwz r3,  0x14C(r11)   ; KTHREAD.thread_id
 * Our PCR was a zeroed 0x1000 block, so r11 was NULL and the
 * second load faulted at 0+0x14C. A PCR must be a real kernel
 * thread block, not scratch space. Layout (Xenia/ReXGlue
 * X_KPCR/X_KTHREAD): PCR+0x00 tls_ptr, +0x100 prcb_data
 * (current_thread +0x00, idle_thread +0x08, current_cpu byte
 * +0x0C), +0x2A8 prcb pointer; KTHREAD (0xAB0 bytes) header
 * type 6, kernel_time +0x58, stack_base/limit/kernel +0x5C/
 * 0x60/0x64, tls_address +0x68, timer_list +0x144, thread_id
 * +0x14C, start_address +0x150, last_error +0x160. */
static uint32_t hle_make_pcr(uint8_t *base, uint32_t thread_id,
                             uint32_t stack_alloc, uint32_t stack_size,
                             uint32_t start_address) {
    uint32_t pcr, kthread, tls, stack_base;
    /* All-or-nothing: a PCR whose current_thread (or TLS) is
     * NULL recreates the beta-93 fault at 0+0x14C, so any
     * allocation failure frees the partial block and returns 0.
     * Callers must not run guest code with r13 == 0. A stack
     * allocation failure (stack_alloc == 0) or a wrapping stack
     * range is likewise refused, not described in KTHREAD. */
    if (!stack_alloc || !stack_size
        || stack_size > 0xFFFFFFFFu - stack_alloc) {
        fprintf(stderr, "[applex360] pcr refused: bad stack "
                        "alloc=0x%08x size=0x%x tid=%u\n",
                stack_alloc, stack_size, thread_id);
        return 0;
    }
    stack_base = stack_alloc + stack_size;
    pcr = hle_alloc(base, 0x1000, 0x50435220u, 16);
    kthread = hle_alloc(base, 0xAB0, 0x4B544852u, 16);
    tls = hle_alloc(base, 0x100, 0x544C5320u, 16);
    if (!pcr || !kthread || !tls) {
        fprintf(stderr, "[applex360] pcr alloc FAILED "
                        "pcr=0x%08x kthread=0x%08x tls=0x%08x "
                        "tid=%u — refusing incomplete PCR\n",
                pcr, kthread, tls, thread_id);
        if (tls) hle_free(base, tls);
        if (kthread) hle_free(base, kthread);
        if (pcr) hle_free(base, pcr);
        return 0;
    }
    PPC_STORE32(base, pcr + 0x000, tls);
    PPC_STORE32(base, tls + 0x10, 0xFFFFFFFFu);
    PPC_STORE32(base, pcr + 0x100, kthread);
    PPC_STORE32(base, pcr + 0x108, kthread); /* idle_thread */
    base[pcr + 0x10C] = 0;                   /* current_cpu */
    PPC_STORE32(base, pcr + 0x2A8, pcr + 0x100); /* prcb */
    base[kthread] = 6; /* dispatch header: thread object */
    PPC_STORE32(base, kthread + 0x010, kthread + 0x010);
    PPC_STORE32(base, kthread + 0x014, kthread + 0x010);
    PPC_STORE32(base, kthread + 0x05C, stack_base);
    PPC_STORE32(base, kthread + 0x060, stack_alloc);
    PPC_STORE32(base, kthread + 0x064,
                stack_base >= 240 ? stack_base - 240 : 0);
    PPC_STORE32(base, kthread + 0x068, tls);
    PPC_STORE32(base, kthread + 0x144, kthread + 0x144);
    PPC_STORE32(base, kthread + 0x148, kthread + 0x144);
    PPC_STORE32(base, kthread + 0x14C, thread_id);
    PPC_STORE32(base, kthread + 0x150, start_address);
    PPC_STORE32(base, kthread + 0x154, kthread + 0x154);
    PPC_STORE32(base, kthread + 0x158, kthread + 0x154);
    PPC_STORE32(base, kthread + 0x17C, 1);
    fprintf(stderr, "[applex360] pcr=0x%08x kthread=0x%08x "
                    "tid=%u tls=0x%08x\n", pcr, kthread,
            thread_id, tls);
    return pcr;
}
/* Current KTHREAD via r13, 0 when r13 is not one of our PCRs. */
static uint32_t hle_current_kthread(PPCContext *ctx, uint8_t *base) {
    uint32_t pcr = (uint32_t)ctx->r[13];
    uint32_t kthread;
    if (pcr < 0x1000u || pcr > 0xFFFFEFFFu) return 0;
    kthread = PPC_LOAD32(base, pcr + 0x100);
    if (kthread < 0x1000u || kthread > 0xFFFFEFFFu) return 0;
    return kthread;
}
static void *hle_thread_main(void *arg) {
    HleThreadStart *s = (HleThreadStart *)arg;
    hle_current_thread = s->object;
    PPCContext *ctx = (PPCContext *)calloc(1, sizeof(PPCContext));
    uint32_t stack_size = s->stack_size ? s->stack_size : 262144;
    uint32_t stack, target;
    if (!ctx) {
        if (s->object) {
            s->object->exit_code = 0xC0000017u; /* NO_MEMORY */
            hle_signal(s->object);
        }
        free(s);
        return NULL;
    }
    stack = hle_alloc(s->base, stack_size,
                      0x5354414Bu /*STAK*/, 16);
    target = s->startup ? s->startup : s->entry;
    ctx->r[1] = stack ? stack + stack_size - 0x70 : 0;
    ctx->r[13] = hle_make_pcr(s->base,
                              s->object ? s->object->thread_id : 0,
                              stack, stack_size, target);
    if (!stack || !ctx->r[13]) {
        /* Never enter guest code without a stack + complete
         * PCR/KTHREAD: that is the beta-93 NULL-thread fault. */
        fprintf(stderr, "[applex360] guest thread refused: "
                        "stack=0x%08x pcr=0x%08llx tid=%u\n",
                stack, (unsigned long long)ctx->r[13],
                s->object ? s->object->thread_id : 0);
        if (s->object) {
            s->object->exit_code = 0xC0000017u; /* NO_MEMORY */
            hle_signal(s->object);
        }
        free(ctx);
        free(s);
        return NULL;
    }
    ctx->r[3] = s->startup ? s->entry : s->context;
    ctx->r[4] = s->context;
#ifdef AX360RT_H
    /* Guest runtime: recover a fault / loud-stub abort on this
     * thread instead of killing the app. The siglongjmp may skip
     * HLE mutex unlocks, so the process is poisoned afterwards
     * (ax360rt_crash_status carries the diag; relaunch to retry,
     * never same-process). Mac-route hle.c has no ax360rt.h and
     * keeps the old re-raise behavior. */
    int crashed = 0;
    Ax360Recovery rec;
    AX360RT_GUARD_BEGIN(rec);
    ppc_call_indirect(ctx, s->base, target);
    s->object->exit_code = (uint32_t)ctx->r[3];
    AX360RT_GUARD_RECOVERED(rec);
    crashed = 1;
    s->object->exit_code = 0xC0000005u; /* STATUS_ACCESS_VIOLATION */
    AX360RT_GUARD_END(rec);
    if (crashed) {
        /* hle_signal would deadlock if the crash left hle_lock
         * held by this thread: trylock, else best-effort signal
         * (waiters on a poisoned process may never wake; the UI
         * crash status is the evidence). Leak ctx/s: malloc locks
         * may also be held, freeing is not safe here. */
        if (pthread_mutex_trylock(&hle_lock) == 0) {
            s->object->signaled = 1;
            pthread_cond_broadcast(&s->object->cond);
            pthread_mutex_unlock(&hle_lock);
        } else {
            s->object->signaled = 1;
            pthread_cond_broadcast(&s->object->cond);
        }
        return NULL;
    }
#else
    ppc_call_indirect(ctx, s->base, target);
    s->object->exit_code = (uint32_t)ctx->r[3];
#endif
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
    HLE_RET(hle_vm_bit(hle_vm_committed, a >> 12) ? 1 : 0);
}
HLE_IMPL(MmQueryAllocationSize) {
    HLE_RET(hle_alloc_size(base, HLE_ARG(0)));
}
HLE_IMPL(MmQueryAddressProtect) { HLE_RET(0x04 /*PAGE_READWRITE*/); }
HLE_IMPL(MmSetAddressProtect) {
    /* (addr, size, protect) — apply for real. */
    uint32_t addr = HLE_ARG(0) & ~0xFFFu;
    uint64_t size = ((uint64_t)HLE_ARG(1) + 0xFFFu) & ~0xFFFull;
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t start, end;
    if (!addr || !size) HLE_RET(0x04);
    if (page <= 0) page = 4096;
    start = (uintptr_t)(base + addr) & ~((uintptr_t)page - 1);
    end = (uintptr_t)(base + addr + size + page - 1)
          & ~((uintptr_t)page - 1);
    mprotect((void *)start, end - start,
             hle_vm_host_prot(HLE_ARG(2)));
    HLE_RET(0x04);
}
HLE_IMPL(NtAllocateVirtualMemory) {
    /* Xbox 360 form: (&base, &size, alloc_type, protect,
     * region_type). There is NO ZeroBits argument (that is
     * Windows NT); decoding one shifts every argument and
     * faults/fails the first real call. MEM_COMMIT 0x1000,
     * MEM_RESERVE 0x2000, MEM_LARGE_PAGES 0x20000000 (64KiB
     * window; plain requests use the 4KiB window below
     * 0x40000000), MEM_RESET 0x80000, MEM_TOP_DOWN 0x100000.
     * Reserve costs no pages; commit zeroes only newly
     * committed pages. Ownership: a RESERVE over any already
     * reserved page conflicts (the old any&&!all check let a
     * duplicate reserve of an exact/sub range succeed, giving
     * two owners; one owner's RELEASE then unmapped the
     * other's live pages). COMMIT-only inside one existing
     * region is the legal sub-commit; commit-only in free
     * space creates its region; partial overlap conflicts. */
    uint32_t base_ptr = HLE_ARG(0), size_ptr = HLE_ARG(1);
    uint32_t alloc_type = HLE_ARG(2), protect = HLE_ARG(3);
    uint32_t want, size, granule, addr = 0, status;
    uint64_t rounded;
    int large, commit, reserve;
    if (!base_ptr || !size_ptr || HLE_ARG(4) > 2u)
        HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    want = PPC_LOAD32(base, base_ptr);
    size = PPC_LOAD32(base, size_ptr);
    if (!size) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    large = (alloc_type & 0x20000000u) != 0 || want >= 0x40000000u;
    granule = large ? 0x10000u : 0x1000u;
    rounded = ((uint64_t)size + granule - 1) & ~(uint64_t)(granule - 1);
    reserve = (alloc_type & 0x2000u) != 0;
    commit = (alloc_type & 0x1000u) != 0 || !reserve;
    if (alloc_type & 0x80000u) { /* MEM_RESET: no state change */
        uint32_t a = want & ~(granule - 1);
        PPC_STORE32(base, base_ptr, a);
        PPC_STORE32(base, size_ptr, (uint32_t)rounded);
        HLE_RET(HLE_STATUS_OK);
    }
    status = HLE_STATUS_OK;
    pthread_mutex_lock(&hle_lock);
    hle_ensure_heap(base);
    if (rounded > 0x70000000ull) {
        status = HLE_STATUS_NO_MEMORY;
    } else if (want >= 0x10000u) {
        HleVmRegion *region;
        addr = want & ~(granule - 1);
        /* Cover the whole [want, want+size) range: rounding size
         * alone leaves the tail past addr+rounded uncommitted
         * for unaligned wants (guest faults on its own alloc). */
        rounded = ((uint64_t)size + (want - addr) + granule - 1)
                  & ~(uint64_t)(granule - 1);
        region = hle_vm_region_at(addr);
        if ((uint64_t)addr + rounded > 0x100000000ull) {
            status = HLE_STATUS_NO_MEMORY;
            addr = 0;
        } else if (reserve && hle_vm_any_reserved(addr, rounded)) {
            status = 0xC0000018u; /* STATUS_CONFLICTING_ADDRESSES */
            addr = 0;
        } else if (!reserve && region
                   && (uint64_t)addr + rounded
                      > (uint64_t)region->base + region->size) {
            status = 0xC0000018u;
            addr = 0;
        } else if (!reserve && !region
                   && hle_vm_region_overlap(addr, rounded)) {
            status = 0xC0000018u;
            addr = 0;
        } else if (!region
                   && hle_vm_region_add(addr, rounded, protect) != 0) {
            status = HLE_STATUS_NO_MEMORY;
            addr = 0;
        } else if (commit
                   && hle_vm_commit(base, addr, rounded, protect) != 0) {
            if (!region) {
                HleVmRegion *r = hle_vm_region_at(addr);
                if (r) r->used = 0;
            }
            status = HLE_STATUS_NO_MEMORY;
            addr = 0;
        } else {
            hle_vm_mark(addr, rounded, 1, commit ? 1 : -1);
        }
    } else {
        /* want==0 (or a tiny hint the old code treated as 0). */
        if (large)
            addr = hle_vm_find(0x40000000u, 0x70000000u, rounded,
                               granule, 0);
        else
            addr = hle_vm_find(0x00010000u, 0x40000000u, rounded,
                               granule, 0);
        if (!addr) /* fall back to the other window */
            addr = large
                ? hle_vm_find(0x00010000u, 0x40000000u, rounded,
                              0x1000u, 0)
                : hle_vm_find(0x40000000u, 0x70000000u, rounded,
                              0x10000u, 0);
        if (!addr) {
            status = HLE_STATUS_NO_MEMORY;
        } else if (hle_vm_region_add(addr, rounded, protect) != 0) {
            status = HLE_STATUS_NO_MEMORY;
            addr = 0;
        } else if (commit
                   && hle_vm_commit(base, addr, rounded, protect) != 0) {
            HleVmRegion *r = hle_vm_region_at(addr);
            if (r) r->used = 0;
            status = HLE_STATUS_NO_MEMORY;
            addr = 0;
        } else {
            hle_vm_mark(addr, rounded, 1, commit ? 1 : -1);
        }
    }
    fprintf(stderr, "[applex360] NtAllocateVirtualMemory "
                    "want=0x%08x size=0x%x type=0x%x "
                    "protect=0x%x -> addr=0x%08x "
                    "rounded=0x%llx status=0x%08x "
                    "heapNext=0x%x\n",
            want, size, alloc_type, protect, addr,
            (unsigned long long)rounded, status, hle_heap_next);
    pthread_mutex_unlock(&hle_lock);
    if (status == HLE_STATUS_OK) {
        PPC_STORE32(base, base_ptr, addr);
        PPC_STORE32(base, size_ptr, (uint32_t)rounded);
    }
    HLE_RET(status);
}
HLE_IMPL(NtFreeVirtualMemory) {
    /* (&base, &size, free_type, region_type) MEM_DECOMMIT
     * 0x4000, MEM_RELEASE 0x8000. Xbox semantics (Xenia):
     * RELEASE with size 0 releases the whole region and addr
     * must be its exact base; RELEASE with nonzero size is
     * ReleaseRange, legal only inside one region (trim/split).
     * The old code released any range, reserved or not,
     * spanning neighbours, and always returned success, so an
     * over-wide or duplicate-owner free host-unmapped live
     * memory and the guest faulted inside it (beta-97
     * 0x60000000/0x840000 -> SIGBUS 0x600672cc). Invalid frees
     * now fail loudly and unmap nothing. *base/*size are
     * written back with the freed range, as Xbox does. */
    uint32_t base_ptr = HLE_ARG(0), size_ptr = HLE_ARG(1);
    uint32_t free_type = HLE_ARG(2), addr, size, status;
    uint32_t out_addr, out_size;
    if (!base_ptr || !size_ptr)
        HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    if (HLE_ARG(3) > 2u
        || (free_type != 0x4000u && free_type != 0x8000u))
        HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    addr = PPC_LOAD32(base, base_ptr);
    size = PPC_LOAD32(base, size_ptr);
    out_addr = addr & ~0xFFFu;
    out_size = size;
    status = HLE_STATUS_OK;
    if (addr >= HLE_HEAP_BASE
        && addr < HLE_HEAP_BASE + HLE_HEAP_SIZE) {
        /* Pool/stack payload freed through the VM API: only a
         * real hle_alloc block succeeds, never a silent OK. */
        if (!hle_free(base, addr))
            status = 0xC000009Fu; /* STATUS_FREE_VM_NOT_AT_BASE */
        fprintf(stderr, "[applex360] NtFreeVirtualMemory "
                        "addr=0x%08x size=0x%x type=0x%x "
                        "heap status=0x%08x\n",
                addr, size, free_type, status);
        HLE_RET(status);
    }
    pthread_mutex_lock(&hle_lock);
    hle_ensure_heap(base);
    {
        HleVmRegion *region = hle_vm_region_at(addr);
        uint32_t region_base = region ? region->base : 0;
        uint32_t region_size = region ? region->size : 0;
        uint64_t rounded = size
            ? (((uint64_t)size + (addr - out_addr) + 0xFFFu)
               & ~0xFFFull)
            : 0;
        if (!region) {
            status = 0xC000009Fu;
        } else if (free_type == 0x8000u && !size) {
            if (addr != region->base) {
                status = 0xC000009Fu;
            } else {
                out_addr = region->base;
                out_size = region->size;
                hle_vm_unmap(base, out_addr, out_size, 1);
                region->used = 0;
                region->size = 0;
            }
        } else if (!size) {
            /* DECOMMIT size 0: no-op success (Xenia). */
            out_size = 0;
        } else if ((uint64_t)out_addr + rounded
                   > (uint64_t)region->base + region->size) {
            /* Crosses the region end: would kill the neighbour. */
            status = 0xC000009Fu;
        } else if (free_type == 0x8000u) {
            if (hle_vm_region_release(region, out_addr, rounded) != 0) {
                status = HLE_STATUS_NO_MEMORY;
            } else {
                hle_vm_unmap(base, out_addr, rounded, 1);
                out_size = (uint32_t)rounded;
            }
        } else {
            hle_vm_unmap(base, out_addr, rounded, 0);
            out_size = (uint32_t)rounded;
        }
        fprintf(stderr, "[applex360] NtFreeVirtualMemory "
                        "addr=0x%08x size=0x%x type=0x%x "
                        "region=0x%08x+0x%x status=0x%08x\n",
                addr, size, free_type,
                region_base, region_size, status);
    }
    pthread_mutex_unlock(&hle_lock);
    if (status == HLE_STATUS_OK) {
        PPC_STORE32(base, base_ptr, out_addr);
        PPC_STORE32(base, size_ptr, out_size);
    }
    HLE_RET(status);
}
HLE_IMPL(NtProtectVirtualMemory) {
    /* (&base, &size, new_protect, &old_protect) */
    uint32_t base_ptr = HLE_ARG(0), size_ptr = HLE_ARG(1);
    uint32_t old_ptr = HLE_ARG(3);
    if (base_ptr && size_ptr) {
        uint32_t addr = PPC_LOAD32(base, base_ptr) & ~0xFFFu;
        uint64_t size = ((uint64_t)PPC_LOAD32(base, size_ptr)
                         + 0xFFFu) & ~0xFFFull;
        long page = sysconf(_SC_PAGESIZE);
        uintptr_t start, end;
        if (page <= 0) page = 4096;
        if (addr && size) {
            start = (uintptr_t)(base + addr)
                    & ~((uintptr_t)page - 1);
            end = (uintptr_t)(base + addr + size + page - 1)
                  & ~((uintptr_t)page - 1);
            mprotect((void *)start, end - start,
                     hle_vm_host_prot(HLE_ARG(2)));
        }
    }
    if (old_ptr) PPC_STORE32(base, old_ptr, 0x04);
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(NtQueryVirtualMemory) {
    /* Xbox form: (base_address, info_ptr, region_type).
     * X_MEMORY_BASIC_INFORMATION: base, allocation_base,
     * allocation_protect, region_size, state, protect, type.
     * allocation_base/region_size must describe the owning
     * region: the old code returned addr&~0xFFFF and a run of
     * same-state pages spanning adjacent allocations, so an
     * allocator trusting VirtualQuery (dlmalloc munmap) could
     * release a range covering live neighbours. */
    uint32_t addr = HLE_ARG(0), buf = HLE_ARG(1);
    uint32_t page, state, alloc_base, region_size, protect;
    HleVmRegion *region;
    if (HLE_ARG(2) > 2u) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    if (!buf) HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    page = addr >> 12;
    pthread_mutex_lock(&hle_lock);
    region = hle_vm_region_at(addr);
    if (hle_vm_bit(hle_vm_committed, page))
        state = 0x1000; /* MEM_COMMIT */
    else if (hle_vm_bit(hle_vm_reserved, page))
        state = 0x2000; /* MEM_RESERVE */
    else
        state = 0x10000; /* MEM_FREE */
    if (region) {
        uint32_t base_addr = addr & ~0xFFFu;
        uint64_t end = (uint64_t)region->base + region->size;
        /* Region size = same-state run, capped at region end. */
        uint32_t run = 0;
        while (page + run < HLE_VM_PAGES
               && ((uint64_t)(page + run) << 12) < end) {
            uint32_t pg = page + run, st;
            if (hle_vm_bit(hle_vm_committed, pg)) st = 0x1000;
            else if (hle_vm_bit(hle_vm_reserved, pg)) st = 0x2000;
            else st = 0x10000;
            if (st != state) break;
            run++;
        }
        alloc_base = region->base;
        region_size = run ? run << 12 : 0x1000u;
        if ((uint64_t)base_addr + region_size > end)
            region_size = (uint32_t)(end - base_addr);
        protect = region->protect ? region->protect : 0x04u;
    } else if (state != 0x10000u) {
        /* Reserved/committed without a region (heap arena,
         * image): report the page itself, no fake owner. */
        alloc_base = addr & ~0xFFFu;
        region_size = 0x1000u;
        protect = 0x04u;
    } else {
        uint32_t run = 0;
        while (page + run < HLE_VM_PAGES && run < 0x100000u
               && !hle_vm_bit(hle_vm_reserved, page + run))
            run++;
        alloc_base = 0;
        region_size = run ? run << 12 : 0x1000u;
        protect = 0x01u; /* PAGE_NOACCESS */
    }
    pthread_mutex_unlock(&hle_lock);
    PPC_STORE32(base, buf + 0, addr & ~0xFFFu);
    PPC_STORE32(base, buf + 4, alloc_base);
    PPC_STORE32(base, buf + 8, protect);
    PPC_STORE32(base, buf + 12, region_size);
    PPC_STORE32(base, buf + 16, state);
    PPC_STORE32(base, buf + 20, protect);
    PPC_STORE32(base, buf + 24, 0x20000 /*MEM_PRIVATE*/);
    HLE_RET(HLE_STATUS_OK);
}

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
    hle_thread_exit(HLE_ARG(0));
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
        /* Signal+clear under one lock hold: separate holds let
         * a waiter recheck after the clear and sleep forever. */
        pthread_mutex_lock(&hle_lock);
        o->signaled = 1;
        pthread_cond_broadcast(&o->cond);
        o->signaled = 0;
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
             o->count = HLE_ARG(1) ? 1 : 0;
             o->owner = HLE_ARG(1) ? (void *)pthread_self() : NULL; }
    HLE_RET(0);
}
HLE_IMPL(KeReleaseMutant) {
    HleObject *o = hle_from_guest(HLE_ARG(0), HLE_OBJ_MUTANT);
    int prev = o ? o->count : 0;
    if (o) {
        pthread_mutex_lock(&hle_lock);
        if (o->count > 0) o->count--;
        if (o->count == 0) o->owner = NULL;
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
    if (timeout_ptr && timeout > 0)
        timeout = -(hle_nt_timeout_ns(timeout, 1) / 100);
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
        if (timeout_ptr) {
            /* Budget was normalized to negative-relative below
             * before the loop; count 1ms per poll. */
            timeout += 10000;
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
    pthread_mutex_lock(&hle_lock);
    o->signaled = 1;
    pthread_cond_broadcast(&o->cond);
    o->signaled = 0;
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
    if (o->count > 0) o->count--;
    if (o->count == 0) o->owner = NULL;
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
        /* Recycle the table slot (threads/embedded objects may
         * still be referenced by guest code / trampolines). */
        if (o->kind != HLE_OBJ_THREAD && !o->guest_addr) {
            int i;
            pthread_mutex_lock(&hle_lock);
            for (i = 0; i < HLE_MAX_OBJECTS; i++)
                if (hle_objects[i] == o) hle_objects[i] = NULL;
            pthread_mutex_unlock(&hle_lock);
            free(o->enum_items);
            free(o);
        }
    }
    HLE_RET(HLE_STATUS_OK);
}
HLE_IMPL(KeDelayExecutionThread) {
    uint32_t interval_ptr = HLE_ARG(2);
    int64_t interval = interval_ptr
        ? (int64_t)PPC_LOAD64(base, interval_ptr) : 0;
    int64_t ns = interval_ptr
        ? hle_nt_timeout_ns(interval, 1) : 0;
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
    pthread_mutex_lock(&hle_lock);
    if (o && !o->mutex_init) {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&o->mutex, &attr);
        pthread_mutexattr_destroy(&attr);
        o->mutex_init = 1;
    }
    pthread_mutex_unlock(&hle_lock);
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
static void hle_signal_handle(uint32_t handle) {
    HleObject *o = hle_from_handle(handle);
    if (!o) o = hle_from_guest(handle, 0);
    if (o) hle_signal(o);
}
static void hle_complete_ov_status(uint8_t *base, uint32_t ov,
                                    uint32_t status, uint32_t bytes) {
    if (ov < 0x10000 || ov >= 0xF0000000u) return;
    PPC_STORE32(base, ov, status);      /* Internal */
    PPC_STORE32(base, ov + 4, bytes);   /* InternalHigh */
    hle_signal_handle(PPC_LOAD32(base, ov + 16)); /* hEvent */
}
HLE_IMPL(NtReadFile) {
    /* (handle, event, apc, apc_ctx, io_status, buffer, length,
     *  byte_offset*) */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(4), buf = HLE_ARG(5);
    uint32_t length = HLE_ARG(6), offset_ptr = HLE_ARG(7);
    if (!o || o->kind != HLE_OBJ_FILE || o->fd < 0) {
        hle_io_status(base, io_status, HLE_STATUS_INVALID_HANDLE, 0);
        hle_signal_handle(HLE_ARG(1));
        HLE_RET(HLE_STATUS_INVALID_HANDLE);
    }
    uint64_t off = offset_ptr ? PPC_LOAD64(base, offset_ptr)
                              : o->file_pos;
    if (offset_ptr && (int64_t)off == -1) off = o->file_pos;
    ssize_t n = pread(o->fd, base + buf, length, (off_t)off);
    if (n < 0) {
        hle_io_status(base, io_status, 0xC0000001u, 0);
        hle_signal_handle(HLE_ARG(1));
        HLE_RET(0xC0000001u);
    }
    o->file_pos = off + (uint64_t)n;
    hle_io_status(base, io_status, n ? HLE_STATUS_OK : 0xC0000011u,
                  (uint32_t)n);
    hle_signal_handle(HLE_ARG(1));
    HLE_RET(n ? HLE_STATUS_OK : 0xC0000011u /*STATUS_END_OF_FILE*/);
}
HLE_IMPL(NtWriteFile) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t io_status = HLE_ARG(4), buf = HLE_ARG(5);
    uint32_t length = HLE_ARG(6), offset_ptr = HLE_ARG(7);
    if (!o || o->kind != HLE_OBJ_FILE || o->fd < 0) {
        hle_io_status(base, io_status, HLE_STATUS_INVALID_HANDLE, 0);
        hle_signal_handle(HLE_ARG(1));
        HLE_RET(HLE_STATUS_INVALID_HANDLE);
    }
    uint64_t off = offset_ptr ? PPC_LOAD64(base, offset_ptr)
                              : o->file_pos;
    if (offset_ptr && (int64_t)off == -1) off = o->file_pos;
    ssize_t n = pwrite(o->fd, base + buf, length, (off_t)off);
    if (n < 0) {
        hle_io_status(base, io_status, 0xC0000001u, 0);
        hle_signal_handle(HLE_ARG(1));
        HLE_RET(0xC0000001u);
    }
    o->file_pos = off + (uint64_t)n;
    hle_io_status(base, io_status, HLE_STATUS_OK, (uint32_t)n);
    hle_signal_handle(HLE_ARG(1));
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
    uint32_t timeout_ptr = HLE_ARG(3); /* (sig, wait, alert, timeout) */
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
    if (timeout_ptr && timeout > 0)
        timeout = -(hle_nt_timeout_ns(timeout, 1) / 100);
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
        if (timeout_ptr) {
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
        int64_t ns = hle_nt_timeout_ns(timeout, 1);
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
        if (rc != 0) { /* ETIMEDOUT/EINVAL: never spin */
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
static uint32_t hle_content_enumerator(PPCContext *ctx,
                                       uint8_t *base);
HLE_IMPL(XamContentCreateEnumerator) {
    /* (user, device, type, flags, items_per, buffer_size*, handle*)
     * Real list from Content/<type> header sidecars. */
    HLE_RET(hle_content_enumerator(ctx, base));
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
    /* (handle, flags, buffer, size, items*, overlapped*)
     * Copies up to size/item_size items; empty enumerators (the
     * documented empty-store policy) report NO_MORE_FILES. */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    uint32_t copied = 0;
    if (o && o->enum_items && o->enum_item_size > 0
        && HLE_ARG(2) && HLE_ARG(3) >= (uint32_t)o->enum_item_size) {
        uint32_t room = HLE_ARG(3) / (uint32_t)o->enum_item_size;
        while (copied < room && o->enum_index < o->enum_count) {
            memcpy(base + HLE_ARG(2)
                       + copied * (uint32_t)o->enum_item_size,
                   o->enum_items
                       + (size_t)o->enum_index
                             * (size_t)o->enum_item_size,
                   (size_t)o->enum_item_size);
            o->enum_index++;
            copied++;
        }
    }
    if (HLE_ARG(4)) PPC_STORE32(base, HLE_ARG(4), copied);
    uint32_t result = copied ? 0 : HLE_ERR_NO_MORE_FILES;
    hle_complete_overlapped(base, HLE_ARG(5), result);
    HLE_RET(result);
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


/* ---- HLE finish batch -------------------------------------------
 * Goal: Deadpool's remaining loud stubs. Full ordinal tables now
 * name every import; this batch implements the families honestly:
 * real work where semantics are known (content saves on disk,
 * Win32 layer, IRP objects, AES/SHA-2, printf, XMA/XAudio silent
 * pipeline), documented errors where the subsystem does not exist
 * in the guest (no Live/sockets -> offline errors, no guide UI ->
 * ERROR_CANCELLED, no Kinect/avatar/party/voice/network-storage
 * -> ERROR_NOT_SUPPORTED / not-connected). Never fake success for
 * a subsystem that is not there. Unknown/complex crypto (RSA, DH,
 * ECC, DES, GCM, XeKeys console keys) and D3DDevice_* (D3D not
 * built; Deadpool's D3D is static PM4) stay loud on purpose. */
#define HLE_ERR_NOT_SUPPORTED 50u
#define HLE_GRP(name, code) HLE_IMPL(name) { HLE_RET(code); }
#define HLE_GRP_WSA(name) HLE_IMPL(name) { \
    hle_wsa_error = 10050u; /* WSAENETDOWN: no network stack */ \
    HLE_RET(-1); }
static _Thread_local uint32_t hle_last_error;
static uint32_t hle_dash_context, hle_hud_context;
static uint32_t hle_inactivity_ms, hle_clear_cache;
static uint32_t hle_feature_mask, hle_fsc_cache_count = 64;
static uint32_t hle_system_link_port;
static uint32_t hle_speaker_config = 1; /* stereo */
static uint32_t hle_voice_volume_bits = 0x3F800000u; /* 1.0f */
static int hle_ptr_ok(uint32_t p) {
    return p >= 0x10000u && p < 0xF0000000u;
}
static void hle_mkdir_p(char *path) {
    char *p;
    for (p = path + 1; *p; p++) {
        if (*p == '/') { *p = 0; mkdir(path, 0755); *p = '/'; }
    }
    mkdir(path, 0755);
}
static void hle_rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { unlink(path); return; }
    DIR *d = opendir(path);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
                continue;
            char child[1024];
            snprintf(child, sizeof(child), "%s/%s", path, e->d_name);
            hle_rm_rf(child);
        }
        closedir(d);
    }
    rmdir(path);
}
/* hle_game_root/hle_save_root: defined with hle_map_path. */

/* ---- content saves: real folders under <save>/Content ----------
 * XCONTENT_DATA (0x134): DeviceID@0, ContentType@4,
 * DisplayName wchar[128]@8 BE, FileName char[42]@0x108.
 * One folder per item: Content/<type 8-hex>/<FileName>/, header
 * sidecar Content/<type>/<FileName>.header for enumeration.
 * Root name mounts via the symbolic-link table, so guest
 * "root:\file" Nt I/O lands in the folder. */
static int hle_content_paths(uint8_t *base, uint32_t data,
                             char *dir, int cap,
                             char *header, int hcap) {
    if (!data) return 0;
    uint32_t type = PPC_LOAD32(base, data + 4);
    char name[43];
    memcpy(name, base + data + 0x108, 42);
    name[42] = 0;
    if (!name[0] || strchr(name, '/') || strchr(name, '\\')
        || strstr(name, "..")) return 0;
    snprintf(dir, cap, "%s/Content/%08X/%s", hle_save_root(),
             type, name);
    snprintf(header, hcap, "%s/Content/%08X/%s.header",
             hle_save_root(), type, name);
    return 1;
}
static uint32_t hle_content_create(PPCContext *ctx, uint8_t *base,
                                   int ex) {
    /* (user, root_name, content_data, flags, disposition*,
     *  license_mask*, [cache_size, content_size u64,] overlapped) */
    char root[64], dir[1024], header[1024];
    hle_read_ansi(base, HLE_ARG(1), root, sizeof(root));
    if (!root[0] || !hle_content_paths(base, HLE_ARG(2), dir,
                                       sizeof(dir), header,
                                       sizeof(header)))
        return 87; /* ERROR_INVALID_PARAMETER */
    uint32_t mode = HLE_ARG(3) & 0xF;
    struct stat st;
    int exists = stat(dir, &st) == 0 && S_ISDIR(st.st_mode);
    if (mode == 1 && exists) return 183; /* ALREADY_EXISTS */
    if (mode == 3 && !exists) return 2;  /* FILE_NOT_FOUND */
    char parent[1024];
    snprintf(parent, sizeof(parent), "%s", dir);
    char *slash = strrchr(parent, '/');
    if (slash) { *slash = 0; hle_mkdir_p(parent); }
    if (mode == 5 && exists) hle_rm_rf(dir); /* TRUNCATE_EXISTING */
    hle_mkdir_p(dir);
    FILE *f = fopen(header, "wb");
    if (f) { fwrite(base + HLE_ARG(2), 1, 0x134, f); fclose(f); }
    if (HLE_ARG(4) && hle_ptr_ok(HLE_ARG(4)))
        PPC_STORE32(base, HLE_ARG(4), exists && mode != 5 ? 2 : 1);
    if (HLE_ARG(5) && hle_ptr_ok(HLE_ARG(5)))
        PPC_STORE32(base, HLE_ARG(5), 0); /* license mask: none */
    char linkname[80], target[1024];
    snprintf(linkname, sizeof(linkname), "%s:\\", root);
    snprintf(target, sizeof(target), "cache:\\Content\\%08X\\%s\\",
             PPC_LOAD32(base, HLE_ARG(2) + 4),
             (char *)(base + HLE_ARG(2) + 0x108));
    hle_link_set(linkname, target);
    uint32_t ov = ex ? HLE_ARG(9) : HLE_ARG(6);
    if (hle_ptr_ok(ov)) hle_complete_overlapped(base, ov, 0);
    return 0;
}
HLE_IMPL(XamContentCreate) { HLE_RET(hle_content_create(ctx, base, 0)); }
HLE_IMPL(XamContentCreateEx) { HLE_RET(hle_content_create(ctx, base, 1)); }
HLE_IMPL(XamContentClose) {
    char root[64], linkname[80];
    hle_read_ansi(base, HLE_ARG(0), root, sizeof(root));
    snprintf(linkname, sizeof(linkname), "%s:\\", root);
    hle_link_delete(linkname);
    HLE_RET(0);
}
HLE_IMPL(XamContentDelete) {
    /* (user, content_data, overlapped) */
    char dir[1024], header[1024];
    if (!hle_content_paths(base, HLE_ARG(1), dir, sizeof(dir),
                           header, sizeof(header)))
        HLE_RET(87);
    struct stat st;
    int exists = stat(dir, &st) == 0;
    hle_rm_rf(dir);
    unlink(header);
    if (hle_ptr_ok(HLE_ARG(2)))
        hle_complete_overlapped(base, HLE_ARG(2), exists ? 0 : 2);
    HLE_RET(exists ? 0 : 2);
}
HLE_IMPL(XamContentGetDeviceData) {
    /* (device, XDEVICE_DATA* 0x50: id, type, total u64, free u64,
     *  name wchar[27]@0x18) */
    uint32_t buf = HLE_ARG(1);
    if (!buf) HLE_RET(87);
    memset(base + buf, 0, 0x50);
    PPC_STORE32(base, buf, 1);
    PPC_STORE32(base, buf + 4, 1); /* hard drive */
    struct statvfs vfs;
    if (statvfs(hle_game_root(), &vfs) == 0) {
        PPC_STORE64(base, buf + 8,
                    (uint64_t)vfs.f_blocks * vfs.f_frsize);
        PPC_STORE64(base, buf + 16,
                    (uint64_t)vfs.f_bavail * vfs.f_frsize);
    }
    hle_write_unicode(base, buf + 0x18, "Hard Drive", 10);
    HLE_RET(0);
}
HLE_IMPL(XamContentOpenFile) {
    /* Treated as open-existing content mount (documented approx). */
    HLE_RET(hle_content_create(ctx, base, 0));
}
HLE_IMPL(XamContentSetAttributes) { HLE_RET(0); }
HLE_IMPL(XamContentGetLocalizedString) { HLE_RET(2); }
HLE_IMPL(XamContentRegisterChangeCallback) { HLE_RET(0); }
HLE_IMPL(XamContentGetDeviceSerialNumber) {
    if (hle_ptr_ok(HLE_ARG(1))) PPC_STORE64(base, HLE_ARG(1), 0);
    HLE_RET(0);
}
HLE_IMPL(XamContentIsGameInstalledToHDD) { HLE_RET(0); }
HLE_IMPL(XamContentMountInstalledGame) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamContentQueryLicenseInternal) {
    if (hle_ptr_ok(HLE_ARG(1))) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(0);
}
HLE_IMPL(XamContentGetHeaderInternal) { HLE_RET(2); }
HLE_IMPL(XamContentExistsOnDeviceInternal) { HLE_RET(0); }
HLE_IMPL(XamContentGetLocalizedDeviceData) {
    HLE_RET(HLE_ERR_NOT_SUPPORTED);
}
HLE_IMPL(XamContentGetMountedPackageByRootName) { HLE_RET(0); }
static uint32_t hle_content_enumerator(PPCContext *ctx,
                                       uint8_t *base) {
    /* (user, device, type, flags, items_per, buffer_size*, handle*)
     * Lists header sidecars for the type; items are XCONTENT_DATA
     * 0x134 each. Buffer size out = one item. */
    uint32_t type = HLE_ARG(2);
    HleObject *o = hle_new_object(HLE_OBJ_ENUMERATOR);
    if (!o) return 8;
    o->enum_item_size = 0x134;
    char dir[1024];
    snprintf(dir, sizeof(dir), "%s/Content/%08X", hle_save_root(),
             type);
    DIR *d = opendir(dir);
    if (d) {
        struct dirent *e;
        int cap = 0;
        while ((e = readdir(d)) != NULL) {
            size_t n = strlen(e->d_name);
            if (n < 8 || strcmp(e->d_name + n - 7, ".header"))
                continue;
            char path[1200];
            snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
            FILE *f = fopen(path, "rb");
            if (!f) continue;
            if (o->enum_count == cap) {
                cap = cap ? cap * 2 : 8;
                o->enum_items = (uint8_t *)realloc(
                    o->enum_items, (size_t)cap * 0x134);
            }
            uint8_t *item = o->enum_items
                          + (size_t)o->enum_count * 0x134;
            memset(item, 0, 0x134);
            if (fread(item, 1, 0x134, f) > 0) o->enum_count++;
            fclose(f);
        }
        closedir(d);
    }
    if (HLE_ARG(5) && hle_ptr_ok(HLE_ARG(5)))
        PPC_STORE32(base, HLE_ARG(5), 0x134);
    if (HLE_ARG(6) && hle_ptr_ok(HLE_ARG(6)))
        PPC_STORE32(base, HLE_ARG(6), hle_handle_for(o));
    return 0;
}

/* ---- XeCrypt AES-128 (own implementation) -----------------------
 * State is host-side keyed by guest state address (0x160 guest
 * struct untouched except a magic marker). S-box generated from
 * GF(2^8) inverse + affine transform: no table transcription. */
typedef struct {
    uint32_t guest_addr;
    uint8_t rk[176];
    int valid;
} HleAesCtx;
static HleAesCtx hle_aes[16];
static uint8_t hle_aes_sbox[256], hle_aes_inv[256];
static int hle_aes_ready;
static uint8_t hle_gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = (a << 1) ^ ((a & 0x80) ? 0x1B : 0);
        b >>= 1;
    }
    return r;
}
static void hle_aes_init_tables(void) {
    if (hle_aes_ready) return;
    int i;
    for (i = 0; i < 256; i++) {
        uint8_t inv = 0;
        if (i) {
            int j;
            for (j = 1; j < 256; j++)
                if (hle_gf_mul((uint8_t)i, (uint8_t)j) == 1) {
                    inv = (uint8_t)j; break;
                }
        }
        uint8_t s = inv ^ (uint8_t)((inv << 1) | (inv >> 7))
                  ^ (uint8_t)((inv << 2) | (inv >> 6))
                  ^ (uint8_t)((inv << 3) | (inv >> 5))
                  ^ (uint8_t)((inv << 4) | (inv >> 4)) ^ 0x63;
        hle_aes_sbox[i] = s;
        hle_aes_inv[s] = (uint8_t)i;
    }
    hle_aes_ready = 1;
}
static HleAesCtx *hle_aes_ctx(uint32_t addr, int create) {
    int i, free_slot = -1;
    for (i = 0; i < 16; i++) {
        if (hle_aes[i].valid && hle_aes[i].guest_addr == addr)
            return &hle_aes[i];
        if (!hle_aes[i].valid && free_slot < 0) free_slot = i;
    }
    if (!create || free_slot < 0) return NULL;
    hle_aes[free_slot].guest_addr = addr;
    hle_aes[free_slot].valid = 1;
    return &hle_aes[free_slot];
}
static void hle_aes_expand(HleAesCtx *c, const uint8_t *key) {
    static const uint8_t rcon[10] =
        {1,2,4,8,16,32,64,128,27,54};
    hle_aes_init_tables();
    memcpy(c->rk, key, 16);
    int i;
    for (i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, c->rk + (i - 1) * 4, 4);
        if (i % 4 == 0) {
            uint8_t x = t[0];
            t[0] = hle_aes_sbox[t[1]] ^ rcon[i / 4 - 1];
            t[1] = hle_aes_sbox[t[2]];
            t[2] = hle_aes_sbox[t[3]];
            t[3] = hle_aes_sbox[x];
        }
        int j;
        for (j = 0; j < 4; j++)
            c->rk[i * 4 + j] = c->rk[(i - 4) * 4 + j] ^ t[j];
    }
}
static void hle_aes_block(HleAesCtx *c, const uint8_t *in,
                          uint8_t *out, int encrypt) {
    uint8_t s[16];
    int round, i;
    memcpy(s, in, 16);
    if (encrypt) {
        for (i = 0; i < 16; i++) s[i] ^= c->rk[i];
        for (round = 1; round < 10; round++) {
            uint8_t t[16];
            for (i = 0; i < 16; i++) t[i] = hle_aes_sbox[s[i]];
            /* ShiftRows: state index = col*4+row */
            for (i = 0; i < 16; i++) {
                int row = i % 4, col = i / 4;
                s[col * 4 + row] = t[((col + row) % 4) * 4 + row];
            }
            for (i = 0; i < 4; i++) {
                uint8_t *a = s + i * 4;
                uint8_t x[4];
                memcpy(x, a, 4);
                a[0] = hle_gf_mul(x[0],2) ^ hle_gf_mul(x[1],3)
                     ^ x[2] ^ x[3];
                a[1] = x[0] ^ hle_gf_mul(x[1],2)
                     ^ hle_gf_mul(x[2],3) ^ x[3];
                a[2] = x[0] ^ x[1] ^ hle_gf_mul(x[2],2)
                     ^ hle_gf_mul(x[3],3);
                a[3] = hle_gf_mul(x[0],3) ^ x[1] ^ x[2]
                     ^ hle_gf_mul(x[3],2);
            }
            for (i = 0; i < 16; i++) s[i] ^= c->rk[round * 16 + i];
        }
        uint8_t t[16];
        for (i = 0; i < 16; i++) t[i] = hle_aes_sbox[s[i]];
        for (i = 0; i < 16; i++) {
            int row = i % 4, col = i / 4;
            s[col * 4 + row] = t[((col + row) % 4) * 4 + row];
        }
        for (i = 0; i < 16; i++) s[i] ^= c->rk[160 + i];
    } else {
        for (i = 0; i < 16; i++) s[i] ^= c->rk[160 + i];
        for (round = 9; round >= 1; round--) {
            uint8_t t[16];
            for (i = 0; i < 16; i++) {
                int row = i % 4, col = i / 4;
                t[col * 4 + row] = s[((col - row + 4) % 4) * 4 + row];
            }
            for (i = 0; i < 16; i++) s[i] = hle_aes_inv[t[i]];
            for (i = 0; i < 16; i++) s[i] ^= c->rk[round * 16 + i];
            for (i = 0; i < 4; i++) {
                uint8_t *a = s + i * 4;
                uint8_t x[4];
                memcpy(x, a, 4);
                a[0] = hle_gf_mul(x[0],14) ^ hle_gf_mul(x[1],11)
                     ^ hle_gf_mul(x[2],13) ^ hle_gf_mul(x[3],9);
                a[1] = hle_gf_mul(x[0],9) ^ hle_gf_mul(x[1],14)
                     ^ hle_gf_mul(x[2],11) ^ hle_gf_mul(x[3],13);
                a[2] = hle_gf_mul(x[0],13) ^ hle_gf_mul(x[1],9)
                     ^ hle_gf_mul(x[2],14) ^ hle_gf_mul(x[3],11);
                a[3] = hle_gf_mul(x[0],11) ^ hle_gf_mul(x[1],13)
                     ^ hle_gf_mul(x[2],9) ^ hle_gf_mul(x[3],14);
            }
        }
        uint8_t t[16];
        for (i = 0; i < 16; i++) {
            int row = i % 4, col = i / 4;
            t[col * 4 + row] = s[((col - row + 4) % 4) * 4 + row];
        }
        for (i = 0; i < 16; i++) s[i] = hle_aes_inv[t[i]];
        for (i = 0; i < 16; i++) s[i] ^= c->rk[i];
    }
    memcpy(out, s, 16);
}
HLE_IMPL(XeCryptAesKey) {
    HleAesCtx *c = hle_aes_ctx(HLE_ARG(0), 1);
    if (c && HLE_ARG(1)) hle_aes_expand(c, base + HLE_ARG(1));
    HLE_RET(0);
}
static void hle_aes_ecb(PPCContext *ctx, uint8_t *base, int enc) {
    /* (state, in, out) one block; XeCryptAesEcb adds encrypt flag
     * as arg3 in some layouts, arg2 is out either way. */
    HleAesCtx *c = hle_aes_ctx(HLE_ARG(0), 0);
    if (c && HLE_ARG(1) && HLE_ARG(2)) {
        uint8_t tmp[16];
        hle_aes_block(c, base + HLE_ARG(1), tmp, enc);
        memcpy(base + HLE_ARG(2), tmp, 16);
    }
}
HLE_IMPL(XeCryptAesEcb) {
    hle_aes_ecb(ctx, base, HLE_ARG(3) ? 1 : 0);
    HLE_RET(0);
}
HLE_IMPL(XeCryptAesEncryptOne) { hle_aes_ecb(ctx, base, 1); HLE_RET(0); }
HLE_IMPL(XeCryptAesDecryptOne) { hle_aes_ecb(ctx, base, 0); HLE_RET(0); }
static void hle_aes_cbc(PPCContext *ctx, uint8_t *base, int enc,
                        int len_arg, int out_arg, int iv_arg) {
    /* (state, in, len, out, iv*, encrypt) */
    HleAesCtx *c = hle_aes_ctx(HLE_ARG(0), 0);
    uint32_t len = HLE_ARG(len_arg) & ~15u;
    if (!c || !HLE_ARG(1) || !HLE_ARG(out_arg)) return;
    uint8_t iv[16] = {0};
    if (HLE_ARG(iv_arg)) memcpy(iv, base + HLE_ARG(iv_arg), 16);
    uint32_t off;
    for (off = 0; off < len; off += 16) {
        uint8_t blk[16], out[16];
        memcpy(blk, base + HLE_ARG(1) + off, 16);
        if (enc) {
            int i;
            for (i = 0; i < 16; i++) blk[i] ^= iv[i];
            hle_aes_block(c, blk, out, 1);
            memcpy(iv, out, 16);
        } else {
            hle_aes_block(c, blk, out, 0);
            int i;
            for (i = 0; i < 16; i++) out[i] ^= iv[i];
            memcpy(iv, blk, 16);
        }
        memcpy(base + HLE_ARG(out_arg) + off, out, 16);
    }
    if (HLE_ARG(iv_arg)) memcpy(base + HLE_ARG(iv_arg), iv, 16);
}
HLE_IMPL(XeCryptAesCbc) {
    hle_aes_cbc(ctx, base, HLE_ARG(5) ? 1 : 0, 2, 3, 4);
    HLE_RET(0);
}
HLE_IMPL(XeCryptAesCbcEncrypt) {
    hle_aes_cbc(ctx, base, 1, 2, 3, 4);
    HLE_RET(0);
}
HLE_IMPL(XeCryptAesCbcDecrypt) {
    hle_aes_cbc(ctx, base, 0, 2, 3, 4);
    HLE_RET(0);
}
HLE_IMPL(XeCryptAesCreateKeySchedule) {
    /* (key, schedule_out) approx: expand into host ctx keyed by
     * schedule address so EncryptOne(state=schedule) works. */
    HleAesCtx *c = hle_aes_ctx(HLE_ARG(1), 1);
    if (c && HLE_ARG(0)) hle_aes_expand(c, base + HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(XeCryptAesCtr) {
    /* (state, in, len, out, iv*) counter BE increment */
    HleAesCtx *c = hle_aes_ctx(HLE_ARG(0), 0);
    if (c && HLE_ARG(1) && HLE_ARG(3)) {
        uint8_t ctr[16] = {0};
        if (HLE_ARG(4)) memcpy(ctr, base + HLE_ARG(4), 16);
        uint32_t off;
        for (off = 0; off < HLE_ARG(2); off += 16) {
            uint8_t ks[16];
            hle_aes_block(c, ctr, ks, 1);
            uint32_t n = HLE_ARG(2) - off > 16
                       ? 16 : HLE_ARG(2) - off;
            uint32_t i;
            for (i = 0; i < n; i++)
                base[HLE_ARG(3) + off + i]
                    = base[HLE_ARG(1) + off + i] ^ ks[i];
            for (i = 16; i-- > 0;) if (++ctr[i]) break;
        }
        if (HLE_ARG(4)) memcpy(base + HLE_ARG(4), ctr, 16);
    }
    HLE_RET(0);
}
HLE_IMPL(XeCryptAesCbcMac) {
    /* (state, in, len, mac_out, iv*) CBC-MAC, last block out */
    HleAesCtx *c = hle_aes_ctx(HLE_ARG(0), 0);
    if (c && HLE_ARG(1) && HLE_ARG(3)) {
        uint8_t iv[16] = {0};
        if (HLE_ARG(4)) memcpy(iv, base + HLE_ARG(4), 16);
        uint32_t off, len = HLE_ARG(2) & ~15u;
        for (off = 0; off < len; off += 16) {
            uint8_t blk[16];
            memcpy(blk, base + HLE_ARG(1) + off, 16);
            int i;
            for (i = 0; i < 16; i++) blk[i] ^= iv[i];
            hle_aes_block(c, blk, iv, 1);
        }
        memcpy(base + HLE_ARG(3), iv, 16);
    }
    HLE_RET(0);
}
HLE_IMPL(XeCryptAesDmMac) {
    /* Davies-Meyer: H = E_H(block) xor block, chained. */
    HleAesCtx *c = hle_aes_ctx(HLE_ARG(0), 0);
    if (c && HLE_ARG(1) && HLE_ARG(3)) {
        uint8_t h[16] = {0};
        if (HLE_ARG(4)) memcpy(h, base + HLE_ARG(4), 16);
        uint32_t off, len = HLE_ARG(2) & ~15u;
        for (off = 0; off < len; off += 16) {
            uint8_t blk[16], out[16];
            memcpy(blk, base + HLE_ARG(1) + off, 16);
            hle_aes_block(c, blk, out, 1);
            int i;
            for (i = 0; i < 16; i++) h[i] = out[i] ^ blk[i] ^ h[i];
        }
        memcpy(base + HLE_ARG(3), h, 16);
    }
    HLE_RET(0);
}

/* XeCrypt big-number byte helpers (real, trivial semantics) */
HLE_IMPL(XeCryptBnDw_Copy) {
    if (HLE_ARG(0) && HLE_ARG(1))
        memcpy(base + HLE_ARG(0), base + HLE_ARG(1),
               HLE_ARG(2) * 4);
    HLE_RET(0);
}
HLE_IMPL(XeCryptBnQw_Copy) {
    if (HLE_ARG(0) && HLE_ARG(1))
        memcpy(base + HLE_ARG(0), base + HLE_ARG(1),
               HLE_ARG(2) * 8);
    HLE_RET(0);
}
HLE_IMPL(XeCryptBnDw_Zero) {
    if (HLE_ARG(0)) memset(base + HLE_ARG(0), 0, HLE_ARG(1) * 4);
    HLE_RET(0);
}
HLE_IMPL(XeCryptBnQw_Zero) {
    if (HLE_ARG(0)) memset(base + HLE_ARG(0), 0, HLE_ARG(1) * 8);
    HLE_RET(0);
}
static void hle_bn_swap(uint8_t *base, uint32_t dst, uint32_t src,
                        uint32_t count, int unit) {
    if (!dst || !src) return;
    uint8_t tmp[4096];
    uint32_t bytes = count * (uint32_t)unit;
    if (bytes > sizeof(tmp)) bytes = sizeof(tmp);
    memcpy(tmp, base + src, bytes);
    uint32_t i;
    for (i = 0; i + (uint32_t)unit <= bytes; i += (uint32_t)unit) {
        int j;
        for (j = 0; j < unit; j++)
            base[dst + i + j] = tmp[i + unit - 1 - j];
    }
}
HLE_IMPL(XeCryptBnDw_SwapLeBe) {
    hle_bn_swap(base, HLE_ARG(0), HLE_ARG(1), HLE_ARG(2), 4);
    HLE_RET(0);
}
HLE_IMPL(XeCryptBnQw_SwapLeBe) {
    hle_bn_swap(base, HLE_ARG(0), HLE_ARG(1), HLE_ARG(2), 8);
    HLE_RET(0);
}
HLE_IMPL(XeCryptBnQw_SwapDwQw) {
    /* swap dword halves inside each qword */
    if (HLE_ARG(0) && HLE_ARG(1)) {
        uint32_t i;
        for (i = 0; i < HLE_ARG(2); i++) {
            uint32_t a = PPC_LOAD32(base, HLE_ARG(1) + i * 8);
            uint32_t b = PPC_LOAD32(base, HLE_ARG(1) + i * 8 + 4);
            PPC_STORE32(base, HLE_ARG(0) + i * 8, b);
            PPC_STORE32(base, HLE_ARG(0) + i * 8 + 4, a);
        }
    }
    HLE_RET(0);
}
HLE_IMPL(XeCryptBnQw_SwapDwQwLeBe) {
    hle_bn_swap(base, HLE_ARG(0), HLE_ARG(1), HLE_ARG(2), 8);
    HLE_RET(0);
}
HLE_IMPL(XeCryptBnQwNeCompare) {
    /* compare qword arrays as BE numbers, return -1/0/1 approx */
    uint32_t i, n = HLE_ARG(2);
    for (i = 0; i < n; i++) {
        uint64_t a = PPC_LOAD64(base, HLE_ARG(0) + i * 8);
        uint64_t b = PPC_LOAD64(base, HLE_ARG(1) + i * 8);
        if (a != b) HLE_RET(a > b ? 1 : 0xFFFFFFFFu);
    }
    HLE_RET(0);
}

/* ---- SHA-224/256/384/512 (own implementation) ------------------ */
typedef struct {
    uint32_t guest_addr;
    int bits; /* 224/256/384/512 */
    uint32_t h32[8];
    uint64_t h64[8];
    uint64_t total;
    uint8_t buf[128];
    int buflen;
    int valid;
} HleShaCtx;
static HleShaCtx hle_sha[16];
static HleShaCtx *hle_sha_ctx(uint32_t addr, int bits, int create) {
    int i, free_slot = -1;
    for (i = 0; i < 16; i++) {
        if (hle_sha[i].valid && hle_sha[i].guest_addr == addr)
            return &hle_sha[i];
        if (!hle_sha[i].valid && free_slot < 0) free_slot = i;
    }
    if (!create || free_slot < 0) return NULL;
    HleShaCtx *c = &hle_sha[free_slot];
    memset(c, 0, sizeof(*c));
    c->guest_addr = addr;
    c->bits = bits;
    c->valid = 1;
    return c;
}
#define HLE_ROR32(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
#define HLE_ROR64(x,n) (((x) >> (n)) | ((x) << (64 - (n))))
static const uint32_t hle_sha256_k[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
 0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
 0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
 0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
 0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
 0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
 0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
 0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
 0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static void hle_sha256_block(HleShaCtx *c, const uint8_t *p) {
    uint32_t w[64];
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16)
             | ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = HLE_ROR32(w[i-15],7) ^ HLE_ROR32(w[i-15],18)
                    ^ (w[i-15] >> 3);
        uint32_t s1 = HLE_ROR32(w[i-2],17) ^ HLE_ROR32(w[i-2],19)
                    ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->h32[0],b=c->h32[1],d=c->h32[3],e=c->h32[4];
    uint32_t f=c->h32[5],g=c->h32[6],h=c->h32[7],cc=c->h32[2];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = HLE_ROR32(e,6) ^ HLE_ROR32(e,11)
                    ^ HLE_ROR32(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + hle_sha256_k[i] + w[i];
        uint32_t S0 = HLE_ROR32(a,2) ^ HLE_ROR32(a,13)
                    ^ HLE_ROR32(a,22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h32[0]+=a; c->h32[1]+=b; c->h32[2]+=cc; c->h32[3]+=d;
    c->h32[4]+=e; c->h32[5]+=f; c->h32[6]+=g; c->h32[7]+=h;
}
static const uint64_t hle_sha512_k[80] = {
 0x428a2f98d728ae22ull,0x7137449123ef65cdull,0xb5c0fbcfec4d3b2full,
 0xe9b5dba58189dbbcull,0x3956c25bf348b538ull,0x59f111f1b605d019ull,
 0x923f82a4af194f9bull,0xab1c5ed5da6d8118ull,0xd807aa98a3030242ull,
 0x12835b0145706fbeull,0x243185be4ee4b28cull,0x550c7dc3d5ffb4e2ull,
 0x72be5d74f27b896full,0x80deb1fe3b1696b1ull,0x9bdc06a725c71235ull,
 0xc19bf174cf692694ull,0xe49b69c19ef14ad2ull,0xefbe4786384f25e3ull,
 0x0fc19dc68b8cd5b5ull,0x240ca1cc77ac9c65ull,0x2de92c6f592b0275ull,
 0x4a7484aa6ea6e483ull,0x5cb0a9dcbd41fbd4ull,0x76f988da831153b5ull,
 0x983e5152ee66dfabull,0xa831c66d2db43210ull,0xb00327c898fb213full,
 0xbf597fc7beef0ee4ull,0xc6e00bf33da88fc2ull,0xd5a79147930aa725ull,
 0x06ca6351e003826full,0x142929670a0e6e70ull,0x27b70a8546d22ffcull,
 0x2e1b21385c26c926ull,0x4d2c6dfc5ac42aedull,0x53380d139d95b3dfull,
 0x650a73548baf63deull,0x766a0abb3c77b2a8ull,0x81c2c92e47edaee6ull,
 0x92722c851482353bull,0xa2bfe8a14cf10364ull,0xa81a664bbc423001ull,
 0xc24b8b70d0f89791ull,0xc76c51a30654be30ull,0xd192e819d6ef5218ull,
 0xd69906245565a910ull,0xf40e35855771202aull,0x106aa07032bbd1b8ull,
 0x19a4c116b8d2d0c8ull,0x1e376c085141ab53ull,0x2748774cdf8eeb99ull,
 0x34b0bcb5e19b48a8ull,0x391c0cb3c5c95a63ull,0x4ed8aa4ae3418acbull,
 0x5b9cca4f7763e373ull,0x682e6ff3d6b2b8a3ull,0x748f82ee5defb2fcull,
 0x78a5636f43172f60ull,0x84c87814a1f0ab72ull,0x8cc702081a6439ecull,
 0x90befffa23631e28ull,0xa4506cebde82bde9ull,0xbef9a3f7b2c67915ull,
 0xc67178f2e372532bull,0xca273eceea26619cull,0xd186b8c721c0c207ull,
 0xeada7dd6cde0eb1eull,0xf57d4f7fee6ed178ull,0x06f067aa72176fbaull,
 0x0a637dc5a2c898a6ull,0x113f9804bef90daeull,0x1b710b35131c471bull,
 0x28db77f523047d84ull,0x32caab7b40c72493ull,0x3c9ebe0a15c9bebcull,
 0x431d67c49c100d4cull,0x4cc5d4becb3e42b6ull,0x597f299cfc657e2aull,
 0x5fcb6fab3ad6faecull,0x6c44198c4a475817ull};
static void hle_sha512_block(HleShaCtx *c, const uint8_t *p) {
    uint64_t w[80];
    int i, j;
    for (i = 0; i < 16; i++) {
        w[i] = 0;
        for (j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[i*8+j];
    }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = HLE_ROR64(w[i-15],1) ^ HLE_ROR64(w[i-15],8)
                    ^ (w[i-15] >> 7);
        uint64_t s1 = HLE_ROR64(w[i-2],19) ^ HLE_ROR64(w[i-2],61)
                    ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a=c->h64[0],b=c->h64[1],cc=c->h64[2],d=c->h64[3];
    uint64_t e=c->h64[4],f=c->h64[5],g=c->h64[6],h=c->h64[7];
    for (i = 0; i < 80; i++) {
        uint64_t S1 = HLE_ROR64(e,14) ^ HLE_ROR64(e,18)
                    ^ HLE_ROR64(e,41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + hle_sha512_k[i] + w[i];
        uint64_t S0 = HLE_ROR64(a,28) ^ HLE_ROR64(a,34)
                    ^ HLE_ROR64(a,39);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h64[0]+=a; c->h64[1]+=b; c->h64[2]+=cc; c->h64[3]+=d;
    c->h64[4]+=e; c->h64[5]+=f; c->h64[6]+=g; c->h64[7]+=h;
}
static void hle_sha_init(HleShaCtx *c, int bits) {
    c->bits = bits;
    c->total = 0;
    c->buflen = 0;
    static const uint32_t iv256[8] = {0x6a09e667,0xbb67ae85,
        0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,
        0x5be0cd19};
    static const uint32_t iv224[8] = {0xc1059ed8,0x367cd507,
        0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,
        0xbefa4fa4};
    static const uint64_t iv512[8] = {0x6a09e667f3bcc908ull,
        0xbb67ae8584caa73bull,0x3c6ef372fe94f82bull,
        0xa54ff53a5f1d36f1ull,0x510e527fade682d1ull,
        0x9b05688c2b3e6c1full,0x1f83d9abfb41bd6bull,
        0x5be0cd19137e2179ull};
    static const uint64_t iv384[8] = {0xcbbb9d5dc1059ed8ull,
        0x629a292a367cd507ull,0x9159015a3070dd17ull,
        0x152fecd8f70e5939ull,0x67332667ffc00b31ull,
        0x8eb44a8768581511ull,0xdb0c2e0d64f98fa7ull,
        0x47b5481dbefa4fa4ull};
    memcpy(c->h32, bits == 224 ? iv224 : iv256, 32);
    memcpy(c->h64, bits == 384 ? iv384 : iv512, 64);
}
static void hle_sha_update(HleShaCtx *c, const uint8_t *data,
                           uint32_t len) {
    int block = c->bits >= 384 ? 128 : 64;
    c->total += len;
    while (len) {
        int take = block - c->buflen;
        if ((uint32_t)take > len) take = (int)len;
        memcpy(c->buf + c->buflen, data, (size_t)take);
        c->buflen += take;
        data += take;
        len -= (uint32_t)take;
        if (c->buflen == block) {
            if (block == 128) hle_sha512_block(c, c->buf);
            else hle_sha256_block(c, c->buf);
            c->buflen = 0;
        }
    }
}
static void hle_sha_final(HleShaCtx *c, uint8_t *out) {
    int block = c->bits >= 384 ? 128 : 64;
    int lenbytes = block == 128 ? 16 : 8;
    uint64_t bits_total = c->total * 8;
    uint8_t pad = 0x80;
    hle_sha_update(c, &pad, 1);
    pad = 0;
    while (c->buflen != block - lenbytes)
        hle_sha_update(c, &pad, 1);
    uint8_t lenbuf[16] = {0};
    int i;
    for (i = 0; i < 8; i++)
        lenbuf[lenbytes - 1 - i] = (uint8_t)(bits_total >> (i * 8));
    /* feed length without counting it in total again */
    for (i = 0; i < lenbytes; i++) {
        c->buf[c->buflen++] = lenbuf[i];
        if (c->buflen == block) {
            if (block == 128) hle_sha512_block(c, c->buf);
            else hle_sha256_block(c, c->buf);
            c->buflen = 0;
        }
    }
    int outlen = c->bits / 8;
    if (c->bits >= 384) {
        for (i = 0; i < outlen; i++)
            out[i] = (uint8_t)(c->h64[i / 8] >> (56 - (i % 8) * 8));
    } else {
        for (i = 0; i < outlen; i++)
            out[i] = (uint8_t)(c->h32[i / 4] >> (24 - (i % 4) * 8));
    }
}
#define HLE_SHA_FUNCS(bits) \
HLE_IMPL(XeCryptSha##bits##Init) { \
    HleShaCtx *c = hle_sha_ctx(HLE_ARG(0), bits, 1); \
    if (c) hle_sha_init(c, bits); \
    HLE_RET(0); \
} \
HLE_IMPL(XeCryptSha##bits##Update) { \
    HleShaCtx *c = hle_sha_ctx(HLE_ARG(0), bits, 1); \
    if (c && HLE_ARG(1)) \
        hle_sha_update(c, base + HLE_ARG(1), HLE_ARG(2)); \
    HLE_RET(0); \
} \
HLE_IMPL(XeCryptSha##bits##Final) { \
    HleShaCtx *c = hle_sha_ctx(HLE_ARG(0), bits, 0); \
    if (c && HLE_ARG(1)) hle_sha_final(c, base + HLE_ARG(1)); \
    HLE_RET(0); \
} \
HLE_IMPL(XeCryptSha##bits) { \
    /* one-shot (in, len, out) */ \
    HleShaCtx tmp; \
    memset(&tmp, 0, sizeof(tmp)); \
    hle_sha_init(&tmp, bits); \
    if (HLE_ARG(0)) hle_sha_update(&tmp, base + HLE_ARG(0), \
                                   HLE_ARG(1)); \
    if (HLE_ARG(2)) hle_sha_final(&tmp, base + HLE_ARG(2)); \
    HLE_RET(0); \
}
HLE_SHA_FUNCS(256)
HLE_SHA_FUNCS(384)
HLE_SHA_FUNCS(512)
/* SHA-224: Init/Update/Final exist; one-shot may not. */
HLE_IMPL(XeCryptSha224Init) {
    HleShaCtx *c = hle_sha_ctx(HLE_ARG(0), 224, 1);
    if (c) hle_sha_init(c, 224);
    HLE_RET(0);
}

/* ---- guest printf family + CRC32 --------------------------------
 * Formatter shared by sprintf/snprintf/variants/wsprintf.
 * Args are PPC varargs in r4.. / stack slots (HLE_ARG from a
 * base index), or a guest va_list pointer for v* forms (array of
 * BE words). Supports %d %i %u %x %X %o %s %c %p %f %g %e %%,
 * width/precision/zero-pad/left-justify, l/ll length (64-bit
 * values occupy a register pair slot approx: read HLE_ARG64). */
static uint64_t hle_arg64(PPCContext *ctx, uint8_t *base, int i,
                          uint32_t va) {
    if (va) return ((uint64_t)PPC_LOAD32(base, va + i * 4) << 32)
                 | PPC_LOAD32(base, va + i * 4 + 4);
    return ((uint64_t)HLE_ARG(i) << 32) | HLE_ARG(i + 1);
}
static uint32_t hle_arg32(PPCContext *ctx, uint8_t *base, int i,
                          uint32_t va) {
    return va ? PPC_LOAD32(base, va + i * 4) : HLE_ARG(i);
}
static int hle_vformat(PPCContext *ctx, uint8_t *base, char *out,
                       int cap, const char *fmt, int arg_base,
                       uint32_t va, int wide) {
    int pos = 0, argi = arg_base;
    const char *p = fmt;
    /* wide fmt already converted to narrow by caller */
    (void)wide;
    while (*p) {
        if (*p != '%') {
            if (pos < cap - 1) out[pos] = *p;
            pos++; p++;
            continue;
        }
        p++;
        if (*p == '%') {
            if (pos < cap - 1) out[pos] = '%';
            pos++; p++;
            continue;
        }
        char specbuf[32];
        int si = 0;
        specbuf[si++] = '%';
        while (*p && strchr("-+ #0", *p) && si < 28)
            specbuf[si++] = *p++;
        if (*p == '*') { /* width from arg: skip value */
            argi++; p++;
        } else {
            while (*p >= '0' && *p <= '9' && si < 28)
                specbuf[si++] = *p++;
        }
        if (*p == '.') {
            if (si < 28) specbuf[si++] = *p;
            p++;
            if (*p == '*') { argi++; p++; }
            else while (*p >= '0' && *p <= '9' && si < 28)
                specbuf[si++] = *p++;
        }
        int is64 = 0;
        while (*p == 'l' || *p == 'h' || *p == 'I') {
            if (*p == 'l') is64++;
            p++;
            if (p[-1] == 'I') { while (*p >= '0' && *p <= '9') p++; }
        }
        char spec = *p ? *p++ : 0;
        if (!spec) break;
        char piece[1024];
        piece[0] = 0;
        if (spec == 's' || spec == 'S') {
            uint32_t v = hle_arg32(ctx, base, argi++, va);
            char s[768];
            s[0] = 0;
            if (v) {
                if (spec == 'S' || wide) {
                    int i;
                    for (i = 0; i < 767; i++) {
                        uint32_t c = PPC_LOAD16(base, v + i * 2);
                        if (!c) break;
                        s[i] = c < 128 ? (char)c : '?';
                        s[i + 1] = 0;
                    }
                } else hle_read_ansi(base, v, s, sizeof(s));
            } else snprintf(s, sizeof(s), "(null)");
            specbuf[si++] = 's'; specbuf[si] = 0;
            snprintf(piece, sizeof(piece), specbuf, s);
        } else if (spec == 'd' || spec == 'i') {
            if (is64 >= 2 || is64 == 1) {
                int64_t v = (int64_t)hle_arg64(ctx, base, argi, va);
                argi += va ? 2 : 2;
                specbuf[si++] = 'l'; specbuf[si++] = 'l';
                specbuf[si++] = 'd'; specbuf[si] = 0;
                snprintf(piece, sizeof(piece), specbuf,
                         (long long)v);
            } else {
                int32_t v = (int32_t)hle_arg32(ctx, base, argi++, va);
                specbuf[si++] = 'd'; specbuf[si] = 0;
                snprintf(piece, sizeof(piece), specbuf, v);
            }
        } else if (spec == 'u' || spec == 'x' || spec == 'X'
                   || spec == 'o' || spec == 'p') {
            if (is64) {
                uint64_t v = hle_arg64(ctx, base, argi, va);
                argi += 2;
                specbuf[si++] = 'l'; specbuf[si++] = 'l';
                specbuf[si++] = spec == 'p' ? 'x' : spec;
                specbuf[si] = 0;
                snprintf(piece, sizeof(piece), specbuf,
                         (unsigned long long)v);
            } else {
                uint32_t v = hle_arg32(ctx, base, argi++, va);
                specbuf[si++] = spec == 'p' ? 'x' : spec;
                specbuf[si] = 0;
                snprintf(piece, sizeof(piece), specbuf, v);
            }
        } else if (spec == 'c' || spec == 'C') {
            uint32_t v = hle_arg32(ctx, base, argi++, va);
            piece[0] = v ? (char)v : ' ';
            piece[1] = 0;
        } else if (spec == 'f' || spec == 'g' || spec == 'e'
                   || spec == 'E' || spec == 'G') {
            /* Xenon varargs: double in FPR, shadowed in GPR pair
             * approx — read 64-bit slot as double bits. */
            uint64_t bits = hle_arg64(ctx, base, argi, va);
            argi += 2;
            double d;
            memcpy(&d, &bits, 8);
            specbuf[si++] = spec; specbuf[si] = 0;
            snprintf(piece, sizeof(piece), specbuf, d);
        } else {
            piece[0] = spec; piece[1] = 0;
        }
        int n = (int)strlen(piece);
        int i;
        for (i = 0; i < n; i++) {
            if (pos < cap - 1) out[pos] = piece[i];
            pos++;
        }
    }
    if (cap > 0) out[pos < cap ? pos : cap - 1] = 0;
    return pos;
}
static void hle_read_fmt(uint8_t *base, uint32_t addr, char *out,
                         int cap, int wide) {
    if (!wide) { hle_read_ansi(base, addr, out, cap); return; }
    int i;
    for (i = 0; i < cap - 1; i++) {
        uint32_t c = addr ? PPC_LOAD16(base, addr + i * 2) : 0;
        if (!c) break;
        out[i] = c < 128 ? (char)c : '?';
    }
    out[i] = 0;
}
static void hle_write_str(uint8_t *base, uint32_t dst,
                          const char *s, int wide) {
    if (!dst) return;
    if (!wide) { memcpy(base + dst, s, strlen(s) + 1); return; }
    int i;
    for (i = 0; s[i]; i++)
        PPC_STORE16(base, dst + i * 2, (uint8_t)s[i]);
    PPC_STORE16(base, dst + i * 2, 0);
}
static int hle_sprintf_common(PPCContext *ctx, uint8_t *base,
                              int bounded, int wide, int vform) {
    /* sprintf(dst, fmt, ...) snprintf(dst, n, fmt, ...)
     * vsprintf(dst, fmt, va) vsnprintf(dst, n, fmt, va)
     * _scprintf(fmt, ...) _vscprintf(fmt, va) */
    char fmt[1024];
    static char out[8192];
    uint32_t dst = 0;
    int cap = (int)sizeof(out);
    int fmt_arg, arg_base;
    uint32_t va = 0;
    if (bounded == 2) { /* count only */
        fmt_arg = 0;
        arg_base = 1;
        if (vform) { va = HLE_ARG(1); arg_base = 0; }
    } else if (bounded == 1) {
        dst = HLE_ARG(0);
        cap = (int)HLE_ARG(1);
        if (cap > (int)sizeof(out)) cap = (int)sizeof(out);
        if (cap < 0) cap = 0;
        fmt_arg = 2;
        arg_base = 3;
        if (vform) { va = HLE_ARG(3); arg_base = 0; }
    } else {
        dst = HLE_ARG(0);
        fmt_arg = 1;
        arg_base = 2;
        if (vform) { va = HLE_ARG(2); arg_base = 0; }
    }
    hle_read_fmt(base, HLE_ARG(fmt_arg), fmt, sizeof(fmt), wide);
    int n = hle_vformat(ctx, base, out, cap > 0 ? cap : 1, fmt,
                        arg_base, va, wide);
    if (dst && bounded != 2) hle_write_str(base, dst, out, wide);
    return n;
}
HLE_IMPL(sprintf) { HLE_RET(hle_sprintf_common(ctx, base, 0, 0, 0)); }
HLE_IMPL(_snprintf) { HLE_RET(hle_sprintf_common(ctx, base, 1, 0, 0)); }
HLE_IMPL(_scprintf) { HLE_RET(hle_sprintf_common(ctx, base, 2, 0, 0)); }
HLE_IMPL(vsprintf) { HLE_RET(hle_sprintf_common(ctx, base, 0, 0, 1)); }
HLE_IMPL(_vsnprintf) { HLE_RET(hle_sprintf_common(ctx, base, 1, 0, 1)); }
HLE_IMPL(_vscprintf) { HLE_RET(hle_sprintf_common(ctx, base, 2, 0, 1)); }
HLE_IMPL(swprintf) { HLE_RET(hle_sprintf_common(ctx, base, 0, 1, 0)); }
HLE_IMPL(_snwprintf) { HLE_RET(hle_sprintf_common(ctx, base, 1, 1, 0)); }
HLE_IMPL(_scwprintf) { HLE_RET(hle_sprintf_common(ctx, base, 2, 1, 0)); }
HLE_IMPL(vswprintf) { HLE_RET(hle_sprintf_common(ctx, base, 0, 1, 1)); }
HLE_IMPL(_vsnwprintf) { HLE_RET(hle_sprintf_common(ctx, base, 1, 1, 1)); }
HLE_IMPL(_vscwprintf) { HLE_RET(hle_sprintf_common(ctx, base, 2, 1, 1)); }
HLE_IMPL(wsprintfA) { HLE_RET(hle_sprintf_common(ctx, base, 0, 0, 0)); }
HLE_IMPL(wsprintfW) { HLE_RET(hle_sprintf_common(ctx, base, 0, 1, 0)); }
HLE_IMPL(XamFormatMessage) {
    /* approx: (dst, size, fmt, ...) same head as snprintf */
    HLE_RET(hle_sprintf_common(ctx, base, 1, 1, 0));
}
HLE_IMPL(RtlComputeCrc32) {
    /* (seed, buf, len) standard CRC-32/ISO-HDLC */
    uint32_t crc = HLE_ARG(0) ^ 0xFFFFFFFFu;
    uint32_t i, len = HLE_ARG(2);
    for (i = 0; i < len; i++) {
        crc ^= base[HLE_ARG(1) + i];
        int k;
        for (k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int)(crc & 1));
    }
    HLE_RET(crc ^ 0xFFFFFFFFu);
}
HLE_IMPL(XamBase64Decode) {
    /* (in, in_len, out, out_len*) approx */
    static const char *b64 =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        "0123456789+/";
    char in[4096];
    hle_read_ansi(base, HLE_ARG(0), in, sizeof(in));
    uint32_t out = HLE_ARG(2), n = 0;
    int acc = 0, accbits = 0;
    const char *p;
    for (p = in; *p && *p != '='; p++) {
        const char *q = strchr(b64, *p);
        if (!q) continue;
        acc = (acc << 6) | (int)(q - b64);
        accbits += 6;
        if (accbits >= 8) {
            accbits -= 8;
            if (out) base[out + n] = (uint8_t)(acc >> accbits);
            n++;
        }
    }
    if (hle_ptr_ok(HLE_ARG(3))) PPC_STORE32(base, HLE_ARG(3), n);
    HLE_RET(0);
}

/* ---- Io IRP objects ----------------------------------------------
 * Guest IRP block (0x80) in heap: major, device, buffer, length,
 * offset lo/hi, event, io_status, status, info. No device drivers
 * exist in the guest, so IoCallDriver completes the IRP with
 * STATUS_INVALID_DEVICE_REQUEST and signals the event — the same
 * shape a real driver stack returns for an unclaimed device. */
#define HLE_IRP_MAGIC 0x49525021u
static uint32_t hle_irp_alloc(uint8_t *base, uint32_t major,
                              uint32_t device, uint32_t buffer,
                              uint32_t length, uint32_t offset_ptr,
                              uint32_t event, uint32_t io_status) {
    uint32_t irp = hle_alloc(base, 0x80, HLE_IRP_MAGIC, 16);
    if (!irp) return 0;
    memset(base + irp, 0, 0x80);
    PPC_STORE32(base, irp + 0, HLE_IRP_MAGIC);
    PPC_STORE32(base, irp + 4, major);
    PPC_STORE32(base, irp + 8, device);
    PPC_STORE32(base, irp + 12, buffer);
    PPC_STORE32(base, irp + 16, length);
    if (offset_ptr) PPC_STORE64(base, irp + 24,
                                PPC_LOAD64(base, offset_ptr));
    PPC_STORE32(base, irp + 32, event);
    PPC_STORE32(base, irp + 36, io_status);
    PPC_STORE32(base, irp + 40, 0xC0000010u);
    return irp;
}
static int hle_irp_valid(uint8_t *base, uint32_t irp) {
    return irp && PPC_LOAD32(base, irp) == HLE_IRP_MAGIC;
}
static void hle_irp_complete(uint8_t *base, uint32_t irp) {
    if (!hle_irp_valid(base, irp)) return;
    uint32_t io_status = PPC_LOAD32(base, irp + 36);
    if (io_status)
        hle_io_status(base, io_status, PPC_LOAD32(base, irp + 40),
                      PPC_LOAD32(base, irp + 44));
    uint32_t event = PPC_LOAD32(base, irp + 32);
    HleObject *o = hle_from_handle(event);
    if (!o) o = hle_from_guest(event, 0);
    if (o) hle_signal(o);
}
HLE_IMPL(IoBuildSynchronousFsdRequest) {
    /* (major, device, buffer, length, offset*, event, io_status*) */
    HLE_RET(hle_irp_alloc(base, HLE_ARG(0), HLE_ARG(1), HLE_ARG(2),
                          HLE_ARG(3), HLE_ARG(4), HLE_ARG(5),
                          HLE_ARG(6)));
}
HLE_IMPL(IoBuildAsynchronousFsdRequest) {
    /* (major, device, buffer, length, offset*, io_status*) */
    HLE_RET(hle_irp_alloc(base, HLE_ARG(0), HLE_ARG(1), HLE_ARG(2),
                          HLE_ARG(3), HLE_ARG(4), 0, HLE_ARG(5)));
}
HLE_IMPL(IoBuildDeviceIoControlRequest) {
    /* (ioctl, device, in, in_len, out, out_len, internal, event,
     *  io_status*) */
    HLE_RET(hle_irp_alloc(base, 0x0E, HLE_ARG(1), HLE_ARG(4),
                          HLE_ARG(5), 0, HLE_ARG(7), HLE_ARG(8)));
}
HLE_IMPL(IoAllocateIrp) {
    /* (stack_size, charge_quota) */
    HLE_RET(hle_irp_alloc(base, 0, 0, 0, 0, 0, 0, 0));
}
HLE_IMPL(IoInitializeIrp) {
    /* (irp, packet_size, stack_size) zero the block, keep magic */
    if (HLE_ARG(0)) {
        memset(base + HLE_ARG(0), 0, 0x80);
        PPC_STORE32(base, HLE_ARG(0), HLE_IRP_MAGIC);
        PPC_STORE32(base, HLE_ARG(0) + 40, 0xC0000010u);
    }
    HLE_RET(0);
}
HLE_IMPL(IoFreeIrp) {
    if (hle_irp_valid(base, HLE_ARG(0))) hle_free(base, HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(IoCompleteRequest) {
    hle_irp_complete(base, HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(IoCallDriver) {
    /* (device, irp): no drivers -> complete invalid-device */
    if (hle_irp_valid(base, HLE_ARG(1))) {
        PPC_STORE32(base, HLE_ARG(1) + 40, 0xC0000010u);
        hle_irp_complete(base, HLE_ARG(1));
    }
    HLE_RET(0xC0000010u /*STATUS_INVALID_DEVICE_REQUEST*/);
}
HLE_IMPL(IoInvalidDeviceRequest) { HLE_RET(0xC0000010u); }
HLE_IMPL(IoCreateDevice) {
    /* (driver, ext_size, name, type, chars, exclusive, device**) */
    uint32_t dev = hle_alloc(base, 0x100, 0x44455621u, 16);
    if (hle_ptr_ok(HLE_ARG(6))) PPC_STORE32(base, HLE_ARG(6), dev);
    HLE_RET(dev ? HLE_STATUS_OK : HLE_STATUS_NO_MEMORY);
}
HLE_IMPL(IoDeleteDevice) { HLE_RET(0); }
HLE_IMPL(IoDismountVolumeByFileHandle) { HLE_RET(HLE_STATUS_OK); }
HLE_IMPL(IoQueueThreadIrp) { HLE_RET(0); }
HLE_IMPL(IoSetIoCompletion) { HLE_RET(HLE_STATUS_OK); }
HLE_IMPL(IoStartNextPacket) { HLE_RET(0); }
HLE_IMPL(IoStartNextPacketByKey) { HLE_RET(0); }
HLE_IMPL(IoStartPacket) { HLE_RET(0); }
HLE_IMPL(IoSynchronousDeviceIoControlRequest) {
    HLE_RET(0xC0000010u);
}
HLE_IMPL(IoSynchronousFsdRequest) { HLE_RET(0xC0000010u); }
HLE_IMPL(IoAcquireDeviceObjectLock) { HLE_RET(0); }
HLE_IMPL(IoReleaseDeviceObjectLock) { HLE_RET(0); }
HLE_IMPL(IoAcquireCancelSpinLock) {
    if (hle_ptr_ok(HLE_ARG(0))) base[HLE_ARG(0)] = (uint8_t)hle_irql;
    HLE_RET(0);
}
HLE_IMPL(IoReleaseCancelSpinLock) { HLE_RET(0); }
HLE_IMPL(NtCancelIoFile) {
    hle_io_status(base, HLE_ARG(1), HLE_STATUS_OK, 0);
    HLE_RET(HLE_STATUS_OK); /* sync IO: nothing pending */
}
HLE_IMPL(NtCancelIoFileEx) {
    hle_io_status(base, HLE_ARG(2), HLE_STATUS_OK, 0);
    HLE_RET(HLE_STATUS_OK);
}

/* ---- Ke queues / DPC / APC (host-side, synchronous) ------------- */
typedef struct {
    uint32_t guest_addr, routine, context, normal_routine;
    int kind; /* 1 dpc, 2 apc */
} HleDeferred;
static HleDeferred hle_deferred[128];
static HleDeferred *hle_deferred_find(uint32_t addr, int kind,
                                      int create) {
    int i, free_slot = -1;
    for (i = 0; i < 128; i++) {
        if (hle_deferred[i].guest_addr == addr && addr)
            return &hle_deferred[i];
        if (!hle_deferred[i].guest_addr && free_slot < 0)
            free_slot = i;
    }
    if (!create || free_slot < 0) return NULL;
    hle_deferred[free_slot].guest_addr = addr;
    hle_deferred[free_slot].kind = kind;
    return &hle_deferred[free_slot];
}
HLE_IMPL(KeInitializeDpc) {
    HleDeferred *d = hle_deferred_find(HLE_ARG(0), 1, 1);
    if (d) { d->routine = HLE_ARG(1); d->context = HLE_ARG(2); }
    HLE_RET(0);
}
HLE_IMPL(KeInsertQueueDpc) {
    /* Synchronous DPC: run routine(context, arg1, arg2) now.
     * Documented: no IRQL/DPC-level deferral in this HLE. */
    HleDeferred *d = hle_deferred_find(HLE_ARG(0), 1, 0);
    if (d && d->routine) {
        uint64_t saved[3] = {ctx->r[3], ctx->r[4], ctx->r[5]};
        ctx->r[3] = d->context;
        ctx->r[4] = HLE_ARG(1);
        ctx->r[5] = HLE_ARG(2);
        ppc_call_indirect(ctx, base, d->routine);
        ctx->r[3] = saved[0]; ctx->r[4] = saved[1];
        ctx->r[5] = saved[2];
    }
    HLE_RET(1);
}
HLE_IMPL(KeRemoveQueueDpc) { HLE_RET(0); }
HLE_IMPL(KeInitializeApc) {
    /* (apc, thread, env, kernel_routine, rundown, normal, mode,
     *  context) */
    HleDeferred *d = hle_deferred_find(HLE_ARG(0), 2, 1);
    if (d) {
        d->routine = HLE_ARG(3);
        d->normal_routine = HLE_ARG(5);
        d->context = HLE_ARG(7);
    }
    HLE_RET(0);
}
HLE_IMPL(KeInsertQueueApc) {
    HleDeferred *d = hle_deferred_find(HLE_ARG(0), 2, 0);
    if (d && d->normal_routine) {
        uint64_t saved[3] = {ctx->r[3], ctx->r[4], ctx->r[5]};
        ctx->r[3] = d->context;
        ctx->r[4] = HLE_ARG(1);
        ctx->r[5] = HLE_ARG(2);
        ppc_call_indirect(ctx, base, d->normal_routine);
        ctx->r[3] = saved[0]; ctx->r[4] = saved[1];
        ctx->r[5] = saved[2];
    }
    HLE_RET(1);
}
HLE_IMPL(KeRemoveQueueApc) { HLE_RET(0); }
HLE_IMPL(KeCallAndBlockOnDpcRoutine) {
    /* (routine, arg) run inline */
    if (HLE_ARG(0)) {
        uint64_t s3 = ctx->r[3];
        ctx->r[3] = HLE_ARG(1);
        ppc_call_indirect(ctx, base, HLE_ARG(0));
        uint32_t r = (uint32_t)ctx->r[3];
        ctx->r[3] = s3;
        HLE_RET(r);
    }
    HLE_RET(0);
}
HLE_IMPL(KeCallAndWaitForDpcRoutine) {
    if (HLE_ARG(0)) {
        uint64_t s3 = ctx->r[3];
        ctx->r[3] = HLE_ARG(1);
        ppc_call_indirect(ctx, base, HLE_ARG(0));
        uint32_t r = (uint32_t)ctx->r[3];
        ctx->r[3] = s3;
        HLE_RET(r);
    }
    HLE_RET(0);
}
HLE_IMPL(KeExecuteOnProtectedStack) {
    if (HLE_ARG(0)) {
        uint64_t s3 = ctx->r[3];
        ctx->r[3] = HLE_ARG(1);
        ppc_call_indirect(ctx, base, HLE_ARG(0));
        uint32_t r = (uint32_t)ctx->r[3];
        ctx->r[3] = s3;
        HLE_RET(r);
    }
    HLE_RET(0);
}
HLE_IMPL(KeIpiGenericCall) {
    if (HLE_ARG(0)) {
        uint64_t s3 = ctx->r[3];
        ctx->r[3] = HLE_ARG(1);
        ppc_call_indirect(ctx, base, HLE_ARG(0));
        uint32_t r = (uint32_t)ctx->r[3];
        ctx->r[3] = s3;
        HLE_RET(r);
    }
    HLE_RET(0);
}
/* KQUEUE: guest list head at queue+8 (flink/blink BE words in
 * each entry). Insert appends, Remove pops head. */
HLE_IMPL(KeInitializeQueue) {
    if (HLE_ARG(0)) {
        PPC_STORE32(base, HLE_ARG(0) + 8, HLE_ARG(0) + 8);
        PPC_STORE32(base, HLE_ARG(0) + 12, HLE_ARG(0) + 8);
    }
    HLE_RET(0);
}
HLE_IMPL(KeInsertQueue) {
    uint32_t q = HLE_ARG(0), entry = HLE_ARG(1);
    if (q && entry) {
        uint32_t tail = PPC_LOAD32(base, q + 12);
        PPC_STORE32(base, entry, q + 8);
        PPC_STORE32(base, entry + 4, tail);
        PPC_STORE32(base, tail, entry);
        PPC_STORE32(base, q + 12, entry);
    }
    HLE_RET(0);
}
HLE_IMPL(KeInsertHeadQueue) {
    uint32_t q = HLE_ARG(0), entry = HLE_ARG(1);
    if (q && entry) {
        uint32_t head = PPC_LOAD32(base, q + 8);
        PPC_STORE32(base, entry, head);
        PPC_STORE32(base, entry + 4, q + 8);
        PPC_STORE32(base, head + 4, entry);
        PPC_STORE32(base, q + 8, entry);
    }
    HLE_RET(0);
}
HLE_IMPL(KeRemoveQueue) {
    uint32_t q = HLE_ARG(0);
    if (!q) HLE_RET(0);
    uint32_t head = PPC_LOAD32(base, q + 8);
    if (!head || head == q + 8) HLE_RET(0); /* empty: no wait */
    uint32_t next = PPC_LOAD32(base, head);
    PPC_STORE32(base, q + 8, next);
    PPC_STORE32(base, next + 4, q + 8);
    HLE_RET(head);
}
HLE_IMPL(KeRundownQueue) { HLE_RET(0); }
HLE_IMPL(KeInitializeDeviceQueue) { HLE_RET(0); }
HLE_IMPL(KeInsertDeviceQueue) { HLE_RET(1); }
HLE_IMPL(KeInsertByKeyDeviceQueue) { HLE_RET(1); }
HLE_IMPL(KeRemoveDeviceQueue) { HLE_RET(0); }
HLE_IMPL(KeRemoveByKeyDeviceQueue) { HLE_RET(0); }
HLE_IMPL(KeRemoveEntryDeviceQueue) { HLE_RET(0); }
HLE_IMPL(KeInitializeInterrupt) { HLE_RET(HLE_STATUS_OK); }
HLE_IMPL(KeConnectInterrupt) { HLE_RET(0); }
HLE_IMPL(KeDisconnectInterrupt) { HLE_RET(0); }
HLE_IMPL(KeBugCheck) {
    fprintf(stderr, "[applex360] KeBugCheck(0x%x) — halting\n",
            HLE_ARG(0));
    exit(1);
    HLE_RET(0);
}
HLE_IMPL(KeBugCheckEx) {
    fprintf(stderr, "[applex360] KeBugCheckEx(0x%x) — halting\n",
            HLE_ARG(0));
    exit(1);
    HLE_RET(0);
}
HLE_IMPL(KeRaiseIrqlToDpcLevel) {
    int old = hle_irql;
    hle_irql = 2;
    HLE_RET(old);
}
HLE_IMPL(KeSuspendThread) { HLE_RET(0); }
HLE_IMPL(NtSuspendThread) {
    if (hle_ptr_ok(HLE_ARG(1))) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(HLE_STATUS_OK); /* recorded only: host threads run on */
}
HLE_IMPL(KeQueryBackgroundProcessors) { HLE_RET(0); }
HLE_IMPL(KeSetBackgroundProcessors) { HLE_RET(0); }

/* ---- Mm / Nt / Ob / Rtl / Ex misc ------------------------------- */
HLE_IMPL(MmDoubleMapMemory) {
    /* (addr, size, ...) identity model, but commit the range so
     * touching it does not fault on PROT_NONE. */
    uint32_t addr = HLE_ARG(0) & ~0xFFFu;
    uint64_t size = ((uint64_t)HLE_ARG(1) + 0xFFFu) & ~0xFFFull;
    if (addr && size && addr < 0x80000000u) {
        pthread_mutex_lock(&hle_lock);
        /* Identity view: never commit/zero a range another
         * allocation owns (that made a second owner whose
         * pages the first owner's RELEASE unmapped). Only
         * free space gets committed + a region. */
        if (!hle_vm_any_reserved(addr, size)) {
            if (hle_vm_commit(base, addr, size, 0x04u) == 0)
                hle_vm_region_add(addr, size, 0x04u);
        }
        pthread_mutex_unlock(&hle_lock);
    }
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(MmUnmapMemory) { HLE_RET(0); }
HLE_IMPL(MmMapIoSpace) {
    /* Xbox form: (unk0, src_addr, size, flags). Identity model
     * + commit so touching it does not fault on PROT_NONE. */
    uint32_t addr = HLE_ARG(1) & ~0xFFFu;
    uint64_t size = ((uint64_t)HLE_ARG(2) + 0xFFFu) & ~0xFFFull;
    if (addr && size && addr < 0x80000000u) {
        pthread_mutex_lock(&hle_lock);
        /* Identity view: never commit/zero a range another
         * allocation owns (that made a second owner whose
         * pages the first owner's RELEASE unmapped). Only
         * free space gets committed + a region. */
        if (!hle_vm_any_reserved(addr, size)) {
            if (hle_vm_commit(base, addr, size, 0x04u) == 0)
                hle_vm_region_add(addr, size, 0x04u);
        }
        pthread_mutex_unlock(&hle_lock);
    }
    HLE_RET(HLE_ARG(1));
}
HLE_IMPL(MmUnmapIoSpace) { HLE_RET(0); }
HLE_IMPL(MmLockAndMapSegmentArray) { HLE_RET(0); }
HLE_IMPL(MmUnlockAndUnmapSegmentArray) { HLE_RET(0); }
HLE_IMPL(MmLockUnlockBufferPages) { HLE_RET(0); }
HLE_IMPL(MmPersistPhysicalMemoryAllocation) { HLE_RET(0); }
HLE_IMPL(MmSplitPhysicalMemoryAllocation) { HLE_RET(0); }
HLE_IMPL(MmQueryStatistics) {
    /* MM_STATISTICS: 26 BE u32, Length (104) is an input at
     * +0. The old code overwrote +0 with total pages, wrote
     * available at +4, and left title total virtual bytes
     * (+16) zero, so GlobalMemoryStatus handed the title
     * allocator shifted/nonsense sizes. Fill the Xenia layout:
     * +4 total physical pages, +8 kernel pages, +12 available
     * pages, +16 title total virtual bytes, +20 title
     * reserved virtual bytes, +24 title physical pages,
     * +36 image pages, +100 highest physical page. */
    uint32_t buf = HLE_ARG(0), i;
    uint64_t reserved;
    uint32_t used_pages, avail_pages;
    const uint32_t total_pages = 0x20000u; /* 512MiB / 4KiB */
    const uint32_t kernel_pages = 0x2000u;
    if (!buf || PPC_LOAD32(base, buf) != 104u)
        HLE_RET(HLE_STATUS_INVALID_PARAMETER);
    pthread_mutex_lock(&hle_lock);
    reserved = hle_vm_title_reserved();
    pthread_mutex_unlock(&hle_lock);
    used_pages = kernel_pages + (uint32_t)(reserved >> 12)
                 + (hle_heap_next >> 12);
    avail_pages = used_pages < total_pages
        ? total_pages - used_pages : 0;
    for (i = 1; i < 26; i++) PPC_STORE32(base, buf + i * 4, 0);
    PPC_STORE32(base, buf + 4, total_pages);
    PPC_STORE32(base, buf + 8, kernel_pages);
    PPC_STORE32(base, buf + 12, avail_pages);
    PPC_STORE32(base, buf + 16, 0x2FFE0000u);
    PPC_STORE32(base, buf + 20, (uint32_t)reserved);
    PPC_STORE32(base, buf + 24,
                total_pages - kernel_pages - avail_pages);
    PPC_STORE32(base, buf + 100, total_pages - 1);
    HLE_RET(0);
}
HLE_IMPL(MmDbgReadCheck) { HLE_RET(1); }
HLE_IMPL(MmDbgWriteCheck) { HLE_RET(1); }
HLE_IMPL(MmDbgReleaseAddress) { HLE_RET(0); }
HLE_IMPL(MmGetPoolPagesType) { HLE_RET(0); }
HLE_IMPL(MmResetLowestAvailablePages) { HLE_RET(0); }
HLE_IMPL(NtAllocateEncryptedMemory) {
    /* Xbox form: (unk, region_size, &base_out) -> status. */
    uint32_t addr = hle_alloc(base, HLE_ARG(1), 0x454E4352u, 4096);
    if (!addr) HLE_RET(HLE_STATUS_NO_MEMORY);
    if (HLE_ARG(2)) PPC_STORE32(base, HLE_ARG(2), addr);
    HLE_RET(0);
}
HLE_IMPL(NtFreeEncryptedMemory) {
    /* Xbox form: (region_type, &base_ptr). */
    if (HLE_ARG(1)) hle_free(base, PPC_LOAD32(base, HLE_ARG(1)));
    HLE_RET(0);
}
HLE_IMPL(NtQueryDirectoryObject) {
    HLE_RET(HLE_STATUS_NOT_FOUND);
}
HLE_IMPL(ObOpenObjectByName) { HLE_RET(HLE_STATUS_NOT_FOUND); }
HLE_IMPL(ObReferenceObjectByName) { HLE_RET(HLE_STATUS_NOT_FOUND); }
HLE_IMPL(RtlCaptureContext) {
    if (HLE_ARG(0)) memset(base + HLE_ARG(0), 0, 0x2CC);
    HLE_RET(0);
}
HLE_IMPL(RtlCaptureStackBackTrace) { HLE_RET(0); }
HLE_IMPL(RtlCompareUtf8ToUnicode) {
    /* approx: (utf8, utf8_len, unicode, unicode_chars) */
    uint32_t i, n = HLE_ARG(1), m = HLE_ARG(3);
    uint32_t len = n < m ? n : m;
    for (i = 0; i < len; i++) {
        uint32_t a = base[HLE_ARG(0) + i];
        uint32_t b = PPC_LOAD16(base, HLE_ARG(2) + i * 2);
        if (a != b) HLE_RET(a > b ? 1 : 0xFFFFFFFFu);
    }
    HLE_RET(n == m ? 0 : (n > m ? 1 : 0xFFFFFFFFu));
}
HLE_IMPL(RtlGetCallersAddress) {
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE32(base, HLE_ARG(0), 0);
    if (hle_ptr_ok(HLE_ARG(1))) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(0);
}
HLE_IMPL(RtlImageXexHeaderField) { HLE_RET(0); }
HLE_IMPL(RtlLookupFunctionEntry) { HLE_RET(0); }
HLE_IMPL(RtlImageDirectoryEntryToData) { HLE_RET(0); }
HLE_IMPL(RtlImageNtHeader) {
    uint32_t p = HLE_ARG(0);
    HLE_RET(p && base[p] == 'M' && base[p + 1] == 'Z' ? p : 0);
}
HLE_IMPL(RtlRaiseException) {
    fprintf(stderr, "[applex360] RtlRaiseException — aborting\n");
    abort();
    HLE_RET(0);
}
HLE_IMPL(RtlRaiseStatus) {
    fprintf(stderr, "[applex360] RtlRaiseStatus(0x%x) — aborting\n",
            HLE_ARG(0));
    abort();
    HLE_RET(0);
}
HLE_IMPL(RtlRip) {
    fprintf(stderr, "[applex360] RtlRip — aborting\n");
    abort();
    HLE_RET(0);
}
HLE_IMPL(RtlUnwind) { HLE_RET(0); }
HLE_IMPL(RtlUnwind2) { HLE_RET(0); }
HLE_IMPL(RtlSetVectoredExceptionHandler) { HLE_RET(0); }
HLE_IMPL(RtlClearVectoredExceptionHandler) { HLE_RET(0); }
HLE_IMPL(ExSetBetaFeaturesEnabled) { HLE_RET(0); }
HLE_IMPL(ExIsBetaFeatureEnabled) { HLE_RET(0); }
HLE_IMPL(ExReadModifyWriteXConfigSettingUlong) {
    uint32_t key = 0xC0000000u | (HLE_ARG(0) << 16)
                 | (HLE_ARG(1) & 0xFFFF);
    HleKV *kv = hle_kv_find(key, 1);
    uint32_t old = kv && kv->len >= 4 ? *(uint32_t *)kv->data : 0;
    if (kv) {
        kv->len = 4;
        *(uint32_t *)kv->data = (old & ~HLE_ARG(3)) | HLE_ARG(2);
    }
    HLE_RET(old);
}
HLE_IMPL(ExRegisterXConfigNotification) { HLE_RET(0); }
HLE_IMPL(ExInitializeAlarm) { HLE_RET(0); }
HLE_IMPL(ExSetAlarm) { HLE_RET(0); }
HLE_IMPL(ExCancelAlarm) { HLE_RET(0); }
HLE_IMPL(ExTryToAcquireReadWriteLockExclusive) {
    HleObject *o = hle_cs(HLE_ARG(0), 1);
    HLE_RET(o && pthread_mutex_trylock(&o->mutex) == 0 ? 1 : 0);
}
HLE_IMPL(ExTryToAcquireReadWriteLockShared) {
    HleObject *o = hle_cs(HLE_ARG(0), 1);
    HLE_RET(o && pthread_mutex_trylock(&o->mutex) == 0 ? 1 : 0);
}
HLE_IMPL(ExExpansionInstall) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(ExExpansionCall) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(ExFreeDebugPool) { hle_free(base, HLE_ARG(0)); HLE_RET(0); }
HLE_IMPL(ExDebugMonitorService) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(FscGetCacheElementCount) { HLE_RET(hle_fsc_cache_count); }
HLE_IMPL(FscSetCacheElementCount) {
    hle_fsc_cache_count = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(DbgLoadImageSymbols) { HLE_RET(0); }
HLE_IMPL(DbgUnLoadImageSymbols) { HLE_RET(0); }
HLE_IMPL(DmPrintData) { HLE_RET(0); }

/* ---- XMA / XAudio: silent pipeline, no decode -------------------
 * Contexts/buffers are real bookkeeping; submitted frames are
 * dropped (silence). No fake decode: guest hears nothing until a
 * real XMA decoder + audio output land. */
typedef struct {
    uint32_t guest_addr;
    int enabled;
    uint32_t in_buf[2], in_valid[2], in_read_off;
    uint32_t out_read_off, out_valid;
    uint32_t loop_data;
} HleXmaCtx;
static HleXmaCtx hle_xma[32];
static HleXmaCtx *hle_xma_ctx(uint32_t addr, int create) {
    int i, free_slot = -1;
    for (i = 0; i < 32; i++) {
        if (hle_xma[i].guest_addr == addr && addr)
            return &hle_xma[i];
        if (!hle_xma[i].guest_addr && free_slot < 0) free_slot = i;
    }
    if (!create || free_slot < 0) return NULL;
    memset(&hle_xma[free_slot], 0, sizeof(HleXmaCtx));
    hle_xma[free_slot].guest_addr = addr;
    return &hle_xma[free_slot];
}
HLE_IMPL(XMACreateContext) {
    /* (context**) approx */
    uint32_t addr = hle_alloc(base, 0x100, 0x584D4121u, 16);
    if (addr) hle_xma_ctx(addr, 1);
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE32(base, HLE_ARG(0), addr);
    HLE_RET(addr ? 0 : 8);
}
HLE_IMPL(XMAInitializeContext) {
    hle_xma_ctx(HLE_ARG(0), 1);
    HLE_RET(0);
}
HLE_IMPL(XMAReleaseContext) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 0);
    if (c) c->guest_addr = 0;
    HLE_RET(0);
}
HLE_IMPL(XMAEnableContext) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->enabled = 1;
    HLE_RET(0);
}
HLE_IMPL(XMADisableContext) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 0);
    if (c) c->enabled = 0;
    HLE_RET(0);
}
HLE_IMPL(XMAGetOutputBufferWriteOffset) { HLE_RET(0); }
HLE_IMPL(XMASetOutputBufferReadOffset) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->out_read_off = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMAGetOutputBufferReadOffset) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 0);
    HLE_RET(c ? c->out_read_off : 0);
}
HLE_IMPL(XMASetOutputBufferValid) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->out_valid = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMAIsOutputBufferValid) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 0);
    HLE_RET(c ? c->out_valid : 0);
}
HLE_IMPL(XMASetInputBuffer0Valid) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->in_valid[0] = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMAIsInputBuffer0Valid) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 0);
    HLE_RET(c ? c->in_valid[0] : 0);
}
HLE_IMPL(XMASetInputBuffer1Valid) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->in_valid[1] = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMAIsInputBuffer1Valid) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 0);
    HLE_RET(c ? c->in_valid[1] : 0);
}
HLE_IMPL(XMASetInputBuffer0) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->in_buf[0] = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMASetInputBuffer1) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->in_buf[1] = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMAGetPacketMetadata) {
    if (hle_ptr_ok(HLE_ARG(1))) memset(base + HLE_ARG(1), 0, 32);
    HLE_RET(0);
}
HLE_IMPL(XMABlockWhileInUse) { HLE_RET(0); }
HLE_IMPL(XMASetLoopData) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->loop_data = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMASetInputBufferReadOffset) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 1);
    if (c) c->in_read_off = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XMAGetInputBufferReadOffset) {
    HleXmaCtx *c = hle_xma_ctx(HLE_ARG(0), 0);
    HLE_RET(c ? c->in_read_off : 0);
}
HLE_IMPL(XAudioRenderDriverInitialize) { HLE_RET(0); }
HLE_IMPL(XAudioRegisterRenderDriverClient) { HLE_RET(0); }
HLE_IMPL(XAudioUnregisterRenderDriverClient) { HLE_RET(0); }
HLE_IMPL(XAudioSubmitRenderDriverFrame) { HLE_RET(0); }
HLE_IMPL(XAudioRenderDriverLock) { HLE_RET(0); }
HLE_IMPL(XAudioGetVoiceCategoryVolumeChangeMask) { HLE_RET(0); }
HLE_IMPL(XAudioGetVoiceCategoryVolume) {
    if (hle_ptr_ok(HLE_ARG(1)))
        PPC_STORE32(base, HLE_ARG(1), hle_voice_volume_bits);
    HLE_RET(0);
}
HLE_IMPL(XAudioSetVoiceCategoryVolume) {
    hle_voice_volume_bits = HLE_ARG(1);
    HLE_RET(0);
}
HLE_IMPL(XAudioBeginDigitalBypassMode) { HLE_RET(0); }
HLE_IMPL(XAudioEndDigitalBypassMode) { HLE_RET(0); }
HLE_IMPL(XAudioSubmitDigitalPacket) { HLE_RET(0); }
HLE_IMPL(XAudioQueryDriverPerformance) {
    if (hle_ptr_ok(HLE_ARG(0))) memset(base + HLE_ARG(0), 0, 32);
    HLE_RET(0);
}
HLE_IMPL(XAudioGetRenderDriverThread) { HLE_RET(0); }
HLE_IMPL(XAudioGetSpeakerConfig) { HLE_RET(hle_speaker_config); }
HLE_IMPL(XAudioSetSpeakerConfig) {
    hle_speaker_config = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(XAudioOverrideSpeakerConfig) {
    hle_speaker_config = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(XAudioSuspendRenderDriverClients) { HLE_RET(0); }
HLE_IMPL(XAudioRegisterRenderDriverMECClient) { HLE_RET(0); }
HLE_IMPL(XAudioUnregisterRenderDriverMECClient) { HLE_RET(0); }
HLE_IMPL(XAudioCaptureRenderDriverFrame) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XAudioGetRenderDriverTic) { HLE_RET(0); }
HLE_IMPL(XAudioEnableDucker) { HLE_RET(0); }
HLE_IMPL(XAudioSetDuckerLevel) { HLE_RET(0); }
HLE_IMPL(XAudioIsDuckerEnabled) { HLE_RET(0); }
HLE_IMPL(XAudioGetDuckerLevel) { HLE_RET(0); }
HLE_IMPL(XAudioGetDuckerThreshold) { HLE_RET(0); }
HLE_IMPL(XAudioSetDuckerThreshold) { HLE_RET(0); }
HLE_IMPL(XAudioGetDuckerAttackTime) { HLE_RET(0); }
HLE_IMPL(XAudioSetDuckerAttackTime) { HLE_RET(0); }
HLE_IMPL(XAudioGetDuckerReleaseTime) { HLE_RET(0); }
HLE_IMPL(XAudioSetDuckerReleaseTime) { HLE_RET(0); }
HLE_IMPL(XAudioGetDuckerHoldTime) { HLE_RET(0); }
HLE_IMPL(XAudioSetDuckerHoldTime) { HLE_RET(0); }
HLE_IMPL(XAudioGetUnderrunCount) { HLE_RET(0); }
HLE_IMPL(XAudioSetProcessFrameCallback) { HLE_RET(0); }

/* ---- xam Win32 layer (real, on host files/objects) -------------- */
static uint32_t hle_win32_open(PPCContext *ctx, uint8_t *base,
                               int create_always) {
    /* CreateFileA(name, access, share, sec, disposition, flags,
     * template) */
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(0), guest, sizeof(guest));
    if (!guest[0]) { hle_last_error = 2; return 0xFFFFFFFFu; }
    hle_map_path(guest, path, sizeof(path));
    uint32_t access = HLE_ARG(1);
    int flags = (access & 0x40000000u)
              ? ((access & 0x80000000u) ? O_RDWR : O_WRONLY)
              : O_RDONLY;
    uint32_t disp = create_always ? HLE_ARG(4) : 3;
    /* CREATE_NEW=1 CREATE_ALWAYS=2 OPEN_EXISTING=3 OPEN_ALWAYS=4
     * TRUNCATE_EXISTING=5 */
    if (disp == 1) flags |= O_CREAT | O_EXCL;
    else if (disp == 2) flags |= O_CREAT | O_TRUNC;
    else if (disp == 4) flags |= O_CREAT;
    else if (disp == 5) flags |= O_TRUNC;
    int fd = open(path, flags, 0644);
    if (fd < 0) {
        hle_last_error = errno == ENOENT ? 2 : 5;
        return 0xFFFFFFFFu;
    }
    HleObject *o = hle_new_object(HLE_OBJ_FILE);
    if (!o) { close(fd); return 0xFFFFFFFFu; }
    o->fd = fd;
    snprintf(o->path, sizeof(o->path), "%.511s", path);
    hle_last_error = 0;
    return hle_handle_for(o);
}
HLE_IMPL(CreateFileA) { HLE_RET(hle_win32_open(ctx, base, 1)); }
HLE_IMPL(CloseHandle) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) { hle_last_error = 6; HLE_RET(0); }
    if (o->kind == HLE_OBJ_FILE && o->fd >= 0) close(o->fd);
    o->fd = -1;
    if (o->dir) { closedir((DIR *)o->dir); o->dir = NULL; }
    free(o->enum_items);
    o->enum_items = NULL;
    /* drop handle slot */
    uint32_t slot = (HLE_ARG(0) - 0xF8000000u) / 4u;
    pthread_mutex_lock(&hle_lock);
    if (slot < HLE_MAX_OBJECTS && hle_objects[slot] == o)
        hle_objects[slot] = NULL;
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(1);
}
HLE_IMPL(ReadFile) {
    /* (handle, buf, bytes, read*, overlapped) — synchronous
     * completion, but the overlapped event must still signal
     * or the guest waits on it forever. */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || o->fd < 0) {
        hle_last_error = 6;
        hle_complete_ov_status(base, HLE_ARG(4), 0xC0000008u, 0);
        HLE_RET(0);
    }
    uint64_t off = o->file_pos;
    if (hle_ptr_ok(HLE_ARG(4)))
        off = PPC_LOAD32(base, HLE_ARG(4) + 8)
              | ((uint64_t)PPC_LOAD32(base, HLE_ARG(4) + 12) << 32);
    ssize_t n = pread(o->fd, base + HLE_ARG(1), HLE_ARG(2),
                      (off_t)off);
    if (n < 0) {
        hle_last_error = 5;
        hle_complete_ov_status(base, HLE_ARG(4), 0xC0000001u, 0);
        HLE_RET(0);
    }
    o->file_pos = off + (uint64_t)n;
    if (hle_ptr_ok(HLE_ARG(3))) PPC_STORE32(base, HLE_ARG(3),
                                            (uint32_t)n);
    hle_complete_ov_status(base, HLE_ARG(4), 0, (uint32_t)n);
    HLE_RET(1);
}
HLE_IMPL(WriteFile) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || o->fd < 0) {
        hle_last_error = 6;
        hle_complete_ov_status(base, HLE_ARG(4), 0xC0000008u, 0);
        HLE_RET(0);
    }
    uint64_t off = o->file_pos;
    if (hle_ptr_ok(HLE_ARG(4)))
        off = PPC_LOAD32(base, HLE_ARG(4) + 8)
              | ((uint64_t)PPC_LOAD32(base, HLE_ARG(4) + 12) << 32);
    ssize_t n = pwrite(o->fd, base + HLE_ARG(1), HLE_ARG(2),
                       (off_t)off);
    if (n < 0) {
        hle_last_error = 5;
        hle_complete_ov_status(base, HLE_ARG(4), 0xC0000001u, 0);
        HLE_RET(0);
    }
    o->file_pos = off + (uint64_t)n;
    if (hle_ptr_ok(HLE_ARG(3))) PPC_STORE32(base, HLE_ARG(3),
                                            (uint32_t)n);
    hle_complete_ov_status(base, HLE_ARG(4), 0, (uint32_t)n);
    HLE_RET(1);
}
HLE_IMPL(FlushFileBuffers) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (o && o->fd >= 0) fsync(o->fd);
    HLE_RET(o ? 1 : 0);
}
HLE_IMPL(SetFilePointer) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || o->fd < 0) HLE_RET(0xFFFFFFFFu);
    int64_t dist = (int32_t)HLE_ARG(1);
    if (hle_ptr_ok(HLE_ARG(2)))
        dist |= (int64_t)(int32_t)PPC_LOAD32(base, HLE_ARG(2)) << 32;
    int whence = HLE_ARG(3) == 1 ? SEEK_CUR
               : HLE_ARG(3) == 2 ? SEEK_END : SEEK_SET;
    off_t pos = lseek(o->fd, (off_t)dist, whence);
    if (pos < 0) HLE_RET(0xFFFFFFFFu);
    o->file_pos = (uint64_t)pos;
    if (hle_ptr_ok(HLE_ARG(2)))
        PPC_STORE32(base, HLE_ARG(2), (uint32_t)(pos >> 32));
    HLE_RET((uint32_t)pos);
}
HLE_IMPL(SetFilePointerEx) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || o->fd < 0) HLE_RET(0);
    int64_t dist = (int64_t)(((uint64_t)HLE_ARG(1) << 32)
                             | HLE_ARG(2));
    int whence = HLE_ARG(4) == 1 ? SEEK_CUR
               : HLE_ARG(4) == 2 ? SEEK_END : SEEK_SET;
    off_t pos = lseek(o->fd, (off_t)dist, whence);
    if (pos < 0) HLE_RET(0);
    o->file_pos = (uint64_t)pos;
    if (hle_ptr_ok(HLE_ARG(3))) PPC_STORE64(base, HLE_ARG(3),
                                            (uint64_t)pos);
    HLE_RET(1);
}
HLE_IMPL(GetFileSize) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    struct stat st;
    if (!o || o->fd < 0 || fstat(o->fd, &st) != 0)
        HLE_RET(0xFFFFFFFFu);
    if (hle_ptr_ok(HLE_ARG(1)))
        PPC_STORE32(base, HLE_ARG(1), (uint32_t)(st.st_size >> 32));
    HLE_RET((uint32_t)st.st_size);
}
HLE_IMPL(GetFileSizeEx) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    struct stat st;
    if (!o || o->fd < 0 || fstat(o->fd, &st) != 0) HLE_RET(0);
    if (hle_ptr_ok(HLE_ARG(1)))
        PPC_STORE64(base, HLE_ARG(1), (uint64_t)st.st_size);
    HLE_RET(1);
}
HLE_IMPL(SetEndOfFile) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    HLE_RET(o && o->fd >= 0
            && ftruncate(o->fd, (off_t)o->file_pos) == 0 ? 1 : 0);
}
HLE_IMPL(CreateDirectoryA) {
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(0), guest, sizeof(guest));
    hle_map_path(guest, path, sizeof(path));
    HLE_RET(mkdir(path, 0755) == 0 ? 1 : 0);
}
HLE_IMPL(RtlRemoveDirectory) {
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(0), guest, sizeof(guest));
    hle_map_path(guest, path, sizeof(path));
    HLE_RET(rmdir(path) == 0 ? 1 : 0);
}
HLE_IMPL(DeleteFileA) {
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(0), guest, sizeof(guest));
    hle_map_path(guest, path, sizeof(path));
    HLE_RET(unlink(path) == 0 ? 1 : 0);
}
HLE_IMPL(CopyFileA) {
    char g1[512], g2[512], p1[1024], p2[1024];
    hle_read_ansi(base, HLE_ARG(0), g1, sizeof(g1));
    hle_read_ansi(base, HLE_ARG(1), g2, sizeof(g2));
    hle_map_path(g1, p1, sizeof(p1));
    hle_map_path(g2, p2, sizeof(p2));
    if (HLE_ARG(2) && access(p2, F_OK) == 0) HLE_RET(0);
    FILE *in = fopen(p1, "rb");
    if (!in) HLE_RET(0);
    FILE *out = fopen(p2, "wb");
    if (!out) { fclose(in); HLE_RET(0); }
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
        fwrite(buf, 1, n, out);
    fclose(in);
    fclose(out);
    HLE_RET(1);
}
HLE_IMPL(XamCopyFile) {
    /* approx same head as CopyFileA */
    char g1[512], g2[512], p1[1024], p2[1024];
    hle_read_ansi(base, HLE_ARG(0), g1, sizeof(g1));
    hle_read_ansi(base, HLE_ARG(1), g2, sizeof(g2));
    hle_map_path(g1, p1, sizeof(p1));
    hle_map_path(g2, p2, sizeof(p2));
    FILE *in = fopen(p1, "rb");
    if (!in) HLE_RET(2);
    FILE *out = fopen(p2, "wb");
    if (!out) { fclose(in); HLE_RET(5); }
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
        fwrite(buf, 1, n, out);
    fclose(in);
    fclose(out);
    HLE_RET(0);
}
HLE_IMPL(XamMoveFile) {
    char g1[512], g2[512], p1[1024], p2[1024];
    hle_read_ansi(base, HLE_ARG(0), g1, sizeof(g1));
    hle_read_ansi(base, HLE_ARG(1), g2, sizeof(g2));
    hle_map_path(g1, p1, sizeof(p1));
    hle_map_path(g2, p2, sizeof(p2));
    HLE_RET(rename(p1, p2) == 0 ? 0 : 2);
}
HLE_IMPL(XamDeleteFile) {
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(0), guest, sizeof(guest));
    hle_map_path(guest, path, sizeof(path));
    HLE_RET(unlink(path) == 0 ? 0 : 2);
}
static void hle_find_data(uint8_t *base, uint32_t buf,
                          const char *dirpath, const char *name) {
    /* WIN32_FIND_DATAA approx: attrs@0, times@4..27, size@28/32,
     * name char[260]@44 */
    memset(base + buf, 0, 320);
    char full[1200];
    snprintf(full, sizeof(full), "%s/%s", dirpath, name);
    struct stat st;
    if (stat(full, &st) == 0) {
        PPC_STORE32(base, buf, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
        PPC_STORE32(base, buf + 28, (uint32_t)(st.st_size >> 32));
        PPC_STORE32(base, buf + 32, (uint32_t)st.st_size);
    }
    snprintf((char *)(base + buf + 44), 260, "%s", name);
}
static uint32_t hle_find_first(PPCContext *ctx, uint8_t *base,
                               uint32_t name_arg, uint32_t data_arg) {
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(name_arg), guest, sizeof(guest));
    /* strip trailing wildcard segment */
    char *star = strrchr(guest, '*');
    if (star) {
        char *slash = strrchr(guest, '\\');
        if (!slash) slash = strrchr(guest, '/');
        if (slash) slash[1] = 0;
        else guest[0] = 0;
    }
    hle_map_path(guest[0] ? guest : "game:\\", path, sizeof(path));
    DIR *d = opendir(path);
    if (!d) { hle_last_error = 2; return 0xFFFFFFFFu; }
    HleObject *o = hle_new_object(HLE_OBJ_DIRECTORY);
    if (!o) { closedir(d); return 0xFFFFFFFFu; }
    o->dir = d;
    snprintf(o->path, sizeof(o->path), "%.511s", path);
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        if (hle_ptr_ok(HLE_ARG(data_arg)))
            hle_find_data(base, HLE_ARG(data_arg), path, e->d_name);
        return hle_handle_for(o);
    }
    closedir(d);
    hle_last_error = 2;
    return 0xFFFFFFFFu;
}
HLE_IMPL(FindFirstFileA) { HLE_RET(hle_find_first(ctx, base, 0, 1)); }
HLE_IMPL(RtlFindFirstFile) { HLE_RET(hle_find_first(ctx, base, 0, 1)); }
static uint32_t hle_find_next(PPCContext *ctx, uint8_t *base) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || !o->dir) { hle_last_error = 6; return 0; }
    struct dirent *e;
    while ((e = readdir((DIR *)o->dir)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        if (hle_ptr_ok(HLE_ARG(1)))
            hle_find_data(base, HLE_ARG(1), o->path, e->d_name);
        return 1;
    }
    hle_last_error = 18; /* ERROR_NO_MORE_FILES (win32) */
    return 0;
}
HLE_IMPL(FindNextFileA) { HLE_RET(hle_find_next(ctx, base)); }
HLE_IMPL(RtlFindNextFile) { HLE_RET(hle_find_next(ctx, base)); }
HLE_IMPL(GetFileAttributesA) {
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(0), guest, sizeof(guest));
    hle_map_path(guest, path, sizeof(path));
    struct stat st;
    if (stat(path, &st) != 0) HLE_RET(0xFFFFFFFFu);
    HLE_RET(S_ISDIR(st.st_mode) ? 0x10 : 0x20);
}
HLE_IMPL(GetFileAttributesExA) {
    char guest[512], path[1024];
    hle_read_ansi(base, HLE_ARG(0), guest, sizeof(guest));
    hle_map_path(guest, path, sizeof(path));
    struct stat st;
    if (stat(path, &st) != 0) HLE_RET(0);
    if (hle_ptr_ok(HLE_ARG(2))) {
        uint32_t buf = HLE_ARG(2);
        memset(base + buf, 0, 36);
        PPC_STORE32(base, buf, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
        uint64_t t = ((uint64_t)st.st_mtime + 11644473600ull)
                   * 10000000ull;
        PPC_STORE64(base, buf + 4, t);
        PPC_STORE64(base, buf + 12, t);
        PPC_STORE64(base, buf + 20, t);
        PPC_STORE32(base, buf + 28, (uint32_t)(st.st_size >> 32));
        PPC_STORE32(base, buf + 32, (uint32_t)st.st_size);
    }
    HLE_RET(1);
}
HLE_IMPL(GetDiskFreeSpaceExA) {
    struct statvfs vfs;
    if (statvfs(hle_game_root(), &vfs) != 0) HLE_RET(0);
    if (hle_ptr_ok(HLE_ARG(1)))
        PPC_STORE64(base, HLE_ARG(1),
                    (uint64_t)vfs.f_bavail * vfs.f_frsize);
    if (hle_ptr_ok(HLE_ARG(2)))
        PPC_STORE64(base, HLE_ARG(2),
                    (uint64_t)vfs.f_blocks * vfs.f_frsize);
    if (hle_ptr_ok(HLE_ARG(3)))
        PPC_STORE64(base, HLE_ARG(3),
                    (uint64_t)vfs.f_bfree * vfs.f_frsize);
    HLE_RET(1);
}
HLE_IMPL(GetModuleHandleA) {
    char name[128];
    hle_read_ansi(base, HLE_ARG(0), name, sizeof(name));
    if (!HLE_ARG(0) || !name[0]) HLE_RET(0x82000000u);
    if (strcasestr(name, "xboxkrnl")) HLE_RET(0xF9000001u);
    if (strcasestr(name, "xam")) HLE_RET(0xF9000002u);
    HLE_RET(0);
}
HLE_IMPL(RtlGetModuleFileName) {
    /* approx (buf, size) */
    if (hle_ptr_ok(HLE_ARG(0)) && HLE_ARG(1) > 16)
        memcpy(base + HLE_ARG(0), "game:\\default.xex", 18);
    HLE_RET(17);
}
HLE_IMPL(CreateEventA) {
    HleObject *o = hle_new_object(HLE_OBJ_EVENT);
    if (!o) HLE_RET(0);
    o->manual = HLE_ARG(1) ? 1 : 0;
    o->signaled = HLE_ARG(2) ? 1 : 0;
    HLE_RET(hle_handle_for(o));
}
HLE_IMPL(CreateMutexA) {
    HleObject *o = hle_new_object(HLE_OBJ_MUTANT);
    if (!o) HLE_RET(0);
    o->count = HLE_ARG(1) ? 1 : 0;
    o->owner = HLE_ARG(1) ? (void *)pthread_self() : NULL;
    HLE_RET(hle_handle_for(o));
}
HLE_IMPL(OpenMutexA) { HLE_RET(0); }
HLE_IMPL(ReleaseMutex) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(0);
    pthread_mutex_lock(&hle_lock);
    if (o->count > 0) o->count--;
    if (o->count == 0) o->owner = NULL;
    pthread_cond_broadcast(&o->cond);
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(1);
}
HLE_IMPL(SetEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) o = hle_from_guest(HLE_ARG(0), 0);
    if (!o) HLE_RET(0);
    hle_signal(o);
    HLE_RET(1);
}
HLE_IMPL(ResetEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) o = hle_from_guest(HLE_ARG(0), 0);
    if (!o) HLE_RET(0);
    pthread_mutex_lock(&hle_lock);
    o->signaled = 0;
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(1);
}
HLE_IMPL(WaitForSingleObject) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) o = hle_from_guest(HLE_ARG(0), 0);
    if (!o) HLE_RET(0xFFFFFFFFu);
    uint32_t ms = HLE_ARG(1);
    int rc = hle_wait_object(o, ms == 0xFFFFFFFFu ? 0
                             : -(int64_t)ms * 10000, ms != 0xFFFFFFFFu);
    HLE_RET(rc ? 0x102u /*WAIT_TIMEOUT*/ : 0);
}
HLE_IMPL(WaitForSingleObjectEx) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) o = hle_from_guest(HLE_ARG(0), 0);
    if (!o) HLE_RET(0xFFFFFFFFu);
    uint32_t ms = HLE_ARG(1);
    int rc = hle_wait_object(o, ms == 0xFFFFFFFFu ? 0
                             : -(int64_t)ms * 10000, ms != 0xFFFFFFFFu);
    HLE_RET(rc ? 0x102u : 0);
}
HLE_IMPL(DuplicateHandle) {
    /* (src_proc, src, dst_proc, dst*, access, inherit, options) */
    HleObject *o = hle_from_handle(HLE_ARG(1));
    if (!o) HLE_RET(0);
    pthread_mutex_lock(&hle_lock);
    o->refcount++;
    pthread_mutex_unlock(&hle_lock);
    if (hle_ptr_ok(HLE_ARG(3))) PPC_STORE32(base, HLE_ARG(3),
                                            HLE_ARG(1));
    HLE_RET(1);
}
HLE_IMPL(GetTickCount) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    HLE_RET((uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000));
}
static uint32_t hle_get_last_error(PPCContext *ctx, uint8_t *base) {
    uint32_t kthread = hle_current_kthread(ctx, base);
    if (kthread) hle_last_error = PPC_LOAD32(base, kthread + 0x160);
    return hle_last_error;
}
static void hle_set_last_error(PPCContext *ctx, uint8_t *base,
                               uint32_t error) {
    uint32_t kthread;
    hle_last_error = error;
    kthread = hle_current_kthread(ctx, base);
    if (kthread) PPC_STORE32(base, kthread + 0x160, error);
}
HLE_IMPL(GetLastError) { HLE_RET(hle_get_last_error(ctx, base)); }
HLE_IMPL(SetLastError) {
    hle_set_last_error(ctx, base, HLE_ARG(0)); HLE_RET(0);
}
HLE_IMPL(RtlGetLastError) { HLE_RET(hle_get_last_error(ctx, base)); }
HLE_IMPL(RtlSetLastError) {
    hle_set_last_error(ctx, base, HLE_ARG(0)); HLE_RET(0);
}
HLE_IMPL(RtlSetLastNTError) {
    hle_set_last_error(ctx, base, HLE_ARG(0)); HLE_RET(0);
}
HLE_IMPL(Sleep) {
    struct timespec ts = { HLE_ARG(0) / 1000,
                           (HLE_ARG(0) % 1000) * 1000000 };
    nanosleep(&ts, NULL);
    HLE_RET(0);
}
HLE_IMPL(SleepEx) {
    struct timespec ts = { HLE_ARG(0) / 1000,
                           (HLE_ARG(0) % 1000) * 1000000 };
    nanosleep(&ts, NULL);
    HLE_RET(0);
}
HLE_IMPL(RtlSleep) {
    struct timespec ts = { HLE_ARG(0) / 1000,
                           (HLE_ARG(0) % 1000) * 1000000 };
    nanosleep(&ts, NULL);
    HLE_RET(0);
}
HLE_IMPL(QueryPerformanceCounter) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ticks = (uint64_t)ts.tv_sec * 49875000ull
                   + (uint64_t)ts.tv_nsec * 49875ull / 1000000ull;
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE64(base, HLE_ARG(0), ticks);
    HLE_RET(1);
}
HLE_IMPL(QueryPerformanceFrequency) {
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE64(base, HLE_ARG(0),
                                            49875000ull);
    HLE_RET(1);
}
HLE_IMPL(LocalAlloc) {
    HLE_RET(hle_alloc(base, HLE_ARG(1), 0x4C4F4341u, 16));
}
HLE_IMPL(LocalFree) { hle_free(base, HLE_ARG(0)); HLE_RET(0); }
HLE_IMPL(GetProcessHeap) { HLE_RET(0xF9000010u); }
HLE_IMPL(RtlCreateHeap) { HLE_RET(0xF9000010u); }
HLE_IMPL(RtlDestroyHeap) { HLE_RET(1); }
HLE_IMPL(RtlAllocateHeap) {
    /* (heap, flags, size) */
    uint32_t addr = hle_alloc(base, HLE_ARG(2), 0x48454150u, 16);
    if (addr && (HLE_ARG(1) & 8)) memset(base + addr, 0, HLE_ARG(2));
    HLE_RET(addr);
}
HLE_IMPL(RtlAllocateHeapSlowly) {
    HLE_RET(hle_alloc(base, HLE_ARG(2), 0x48454150u, 16));
}
HLE_IMPL(RtlReAllocateHeap) {
    /* (heap, flags, ptr, size) */
    uint32_t old_size = hle_alloc_size(base, HLE_ARG(2));
    uint32_t addr = hle_alloc(base, HLE_ARG(3), 0x48454150u, 16);
    if (addr && HLE_ARG(2)) {
        memcpy(base + addr, base + HLE_ARG(2),
               old_size < HLE_ARG(3) ? old_size : HLE_ARG(3));
        hle_free(base, HLE_ARG(2));
    }
    HLE_RET(addr);
}
HLE_IMPL(RtlFreeHeap) { hle_free(base, HLE_ARG(2)); HLE_RET(1); }
HLE_IMPL(RtlFreeHeapSlowly) { hle_free(base, HLE_ARG(2)); HLE_RET(1); }
HLE_IMPL(RtlSizeHeap) { HLE_RET(hle_alloc_size(base, HLE_ARG(2))); }
HLE_IMPL(RtlZeroHeap) { HLE_RET(0); }
HLE_IMPL(RtlWalkHeap) { HLE_RET(0); }
HLE_IMPL(RtlDebugWalkHeap) { HLE_RET(0); }
HLE_IMPL(RtlLockHeap) { HLE_RET(1); }
HLE_IMPL(RtlUnlockHeap) { HLE_RET(1); }
HLE_IMPL(RtlValidateHeap) { HLE_RET(1); }
HLE_IMPL(RtlCompactHeap) { HLE_RET(0); }
HLE_IMPL(RtlDebugCompactHeap) { HLE_RET(0); }
HLE_IMPL(RtlGetAttributesOnHeapAlloc) { HLE_RET(0); }
HLE_IMPL(RtlSetAttributesOnHeapAlloc) { HLE_RET(0); }
HLE_IMPL(XMemAlloc) {
    /* (size, flags) flags low bits encode alignment log2 approx */
    HLE_RET(hle_alloc(base, HLE_ARG(0), 0x584D454Du, 16));
}
HLE_IMPL(XMemFree) { hle_free(base, HLE_ARG(0)); HLE_RET(0); }
HLE_IMPL(XMemSize) { HLE_RET(hle_alloc_size(base, HLE_ARG(0))); }
HLE_IMPL(XMemSet) {
    if (HLE_ARG(0)) memset(base + HLE_ARG(0), (int)HLE_ARG(1),
                           HLE_ARG(2));
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(XMemCpy) {
    if (HLE_ARG(0) && HLE_ARG(1))
        memmove(base + HLE_ARG(0), base + HLE_ARG(1), HLE_ARG(2));
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(XMemCpyStreaming) {
    if (HLE_ARG(0) && HLE_ARG(1))
        memmove(base + HLE_ARG(0), base + HLE_ARG(1), HLE_ARG(2));
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(XuiAlloc) { HLE_RET(hle_alloc(base, HLE_ARG(0), 0x58554921u, 16)); }
HLE_IMPL(XuiFree) { hle_free(base, HLE_ARG(0)); HLE_RET(0); }
HLE_IMPL(XuiRealloc) {
    uint32_t old_size = hle_alloc_size(base, HLE_ARG(0));
    uint32_t addr = hle_alloc(base, HLE_ARG(1), 0x58554921u, 16);
    if (addr && HLE_ARG(0)) {
        memcpy(base + addr, base + HLE_ARG(0),
               old_size < HLE_ARG(1) ? old_size : HLE_ARG(1));
        hle_free(base, HLE_ARG(0));
    }
    HLE_RET(addr);
}
HLE_IMPL(XuiCopyString) {
    /* approx (dst, src) wide copy, returns dst */
    if (HLE_ARG(0) && HLE_ARG(1)) {
        int i;
        for (i = 0; i < 4096; i++) {
            uint32_t c = PPC_LOAD16(base, HLE_ARG(1) + i * 2);
            PPC_STORE16(base, HLE_ARG(0) + i * 2, c);
            if (!c) break;
        }
    }
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(XuiDefault_False) { HLE_RET(0); }
HLE_IMPL(XuiDefault_True) { HLE_RET(1); }
HLE_IMPL(XuiDefault_IntegerZero) { HLE_RET(0); }
HLE_IMPL(XuiDefault_EmptyString) {
    static uint32_t empty;
    if (!empty) empty = hle_alloc(base, 4, 0x58554921u, 16);
    HLE_RET(empty);
}

/* ---- strings / time / thread (Win32 + Rtl) ---------------------- */
HLE_IMPL(lstrlenA) { HLE_RET(hle_guest_strlen(base, HLE_ARG(0), 0x7FFFFFFF)); }
HLE_IMPL(lstrlenW) {
    int n = 0;
    if (HLE_ARG(0))
        while (PPC_LOAD16(base, HLE_ARG(0) + n * 2)) n++;
    HLE_RET(n);
}
HLE_IMPL(lstrcpyA) {
    char s[4096];
    hle_read_ansi(base, HLE_ARG(1), s, sizeof(s));
    if (HLE_ARG(0)) memcpy(base + HLE_ARG(0), s, strlen(s) + 1);
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(lstrcpynA) {
    char s[4096];
    hle_read_ansi(base, HLE_ARG(1), s, sizeof(s));
    uint32_t n = HLE_ARG(2);
    if (HLE_ARG(0) && n) {
        uint32_t len = (uint32_t)strlen(s);
        if (len >= n) len = n - 1;
        memcpy(base + HLE_ARG(0), s, len);
        base[HLE_ARG(0) + len] = 0;
    }
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(lstrcatA) {
    char s[2048];
    hle_read_ansi(base, HLE_ARG(1), s, sizeof(s));
    if (HLE_ARG(0)) {
        uint32_t len = hle_guest_strlen(base, HLE_ARG(0), 4096);
        memcpy(base + HLE_ARG(0) + len, s, strlen(s) + 1);
    }
    HLE_RET(HLE_ARG(0));
}
static void hle_wide_copy(uint8_t *base, uint32_t dst, uint32_t src,
                          int max_chars, int append) {
    if (!dst || !src) return;
    int pos = 0;
    if (append)
        while (PPC_LOAD16(base, dst + pos * 2)) pos++;
    int i;
    for (i = 0; max_chars < 0 || i < max_chars - 1; i++) {
        uint32_t c = PPC_LOAD16(base, src + i * 2);
        PPC_STORE16(base, dst + (pos + i) * 2, c);
        if (!c) return;
    }
    PPC_STORE16(base, dst + (pos + i) * 2, 0);
}
HLE_IMPL(lstrcpyW) {
    hle_wide_copy(base, HLE_ARG(0), HLE_ARG(1), -1, 0);
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(lstrcpynW) {
    hle_wide_copy(base, HLE_ARG(0), HLE_ARG(1), (int)HLE_ARG(2), 0);
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(lstrcatW) {
    hle_wide_copy(base, HLE_ARG(0), HLE_ARG(1), -1, 1);
    HLE_RET(HLE_ARG(0));
}
HLE_IMPL(MultiByteToWideChar) {
    /* (cp, flags, src, src_len, dst, dst_chars) ASCII approx */
    char s[4096];
    hle_read_ansi(base, HLE_ARG(2), s, sizeof(s));
    int len = (int)strlen(s);
    if (HLE_ARG(3) != 0xFFFFFFFFu && (int)HLE_ARG(3) < len)
        len = (int)HLE_ARG(3);
    if (HLE_ARG(4) && HLE_ARG(5)) {
        int n = len < (int)HLE_ARG(5) ? len : (int)HLE_ARG(5);
        int i;
        for (i = 0; i < n; i++)
            PPC_STORE16(base, HLE_ARG(4) + i * 2, (uint8_t)s[i]);
        if (HLE_ARG(3) == 0xFFFFFFFFu && n < (int)HLE_ARG(5))
            PPC_STORE16(base, HLE_ARG(4) + n * 2, 0);
    }
    HLE_RET(len + (HLE_ARG(3) == 0xFFFFFFFFu ? 1 : 0));
}
HLE_IMPL(WideCharToMultiByte) {
    /* (cp, flags, src, src_chars, dst, dst_bytes, ...) */
    int chars = 0;
    if (HLE_ARG(2))
        while (chars < 4095
               && PPC_LOAD16(base, HLE_ARG(2) + chars * 2)) chars++;
    int len = chars;
    if (HLE_ARG(3) != 0xFFFFFFFFu && (int)HLE_ARG(3) < len)
        len = (int)HLE_ARG(3);
    if (HLE_ARG(4) && HLE_ARG(5)) {
        int n = len < (int)HLE_ARG(5) ? len : (int)HLE_ARG(5);
        int i;
        for (i = 0; i < n; i++) {
            uint32_t c = PPC_LOAD16(base, HLE_ARG(2) + i * 2);
            base[HLE_ARG(4) + i] = c < 128 ? (uint8_t)c : '?';
        }
        if (HLE_ARG(3) == 0xFFFFFFFFu && n < (int)HLE_ARG(5))
            base[HLE_ARG(4) + n] = 0;
    }
    HLE_RET(len + (HLE_ARG(3) == 0xFFFFFFFFu ? 1 : 0));
}
HLE_IMPL(IsBadReadPtr) {
    HLE_RET(HLE_ARG(0) >= 0x10000u ? 0 : 1);
}
HLE_IMPL(IsBadWritePtr) {
    HLE_RET(HLE_ARG(0) >= 0x10000u ? 0 : 1);
}
HLE_IMPL(OutputDebugStringA) {
    char s[512];
    hle_read_ansi(base, HLE_ARG(0), s, sizeof(s));
    fprintf(stderr, "[guest] %s\n", s);
    HLE_RET(0);
}
HLE_IMPL(OutputDebugStringW) {
    char s[512];
    hle_read_fmt(base, HLE_ARG(0), s, sizeof(s), 1);
    fprintf(stderr, "[guest] %s\n", s);
    HLE_RET(0);
}
HLE_IMPL(RtlOutputDebugString) {
    char s[512];
    hle_read_ansi(base, HLE_ARG(0), s, sizeof(s));
    fprintf(stderr, "[guest] %s\n", s);
    HLE_RET(0);
}
HLE_IMPL(RtlDebugPrint) { HLE_RET(0); }
HLE_IMPL(RtlDebugError) { HLE_RET(0); }
HLE_IMPL(RtlDebugTrace) { HLE_RET(0); }
HLE_IMPL(RtlDebugEntry) { HLE_RET(0); }
HLE_IMPL(RtlDebugExit) { HLE_RET(0); }
HLE_IMPL(RtlDebugSetLevel) { HLE_RET(0); }
HLE_IMPL(XDebugWarning) { HLE_RET(0); }
HLE_IMPL(XDebugWarning_) { HLE_RET(0); }
HLE_IMPL(XDebugError) { HLE_RET(0); }
HLE_IMPL(DebugBreak) {
    fprintf(stderr, "[applex360] DebugBreak (continuing)\n");
    HLE_RET(0);
}
HLE_IMPL(RaiseException) {
    fprintf(stderr, "[applex360] RaiseException(0x%x) — aborting\n",
            HLE_ARG(0));
    abort();
    HLE_RET(0);
}
HLE_IMPL(UnhandledExceptionFilter) { HLE_RET(0); }
HLE_IMPL(SetUnhandledExceptionFilter) { HLE_RET(0); }
HLE_IMPL(RtlUniform) {
    /* (seed*) xorshift */
    uint32_t seed = hle_ptr_ok(HLE_ARG(0))
                  ? PPC_LOAD32(base, HLE_ARG(0)) : 0x12345678u;
    seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE32(base, HLE_ARG(0), seed);
    HLE_RET(seed);
}
HLE_IMPL(RtlRandom) {
    uint32_t seed = hle_ptr_ok(HLE_ARG(0))
                  ? PPC_LOAD32(base, HLE_ARG(0)) : 0x12345678u;
    seed = seed * 214013u + 2531011u;
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE32(base, HLE_ARG(0), seed);
    HLE_RET((seed >> 16) & 0x7FFF);
}
static void hle_system_time(uint8_t *base, uint32_t buf, int local) {
    time_t now = time(NULL);
    struct tm tmv;
    if (local) localtime_r(&now, &tmv);
    else gmtime_r(&now, &tmv);
    if (!buf) return;
    PPC_STORE16(base, buf + 0, (uint16_t)(tmv.tm_year + 1900));
    PPC_STORE16(base, buf + 2, (uint16_t)(tmv.tm_mon + 1));
    PPC_STORE16(base, buf + 4, (uint16_t)tmv.tm_wday);
    PPC_STORE16(base, buf + 6, (uint16_t)tmv.tm_mday);
    PPC_STORE16(base, buf + 8, (uint16_t)tmv.tm_hour);
    PPC_STORE16(base, buf + 10, (uint16_t)tmv.tm_min);
    PPC_STORE16(base, buf + 12, (uint16_t)tmv.tm_sec);
    PPC_STORE16(base, buf + 14, 0);
}
HLE_IMPL(GetSystemTime) { hle_system_time(base, HLE_ARG(0), 0); HLE_RET(0); }
HLE_IMPL(GetLocalTime) { hle_system_time(base, HLE_ARG(0), 1); HLE_RET(0); }
HLE_IMPL(GetSystemTimeAsFileTime) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t v = ((uint64_t)ts.tv_sec + 11644473600ull) * 10000000ull
               + (uint64_t)ts.tv_nsec / 100;
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE64(base, HLE_ARG(0), v);
    HLE_RET(0);
}
HLE_IMPL(SystemTimeToFileTime) {
    if (!HLE_ARG(0) || !HLE_ARG(1)) HLE_RET(0);
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = PPC_LOAD16(base, HLE_ARG(0)) - 1900;
    tmv.tm_mon = PPC_LOAD16(base, HLE_ARG(0) + 2) - 1;
    tmv.tm_mday = PPC_LOAD16(base, HLE_ARG(0) + 6);
    tmv.tm_hour = PPC_LOAD16(base, HLE_ARG(0) + 8);
    tmv.tm_min = PPC_LOAD16(base, HLE_ARG(0) + 10);
    tmv.tm_sec = PPC_LOAD16(base, HLE_ARG(0) + 12);
    time_t t = timegm(&tmv);
    uint64_t v = ((uint64_t)t + 11644473600ull) * 10000000ull;
    PPC_STORE64(base, HLE_ARG(1), v);
    HLE_RET(1);
}
HLE_IMPL(FileTimeToSystemTime) {
    if (!HLE_ARG(0) || !HLE_ARG(1)) HLE_RET(0);
    uint64_t v = PPC_LOAD64(base, HLE_ARG(0));
    time_t t = (time_t)(v / 10000000ull - 11644473600ull);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    uint32_t buf = HLE_ARG(1);
    PPC_STORE16(base, buf + 0, (uint16_t)(tmv.tm_year + 1900));
    PPC_STORE16(base, buf + 2, (uint16_t)(tmv.tm_mon + 1));
    PPC_STORE16(base, buf + 4, (uint16_t)tmv.tm_wday);
    PPC_STORE16(base, buf + 6, (uint16_t)tmv.tm_mday);
    PPC_STORE16(base, buf + 8, (uint16_t)tmv.tm_hour);
    PPC_STORE16(base, buf + 10, (uint16_t)tmv.tm_min);
    PPC_STORE16(base, buf + 12, (uint16_t)tmv.tm_sec);
    PPC_STORE16(base, buf + 14,
                (uint16_t)((v % 10000000ull) / 10000ull));
    HLE_RET(1);
}
HLE_IMPL(FileTimeToLocalFileTime) {
    if (HLE_ARG(0) && HLE_ARG(1))
        PPC_STORE64(base, HLE_ARG(1), PPC_LOAD64(base, HLE_ARG(0)));
    HLE_RET(1);
}
HLE_IMPL(CompareFileTime) {
    uint64_t a = HLE_ARG(0) ? PPC_LOAD64(base, HLE_ARG(0)) : 0;
    uint64_t b = HLE_ARG(1) ? PPC_LOAD64(base, HLE_ARG(1)) : 0;
    HLE_RET(a == b ? 0 : a > b ? 1 : 0xFFFFFFFFu);
}
HLE_IMPL(SetFileTime) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o || !o->path[0]) HLE_RET(0);
    uint32_t ft = HLE_ARG(3) ? HLE_ARG(3) : HLE_ARG(1);
    if (ft) {
        uint64_t v = PPC_LOAD64(base, ft);
        struct timespec ts[2];
        ts[0].tv_sec = ts[1].tv_sec
            = (time_t)(v / 10000000ull - 11644473600ull);
        ts[0].tv_nsec = ts[1].tv_nsec = 0;
        utimensat(AT_FDCWD, o->path, ts, 0);
    }
    HLE_RET(1);
}
HLE_IMPL(GetTimeZoneInformation) {
    if (HLE_ARG(0)) memset(base + HLE_ARG(0), 0, 172);
    HLE_RET(0); /* TIME_ZONE_ID_UNKNOWN, UTC policy */
}
HLE_IMPL(XamQueryTimeZoneInformation) {
    if (HLE_ARG(0)) memset(base + HLE_ARG(0), 0, 172);
    HLE_RET(0);
}
HLE_IMPL(XamSetTimeZoneInformation) { HLE_RET(0); }
HLE_IMPL(CreateThread) {
    /* (sec, stack, start, param, flags, id*) */
    HleObject *o = hle_new_object(HLE_OBJ_THREAD);
    if (!o) HLE_RET(0);
    pthread_mutex_lock(&hle_lock);
    o->thread_id = hle_next_thread_id++;
    pthread_mutex_unlock(&hle_lock);
    HleThreadStart *s = (HleThreadStart *)calloc(1, sizeof(*s));
    s->base = base; s->startup = 0; s->entry = HLE_ARG(2);
    s->context = HLE_ARG(3); s->stack_size = HLE_ARG(1);
    s->object = o;
    uint32_t handle = hle_handle_for(o);
    if (HLE_ARG(4) & 4) { /* CREATE_SUSPENDED */
        o->file_pos = (uint64_t)(uintptr_t)s;
    } else if (pthread_create(&o->thread, NULL, hle_thread_main,
                              s) == 0) {
        pthread_detach(o->thread);
    }
    if (hle_ptr_ok(HLE_ARG(5))) PPC_STORE32(base, HLE_ARG(5),
                                            o->thread_id);
    HLE_RET(handle);
}
HLE_IMPL(XapipCreateThread) {
    /* approx same head as CreateThread */
    HleObject *o = hle_new_object(HLE_OBJ_THREAD);
    if (!o) HLE_RET(0);
    pthread_mutex_lock(&hle_lock);
    o->thread_id = hle_next_thread_id++;
    pthread_mutex_unlock(&hle_lock);
    HleThreadStart *s = (HleThreadStart *)calloc(1, sizeof(*s));
    s->base = base; s->entry = HLE_ARG(2); s->context = HLE_ARG(3);
    s->stack_size = HLE_ARG(1); s->object = o;
    uint32_t handle = hle_handle_for(o);
    if (pthread_create(&o->thread, NULL, hle_thread_main, s) == 0)
        pthread_detach(o->thread);
    HLE_RET(handle);
}
HLE_IMPL(ResumeThread) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (o && o->kind == HLE_OBJ_THREAD && o->file_pos) {
        HleThreadStart *s = (HleThreadStart *)(uintptr_t)o->file_pos;
        o->file_pos = 0;
        if (pthread_create(&o->thread, NULL, hle_thread_main, s) == 0)
            pthread_detach(o->thread);
        HLE_RET(1);
    }
    HLE_RET(0);
}
HLE_IMPL(ExitThread) {
    hle_thread_exit(HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(GetCurrentThreadId) {
    /* Must agree with the KTHREAD id guest code reads directly
     * via r13+0x100 -> +0x14C; a pthread-derived id never did. */
    uint32_t kthread = hle_current_kthread(ctx, base);
    if (kthread) HLE_RET(PPC_LOAD32(base, kthread + 0x14C));
    HLE_RET(hle_current_thread ? hle_current_thread->thread_id : 1);
}
HLE_IMPL(XRegisterThreadNotifyRoutine) { HLE_RET(0); }
HLE_IMPL(XGetOverlappedResult) {
    if (hle_ptr_ok(HLE_ARG(1))) PPC_STORE32(base, HLE_ARG(1), 0);
    HLE_RET(0);
}
HLE_IMPL(XGetOverlappedExtendedError) { HLE_RET(0); }
HLE_IMPL(GetOverlappedResult) {
    if (hle_ptr_ok(HLE_ARG(2))) PPC_STORE32(base, HLE_ARG(2), 0);
    HLE_RET(1);
}
HLE_IMPL(XapiFormatTimeOut) { HLE_RET(0); }
HLE_IMPL(XapiDirectoryInformationToFindData) { HLE_RET(0); }
HLE_IMPL(XapiFormatObjectAttributes) { HLE_RET(0); }
HLE_IMPL(CreateWaitableTimerA) {
    HleObject *o = hle_new_object(HLE_OBJ_TIMER);
    HLE_RET(o ? hle_handle_for(o) : 0);
}
HLE_IMPL(SetWaitableTimer) {
    /* (handle, due_time*, period_ms, completion, arg, resume):
     * arm for real — a never-signaling timer hangs any guest
     * waiting on it. Completion APC not modelled. */
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(0);
    int64_t due = HLE_ARG(1)
        ? (int64_t)PPC_LOAD64(base, HLE_ARG(1)) : 0;
    hle_arm_timer(o, due, HLE_ARG(2));
    HLE_RET(1);
}
HLE_IMPL(CancelWaitableTimer) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(0);
    pthread_mutex_lock(&hle_lock); o->timer_gen++;
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(1);
}

/* ---- XAM local misc ---------------------------------------------- */
HLE_IMPL(XamInputRawState) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputGetDeviceStats) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputGetKeystrokeEx) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputGetKeystrokeHud) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputGetKeystrokeHudEx) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamEnableSystemAppInput) { HLE_RET(0); }
HLE_IMPL(XamInputSetLayoutKeyboard) { HLE_RET(0); }
HLE_IMPL(XamInputToggleKeyLocks) { HLE_RET(0); }
HLE_IMPL(XamInputResetLayoutKeyboard) { HLE_RET(0); }
HLE_IMPL(XamInputSetKeyboardTranslationHud) { HLE_RET(0); }
HLE_IMPL(XamInputSendStayAliveRequest) { HLE_RET(0); }
HLE_IMPL(XamInputSetTextMessengerIndicator) { HLE_RET(0); }
HLE_IMPL(XamInputSetKeyLocks) { HLE_RET(0); }
HLE_IMPL(XamInputGetKeyLocks) { HLE_RET(0); }
HLE_IMPL(XamInputGetCapabilitiesEx) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputNonControllerGetRaw) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputNonControllerSetRaw) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputNonControllerGetRawEx) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputNonControllerSetRawEx) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamInputSendXenonButtonPress) { HLE_RET(0); }
HLE_IMPL(XamInputGetFailedConnectionOrBind) { HLE_RET(0); }
HLE_IMPL(XamInputSetMinMaxAuthDelay) { HLE_RET(0); }
HLE_IMPL(XamSetInactivityTime) { hle_inactivity_ms = HLE_ARG(0); HLE_RET(0); }
HLE_IMPL(XamEnableInactivityProcessing) { HLE_RET(0); }
HLE_IMPL(XamResetInactivity) { HLE_RET(0); }
HLE_IMPL(XamSetInactivityTimeFromConfig) { HLE_RET(0); }
HLE_IMPL(XamLoaderGetMediaInfo) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamLoaderGetMediaInfoEx) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamLoaderGetGameInfo) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamLoaderSetGameInfo) { HLE_RET(0); }
HLE_IMPL(XamLoaderLaunchTitleOnDvd) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamLoaderSetSpindleSpeed) { HLE_RET(0); }
HLE_IMPL(XamLoaderIsTitleTerminatePending) { HLE_RET(0); }
HLE_IMPL(XamLoaderGetPriorTitleId) { HLE_RET(0); }
HLE_IMPL(XamLoaderGetClearCache) { HLE_RET(hle_clear_cache); }
HLE_IMPL(XamLoaderSetClearCache) { hle_clear_cache = HLE_ARG(0); HLE_RET(0); }
HLE_IMPL(XamLoaderGetCurrentTitleD3DVersion) { HLE_RET(9); }
HLE_IMPL(XamLoaderGetState) { HLE_RET(0); }
HLE_IMPL(XamLoaderShouldConfirmReboot) { HLE_RET(0); }
HLE_IMPL(XamLoaderRebootToDash) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamLoaderLaunchTitleForReason) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamLoaderIsKinectUIPreferredForLogonTitle) { HLE_RET(0); }
HLE_IMPL(XamLoaderGetLogonTitle) { HLE_RET(0); }
HLE_IMPL(XamLoaderRegisterLaunchRequestCallback) { HLE_RET(0); }
HLE_IMPL(XamIsSystemTitleId) { HLE_RET(0); }
HLE_IMPL(XamIsXbox1TitleId) { HLE_RET(0); }
HLE_IMPL(XamIsCurrentTitleDash) { HLE_RET(0); }
HLE_IMPL(XamGetCurrentTitleId) { HLE_RET(0x415608ECu); }
HLE_IMPL(XamSetCurrentTitleDash) { HLE_RET(0); }
HLE_IMPL(XamGetExecutionId) {
    if (hle_ptr_ok(HLE_ARG(0))) {
        memset(base + HLE_ARG(0), 0, 24);
        PPC_STORE32(base, HLE_ARG(0), 0x415608ECu);
    }
    HLE_RET(0);
}
HLE_IMPL(XamGetGameRatings) {
    if (hle_ptr_ok(HLE_ARG(0))) memset(base + HLE_ARG(0), 0, 64);
    HLE_RET(0);
}
HLE_IMPL(XamTaskCreateQueue) {
    HleObject *o = hle_new_object(HLE_OBJ_DIRECTORY);
    HLE_RET(o ? hle_handle_for(o) : 0);
}
HLE_IMPL(XamTaskCreateQueueEx) {
    HleObject *o = hle_new_object(HLE_OBJ_DIRECTORY);
    HLE_RET(o ? hle_handle_for(o) : 0);
}
HLE_IMPL(XamTaskSchedule) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamTaskReschedule) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamTaskCloseHandle) { HLE_RET(0); }
HLE_IMPL(XamTaskCancel) { HLE_RET(0); }
HLE_IMPL(XamTaskShouldExit) { HLE_RET(0); }
HLE_IMPL(XamTaskWaitOnCompletion) { HLE_RET(0); }
HLE_IMPL(XamTaskModify) { HLE_RET(0); }
HLE_IMPL(XamTaskGetCurrentTask) { HLE_RET(0); }
HLE_IMPL(XamTaskGetAttributes) { HLE_RET(0); }
HLE_IMPL(XamTaskGetStatus) { HLE_RET(0); }
HLE_IMPL(XamTaskQueryProperty) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamTaskSetCancelSubTasks) { HLE_RET(0); }
HLE_IMPL(XamTaskGetCompletionStatus) { HLE_RET(0); }
HLE_IMPL(XamTaskCancelWaitAndCloseWaitTask) { HLE_RET(0); }
HLE_IMPL(XamExecutingOnBehalfOfTitle) { HLE_RET(1); }
HLE_IMPL(XamGetRootObj) { HLE_RET(0); }
HLE_IMPL(XamDevAuthSetFault) { HLE_RET(0); }
HLE_IMPL(XamDevAuthSetFaultEx) { HLE_RET(0); }
HLE_IMPL(XamGetDefaultSystemImage) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetDefaultImage) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetWCNConfigFile) { HLE_RET(2); }
HLE_IMPL(XamSetPowerMode) { HLE_RET(0); }
HLE_IMPL(XamExecuteChallenge) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetOnlineSchema) { HLE_RET(0); }
HLE_IMPL(XamSetDashContext) { hle_dash_context = HLE_ARG(0); HLE_RET(0); }
HLE_IMPL(XamGetDashContext) { HLE_RET(hle_dash_context); }
HLE_IMPL(XamSetDashContextEx) { hle_dash_context = HLE_ARG(0); HLE_RET(0); }
HLE_IMPL(XamGetDashContextEx) { HLE_RET(hle_dash_context); }
HLE_IMPL(XamSetHudContext) { hle_hud_context = HLE_ARG(0); HLE_RET(0); }
HLE_IMPL(XamGetHudContext) { HLE_RET(hle_hud_context); }
HLE_IMPL(XamAllocHeapFreeSpace) { HLE_RET(0x1000000u); }
HLE_IMPL(XamMuteSound) { HLE_RET(0); }
HLE_IMPL(XCustomGetBannerImage) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XCustomSetAction) { HLE_RET(0); }
HLE_IMPL(XCustomGetLastActionPress) { HLE_RET(0); }
HLE_IMPL(XCustomSetDynamicActions) { HLE_RET(0); }
HLE_IMPL(XCustomBroadcastActionEvent) { HLE_RET(0); }
HLE_IMPL(XCustomGetLastActionPressEx) { HLE_RET(0); }
HLE_IMPL(XCustomRegisterDynamicActions) { HLE_RET(0); }
HLE_IMPL(XCustomUnregisterDynamicActions) { HLE_RET(0); }
HLE_IMPL(XCustomGetCurrentGamercard) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XCustomBroadcastGamercardEvent) { HLE_RET(0); }
HLE_IMPL(XamCustomGetCurrentActions) { HLE_RET(0); }
HLE_IMPL(XamDbgSetOutputLevel) { HLE_RET(0); }
HLE_IMPL(XamDbgSetBreakLevel) { HLE_RET(0); }
HLE_IMPL(XamUniSortCmpString) {
    /* approx wide compare */
    uint32_t a = HLE_ARG(0), b = HLE_ARG(1);
    int i;
    for (i = 0; i < 1024; i++) {
        uint32_t ca = a ? PPC_LOAD16(base, a + i * 2) : 0;
        uint32_t cb = b ? PPC_LOAD16(base, b + i * 2) : 0;
        if (ca != cb) HLE_RET(ca > cb ? 1 : 0xFFFFFFFFu);
        if (!ca) break;
    }
    HLE_RET(0);
}
HLE_IMPL(XamFormatTimeString) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamFormatDateString) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetLocaleDateFormat) { HLE_RET(0); }
HLE_IMPL(XamAllocMountIPTVHeap) { HLE_RET(0); }
HLE_IMPL(XamAllocUnmountIPTVHeap) { HLE_RET(0); }
HLE_IMPL(XamAllocFreeIPTVHeap) { HLE_RET(0); }
HLE_IMPL(XamDeviceRemap) { HLE_RET(0); }
HLE_IMPL(XMsgInProcessCall) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XMsgSystemProcessCall) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XMsgAcquireAsyncMessageFromOverlapped) { HLE_RET(0); }
HLE_IMPL(XMsgReleaseAsyncMessageToOverlapped) { HLE_RET(0); }
HLE_IMPL(XMsgStartIORequestEx) {
    if (hle_ptr_ok(HLE_ARG(2)))
        hle_complete_overlapped(base, HLE_ARG(2), 0);
    HLE_RET(0);
}
HLE_IMPL(XMsgProcessRequest) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamAppAllocateInterappWorkspace) {
    HLE_RET(hle_alloc(base, HLE_ARG(0) ? HLE_ARG(0) : 65536,
                      0x4941524Bu, 16));
}
HLE_IMPL(XamAppAllocateInterappWorkspaceEx) {
    HLE_RET(hle_alloc(base, HLE_ARG(0) ? HLE_ARG(0) : 65536,
                      0x4941524Bu, 16));
}
HLE_IMPL(XamAppGetInterappWorkspace) { HLE_RET(0); }
HLE_IMPL(XamAppFreeInterappWorkspace) {
    hle_free(base, HLE_ARG(0));
    HLE_RET(0);
}
HLE_IMPL(XamFeatureEnforceImageBudget) { HLE_RET(0); }
HLE_IMPL(XamFeatureSetMask) { hle_feature_mask = HLE_ARG(0); HLE_RET(0); }
HLE_IMPL(XamFeatureEnableDisable) { HLE_RET(0); }
HLE_IMPL(XuiControlSetItemAssociation) { HLE_RET(0); }
HLE_IMPL(XamUserValidateAvatarManifest) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUserGetDeviceContext) { HLE_RET(0); }
HLE_IMPL(XamUserLookupDevice) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamUserLogon) { HLE_RET(0); }
HLE_IMPL(XamUserLogonEx) { HLE_RET(0); }
HLE_IMPL(XamLookupCommonStringByIndex) { HLE_RET(0); }
HLE_IMPL(XamUserGetOnlineCountryFromXUID) { HLE_RET(0); }
HLE_IMPL(XamUserGetOnlineLanguageFromXUID) { HLE_RET(0); }
HLE_IMPL(XamUserProfileSync) { HLE_RET(0); }
HLE_IMPL(XamUserFlushLogonQueue) { HLE_RET(0); }
HLE_IMPL(XamSetUserShowMessengerFriends) { HLE_RET(0); }
HLE_IMPL(XamGetUserShowMessengerFriends) { HLE_RET(0); }
HLE_IMPL(XamUserReadProfileSettingsEx) { HLE_RET(2); }
HLE_IMPL(XamSystemUpdaterLogon) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUserGetUsersMissingAvatars) { HLE_RET(0); }
HLE_IMPL(XamUserPrefetchProfileSettings) { HLE_RET(0); }
HLE_IMPL(XamUserInvalidateProfileSetting) { HLE_RET(0); }
HLE_IMPL(XamUserGetAge) { HLE_RET(25); }
HLE_IMPL(XamUserGetAgeGroup) { HLE_RET(3); }
HLE_IMPL(XamUserGetUserTenure) { HLE_RET(0); }
HLE_IMPL(XamUserGetSubscriptionType) { HLE_RET(0); }
HLE_IMPL(XamUserResetSubscriptionType) { HLE_RET(0); }
HLE_IMPL(XamUserAddRecentPlayer) { HLE_RET(0); }
HLE_IMPL(XamUserUpdateRecentPlayer) { HLE_RET(0); }
HLE_IMPL(XamUserCreatePlayerEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 5, 4));
}
HLE_IMPL(XamUserCreateTitlesPlayedEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 5, 4));
}
HLE_IMPL(XamUserCreateAvatarAssetEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 5, 4));
}
HLE_IMPL(XFriendsCreateEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 5, 4));
}
HLE_IMPL(XamProfileCreateEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 3, 2));
}
HLE_IMPL(XamContentAggregateCreateEnumerator) {
    HLE_RET(hle_empty_enumerator(ctx, base, 5, 4));
}
HLE_IMPL(XamCreateEnumeratorHandle) {
    HLE_RET(hle_empty_enumerator(ctx, base, 3, 2));
}
HLE_IMPL(XamGetPrivateEnumStructureFromHandle) { HLE_RET(0); }
HLE_IMPL(XamProfileCreate) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamProfileEnumerate) { HLE_RET(HLE_ERR_NO_MORE_FILES); }
HLE_IMPL(XamProfileDelete) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamProfileGetCreationStatus) { HLE_RET(0); }
HLE_IMPL(XamProfileFindAccount) { HLE_RET(2); }
HLE_IMPL(XamProfileRenameAccount) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamProfileOpen) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamProfileClose) { HLE_RET(0); }
HLE_IMPL(XamProfileSaveAccountInfo) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamProfileLoadAccountInfo) { HLE_RET(2); }
HLE_IMPL(XamProfileRecoverTitle) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamProfileSaveWindowsLiveCredentials) {
    HLE_RET(HLE_ERR_NOT_SUPPORTED);
}
HLE_IMPL(XamProfileLoadWindowsLiveCredentials) { HLE_RET(2); }
HLE_IMPL(XamProfileIsSaveWindowsLiveCredsEnabled) { HLE_RET(0); }
HLE_IMPL(XamProfileSetSaveWindowsLiveCredsEnabled) { HLE_RET(0); }
HLE_IMPL(XamSetProfileReadTestHook) { HLE_RET(0); }
HLE_IMPL(XamProfileGetLastSync) { HLE_RET(0); }
HLE_IMPL(XamProfileControlPec) { HLE_RET(0); }
HLE_IMPL(XamProfileGetLiveLegalLocale) { HLE_RET(0); }
HLE_IMPL(XamProfileGetLocalTitleCount) { HLE_RET(0); }
HLE_IMPL(XamAppLoad) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamAppUnloadSelf) { HLE_RET(0); }
HLE_IMPL(XamAppUnloadStack) { HLE_RET(0); }
HLE_IMPL(XamSendMessageToLoadedApps) { HLE_RET(0); }
HLE_IMPL(XamAppRequestLoad) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamAppRequestLoadEx) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamAppUnrequestLoad) { HLE_RET(0); }
HLE_IMPL(XamNavigate) { HLE_RET(0); }
HLE_IMPL(XamNavigateBack) { HLE_RET(0); }
HLE_IMPL(XamRegisterSysApp) { HLE_RET(0); }
HLE_IMPL(XamUnregisterSysApp) { HLE_RET(0); }
HLE_IMPL(XamAppReinitialize) { HLE_RET(0); }
HLE_IMPL(XamLoadSysApp) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUnloadSysApp) { HLE_RET(0); }
HLE_IMPL(XamReloadSysApp) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamAppLoadPass2SysApps) { HLE_RET(0); }
HLE_IMPL(XamAppSetTestOption) { HLE_RET(0); }
HLE_IMPL(XamAppReportError) { HLE_RET(0); }
HLE_IMPL(XamAppGetSessionId) { HLE_RET(0); }

/* ---- Vd / Hal / Xex / XGet misc --------------------------------- */
HLE_IMPL(VdEnableClosedCaption) { HLE_RET(0); }
HLE_IMPL(VdGenerateGPUCSCCoefficients) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(VdGetClosedCaptionReadyStatus) { HLE_RET(0); }
HLE_IMPL(VdReadWriteHSIOCalibrationFlag) { HLE_RET(0); }
HLE_IMPL(VdRegisterXamGraphicsNotification) {
    hle_graphics_notify_cb = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(VdSendClosedCaptionData) { HLE_RET(0); }
HLE_IMPL(VdReadEEDIDBlock) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(VdEnumerateVideoModes) {
    /* approx: one 720p mode written, count returned */
    if (hle_ptr_ok(HLE_ARG(0))) {
        PPC_STORE32(base, HLE_ARG(0), 1280);
        PPC_STORE32(base, HLE_ARG(0) + 4, 720);
        PPC_STORE32(base, HLE_ARG(0) + 8, 60);
    }
    HLE_RET(1);
}
HLE_IMPL(VdEnableHDCP) { HLE_RET(0); }
HLE_IMPL(VdRegisterHDCPNotification) { HLE_RET(0); }
HLE_IMPL(VdGetDisplayDiscoveryData) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(VdStartDisplayDiscovery) { HLE_RET(0); }
HLE_IMPL(VdSetHDCPRevocationList) { HLE_RET(0); }
HLE_IMPL(VdEnableWMAProOverHDMI) { HLE_RET(0); }
HLE_IMPL(VdQueryRealVideoMode) {
    if (hle_ptr_ok(HLE_ARG(0))) {
        PPC_STORE32(base, HLE_ARG(0), 1280);
        PPC_STORE32(base, HLE_ARG(0) + 4, 720);
        PPC_STORE32(base, HLE_ARG(0) + 8, 0);
        PPC_STORE32(base, HLE_ARG(0) + 12, 1);
        PPC_STORE32(base, HLE_ARG(0) + 16, 1);
    }
    HLE_RET(0);
}
HLE_IMPL(VdSetCGMSState) { HLE_RET(0); }
HLE_IMPL(VdSetSCMSState) { HLE_RET(0); }
HLE_IMPL(VdGetOption) { HLE_RET(0); }
HLE_IMPL(VdSetOption) { HLE_RET(0); }
HLE_IMPL(VdQueryVideoCapabilities) { HLE_RET(0); }
HLE_IMPL(VdGet3dVideoFormat) { HLE_RET(0); }
HLE_IMPL(VdGetWSS2Data) { HLE_RET(0); }
HLE_IMPL(VdSet3dVideoFormat) { HLE_RET(0); }
HLE_IMPL(VdSetWSS2Data) { HLE_RET(0); }
HLE_IMPL(VdSetStudioRGBMode) { HLE_RET(0); }
HLE_IMPL(HalGetCurrentAVPack) { HLE_RET(0); }
HLE_IMPL(HalGpioControl) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(HalOpenCloseODDTray) { HLE_RET(0); }
HLE_IMPL(HalReadWritePCISpace) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(HalRegisterPowerDownNotification) { HLE_RET(0); }
HLE_IMPL(HalRegisterSMCNotification) { HLE_RET(0); }
HLE_IMPL(HalSendSMCMessage) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(HalSetAudioEnable) { HLE_RET(0); }
HLE_IMPL(HalIsExecutingPowerDownDpc) { HLE_RET(0); }
HLE_IMPL(HalGetPowerUpCause) { HLE_RET(0); }
HLE_IMPL(HalRegisterPowerDownCallback) { HLE_RET(0); }
HLE_IMPL(HalRegisterHdDvdRomNotification) { HLE_RET(0); }
HLE_IMPL(HalRegisterBackgroundModeTransitionCallback) { HLE_RET(0); }
HLE_IMPL(HalRegisterXamPowerDownCallback) { HLE_RET(0); }
HLE_IMPL(HalGetMemoryInformation) {
    if (hle_ptr_ok(HLE_ARG(0))) {
        memset(base + HLE_ARG(0), 0, 32);
        PPC_STORE32(base, HLE_ARG(0), 512 * 1024 * 1024u);
    }
    HLE_RET(0);
}
HLE_IMPL(HalClampUnclampOutputDACs) { HLE_RET(0); }
HLE_IMPL(HalPowerDownToBackgroundMode) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(HalNotifyAddRemoveBackgroundTask) { HLE_RET(0); }
HLE_IMPL(HalCallBackgroundModeNotificationRoutines) { HLE_RET(0); }
HLE_IMPL(HalNotifyBackgroundModeTransitionComplete) { HLE_RET(0); }
HLE_IMPL(HalFinalizePowerLossRecovery) { HLE_RET(0); }
HLE_IMPL(HalSetPowerLossRecovery) { HLE_RET(0); }
HLE_IMPL(HalReadArgonEeprom) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(HalWriteArgonEeprom) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(HalGetNotedArgonErrors) { HLE_RET(0); }
HLE_IMPL(HalConfigureVeDevice) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexGetModuleSection) { HLE_RET(HLE_STATUS_NOT_FOUND); }
HLE_IMPL(XexLoadExecutable) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexLoadImage) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexLoadImageFromMemory) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexLoadImageHeaders) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexPcToFileHeader) { HLE_RET(0); }
HLE_IMPL(XexRegisterPatchDescriptor) { HLE_RET(0); }
HLE_IMPL(XexSendDeferredNotifications) { HLE_RET(0); }
HLE_IMPL(XexStartExecutable) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexUnloadImage) { HLE_RET(0); }
HLE_IMPL(XexUnloadImageAndExitThread) { hle_thread_exit(HLE_ARG(1)); HLE_RET(0); }
HLE_IMPL(XexUnloadTitleModules) { HLE_RET(0); }
HLE_IMPL(XexVerifyImageHeaders) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexTransformImageKey) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexGetModuleImportVersions) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexActivationGetNonce) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexActivationSetLicense) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexActivationVerifyOwnership) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexDisableVerboseDbgPrint) { HLE_RET(0); }
HLE_IMPL(XexImportTraceEnable) { HLE_RET(0); }
HLE_IMPL(XexSetExecutablePrivilege) { HLE_RET(0); }
HLE_IMPL(XexSetLastKdcTime) { HLE_RET(0); }
HLE_IMPL(XexShimDisable) { HLE_RET(0); }
HLE_IMPL(XexShimEnable) { HLE_RET(0); }
HLE_IMPL(XexShimEntryDisable) { HLE_RET(0); }
HLE_IMPL(XexShimEntryEnable) { HLE_RET(0); }
HLE_IMPL(XexShimEntryRegister) { HLE_RET(0); }
HLE_IMPL(XexShimLock) { HLE_RET(0); }
HLE_IMPL(XexTitleHash) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexTitleHashClose) { HLE_RET(0); }
HLE_IMPL(XexTitleHashContinue) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexTitleHashOpen) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexReserveCodeBuffer) { HLE_RET(0); }
HLE_IMPL(XexCommitCodeBuffer) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XexRegisterUsermodeModule) { HLE_RET(0); }
HLE_IMPL(KiApcNormalRoutineNop) { HLE_RET(0); }
HLE_IMPL(KiApcNormalRoutineNop_) { HLE_RET(0); }
HLE_IMPL(XGetAVPack) { HLE_RET(0); }
HLE_IMPL(XGetGameRegion) { HLE_RET(1); }
HLE_IMPL(XGetLanguage) { HLE_RET(1); }
HLE_IMPL(XamGetLanguage) { HLE_RET(1); }
HLE_IMPL(XapipGetLocale) { HLE_RET(0); }
HLE_IMPL(XGetVideoFlags) { HLE_RET(0x00010000u); }
HLE_IMPL(XGetVideoStandard) { HLE_RET(1); }
HLE_IMPL(XGetVideoCapabilities) { HLE_RET(0); }
HLE_IMPL(XGetDisplaySize) {
    if (hle_ptr_ok(HLE_ARG(0))) PPC_STORE32(base, HLE_ARG(0), 1280);
    if (hle_ptr_ok(HLE_ARG(1))) PPC_STORE32(base, HLE_ARG(1), 720);
    HLE_RET(0);
}
HLE_IMPL(XamGetLocale) { HLE_RET(0); }
HLE_IMPL(XamGetLocaleEx) { HLE_RET(0); }
HLE_IMPL(XTLGetLanguageV2) { HLE_RET(1); }
HLE_IMPL(XTLGetLocaleV1) { HLE_RET(0); }
HLE_IMPL(XamGetCountry) { HLE_RET(0); }
HLE_IMPL(XamSetCountry) { HLE_RET(0); }
HLE_IMPL(XamIsUserUsingMetricSystem) { HLE_RET(1); }
HLE_IMPL(XamGetConsoleFriendlyName) {
    if (hle_ptr_ok(HLE_ARG(0)) && HLE_ARG(1) > 9)
        hle_write_unicode(base, HLE_ARG(0), "AppleX360", 9);
    HLE_RET(0);
}
HLE_IMPL(XamSetConsoleFriendlyName) { HLE_RET(0); }
HLE_IMPL(XNotifyBroadcast) { HLE_RET(0); }
HLE_IMPL(XNotifyRegisterArea) { HLE_RET(0); }
HLE_IMPL(XamNotifyCreateListenerInternal) {
    HleObject *o = hle_new_object(HLE_OBJ_EVENT);
    if (hle_ptr_ok(HLE_ARG(1)) && o)
        PPC_STORE32(base, HLE_ARG(1), hle_handle_for(o));
    HLE_RET(0);
}
HLE_IMPL(XamNotifyCreateListenerRangeInternal) {
    HleObject *o = hle_new_object(HLE_OBJ_EVENT);
    if (hle_ptr_ok(HLE_ARG(2)) && o)
        PPC_STORE32(base, HLE_ARG(2), hle_handle_for(o));
    HLE_RET(0);
}
HLE_IMPL(XNotifyQueueUIEx) { HLE_RET(0); }
HLE_IMPL(XamNotifyDelayUIInternal) { HLE_RET(0); }
HLE_IMPL(XamShutdown) {
    fprintf(stderr, "[applex360] XamShutdown — exit\n");
    exit(0);
    HLE_RET(0);
}
HLE_IMPL(XamAllocDevkitHeapAvailable) { HLE_RET(0); }
HLE_IMPL(XamIsSysUiInvokedByXenonButton) { HLE_RET(0); }
HLE_IMPL(XamIsSysUiInvokedByTitle) { HLE_RET(0); }
HLE_IMPL(XamSysUiDisableAutoClose) { HLE_RET(0); }
HLE_IMPL(XamIsMessageBoxActive) { HLE_RET(0); }
HLE_IMPL(XamIsBackgroundSceneInTransition) { HLE_RET(0); }
HLE_IMPL(XamIsGuideDisabled) { HLE_RET(0); }
HLE_IMPL(XamOverrideHudOpenType) { HLE_RET(0); }
HLE_IMPL(XamHudGetUserIndex) { HLE_RET(0); }
HLE_IMPL(XamHudSetUserIndex) { HLE_RET(0); }
HLE_IMPL(XamReadTile) { HLE_RET(2); }
HLE_IMPL(XamWriteGamerTile) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamWriteTile) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamReadImage) { HLE_RET(2); }
HLE_IMPL(XamDecompressPNGToTexture) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamReadTileToTexture) { HLE_RET(2); }
HLE_IMPL(XamReadString) { HLE_RET(2); }
HLE_IMPL(XamPrepareGamerTiles) { HLE_RET(0); }
HLE_IMPL(XamClearTitle) { HLE_RET(0); }
HLE_IMPL(XamReadStrings) { HLE_RET(2); }
HLE_IMPL(XamWriteGamerTileEx) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamReadTileEx) { HLE_RET(2); }
HLE_IMPL(XamReadTileToTextureEx) { HLE_RET(2); }
HLE_IMPL(XamParseGamerTileKey) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamInitializeGameTileCache) { HLE_RET(0); }
HLE_IMPL(XamDestroyGameTileCache) { HLE_RET(0); }
HLE_IMPL(XamReadGameTileImage) { HLE_RET(2); }
HLE_IMPL(XamPngEncode) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamPngDecode) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamPngEncodeEx) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamCacheIntegrityCheck) { HLE_RET(0); }
HLE_IMPL(XamCacheStoreFile) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamCacheFetchFile) { HLE_RET(2); }
HLE_IMPL(XamCacheOpenFile) { HLE_RET(2); }
HLE_IMPL(XamCacheCloseFile) { HLE_RET(0); }
HLE_IMPL(XamGetCachedTitleName) { HLE_RET(2); }
HLE_IMPL(XamCacheReset) { HLE_RET(0); }
HLE_IMPL(XamGetCachedGamerTag) { HLE_RET(2); }
HLE_IMPL(XamGetCachedGamerTagW) { HLE_RET(2); }
HLE_IMPL(XamCacheDeleteFile) { HLE_RET(2); }
HLE_IMPL(XamCacheRenameFile) { HLE_RET(2); }
HLE_IMPL(XamCacheStoreFileByString) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamCacheFetchFileByString) { HLE_RET(2); }
HLE_IMPL(XamCacheDeleteFileByString) { HLE_RET(2); }
HLE_IMPL(XamGetCachedTitleNameEx) { HLE_RET(2); }
HLE_IMPL(XamUpdateStart) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUpdateGetProgress) { HLE_RET(0); }
HLE_IMPL(XamUpdateFinish) { HLE_RET(0); }
HLE_IMPL(XamUpdateGetExtenderInstance) { HLE_RET(0); }
HLE_IMPL(XamUpdateAttachExtenderInstance) { HLE_RET(0); }
HLE_IMPL(XamUpdateAllocateExtenderBuffer) { HLE_RET(0); }
HLE_IMPL(XamRestartTitleLoadAfterUpdate) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUIThreadDisableFontPatching) { HLE_RET(0); }
HLE_IMPL(XamUIThreadEnableFontPatching) { HLE_RET(0); }
HLE_IMPL(XamUpdateGetBaseSystemVersion) { HLE_RET((2u << 28) | (21173u << 8)); }
HLE_IMPL(XamUpdateGetCurrentSystemVersion) { HLE_RET((2u << 28) | (21173u << 8)); }
HLE_IMPL(XamTerminateTitleForUpdate) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamSystemUpdateInstallLocal) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUpdateChainPass3FromPass2) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUpdateGetData) { HLE_RET(2); }
HLE_IMPL(XamUpdateGetTitleUpdateSizeThreshold) { HLE_RET(0); }
HLE_IMPL(XamResumeUpdaterUI) { HLE_RET(HLE_ERR_CANCELLED); }
HLE_IMPL(XamIsOptionalMediaUpdateInstalled) { HLE_RET(0); }
HLE_IMPL(XamVerifyPasscode) { HLE_RET(0); }
HLE_IMPL(XamIsNuiUIActive) { HLE_RET(0); }
HLE_IMPL(PIXBeginCapture) { HLE_RET(0); }
HLE_IMPL(PIXEndCapture) { HLE_RET(0); }
HLE_IMPL(PIXAddCounter) { HLE_RET(0); }
HLE_IMPL(PIXGetGPUSlot) { HLE_RET(0); }
HLE_IMPL(GamerCardStartup) { HLE_RET(0); }
HLE_IMPL(GamerCardCleanup) { HLE_RET(0); }
HLE_IMPL(GamerCardRegisterControls) { HLE_RET(0); }
HLE_IMPL(GamerCardUnregisterControls) { HLE_RET(0); }
HLE_IMPL(XamSetAutomation) { HLE_RET(0); }
HLE_IMPL(XAutomationpBindController) { HLE_RET(0); }
HLE_IMPL(XAutomationpUnbindController) { HLE_RET(0); }
HLE_IMPL(XAutomationpInputXenonButton) { HLE_RET(0); }
HLE_IMPL(XAutomationpInputPress) { HLE_RET(0); }
HLE_IMPL(XAutomationpInputSetState) { HLE_RET(0); }
HLE_IMPL(XamEnableOverdraw) { HLE_RET(0); }
HLE_IMPL(XampSystemInput) { HLE_RET(0); }
HLE_IMPL(XamInputControl) { HLE_RET(0); }
HLE_IMPL(GetCodecVersion) { HLE_RET(0); }
HLE_IMPL(XMPRegisterCodec) { HLE_RET(0); }
HLE_IMPL(XamLoadExtraAVCodecs2) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamUnloadExtraAVCodecs2) { HLE_RET(0); }
HLE_IMPL(XamSwapDisc) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamSwapCancel) { HLE_RET(0); }
HLE_IMPL(XamRamDriveCreate) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamRamDriveDestroy) { HLE_RET(0); }
HLE_IMPL(XamIsScreenSaverActive) { HLE_RET(0); }
HLE_IMPL(XamRegisterScreenSaverCallback) { HLE_RET(0); }
HLE_IMPL(XamRegisterSMCNotification) { HLE_RET(0); }
HLE_IMPL(XamSetLastActiveUserData) { HLE_RET(0); }
HLE_IMPL(XamGetLastActiveUserData) { HLE_RET(0); }
HLE_IMPL(XamSetActiveDashAppInfo) { HLE_RET(0); }
HLE_IMPL(XamGetActiveDashAppInfo) { HLE_RET(0); }
HLE_IMPL(XamSetDashBackstackData) { HLE_RET(0); }
HLE_IMPL(XamGetDashBackstackData) { HLE_RET(0); }
HLE_IMPL(XamGetDashBackstackNodesCount) { HLE_RET(0); }
HLE_IMPL(XamDoesOmniNeedConfiguration) { HLE_RET(0); }
HLE_IMPL(XamFirstRunExperienceShouldRun) { HLE_RET(0); }
HLE_IMPL(XamShouldThrottleAccountInfoCall) { HLE_RET(0); }
HLE_IMPL(XamIsUIThread) { HLE_RET(0); }
HLE_IMPL(XamDebugGetURISchemeCount) { HLE_RET(0); }
HLE_IMPL(XamDebugGetURISchemeInfo) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetOnlineCountryFromLocale) { HLE_RET(0); }
HLE_IMPL(XTestOnlineIsConnectedToLive) { HLE_RET(0); }
HLE_IMPL(XamGetCurrentDemand) { HLE_RET(0); }
HLE_IMPL(XamCompleteDemand) { HLE_RET(0); }
HLE_IMPL(XamDemand) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamBeginDemand) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamFormatSystemDateString) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamDebugGetBackURI) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamIsCurrentTitleIptv) { HLE_RET(0); }
HLE_IMPL(XamIsIptvEnabled) { HLE_RET(0); }
HLE_IMPL(XamIsDvrRecording) { HLE_RET(0); }
HLE_IMPL(XamIptvUninstall) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetDvrStorage) { HLE_RET(0); }
HLE_IMPL(XamSetDvrStorage) { HLE_RET(0); }
HLE_IMPL(XamIptvGetServiceName) { HLE_RET(2); }
HLE_IMPL(XamGetClosedCaptioningState) { HLE_RET(0); }
HLE_IMPL(XamGetClosedCaptioningSettings) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamSetClosedCaptioningState) { HLE_RET(0); }
HLE_IMPL(XamGetErrorStringFromWebService) { HLE_RET(2); }
HLE_IMPL(XamGetModernPresenceWorkspaceSize) { HLE_RET(0); }
HLE_IMPL(XamGetModernPresence) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetSingleModernPresence) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetModernPresenceImageUrl) { HLE_RET(2); }
HLE_IMPL(XGetSSLCertBypassEnabled) { HLE_RET(0); }
HLE_IMPL(XamIsNetworkCaptivePortal) { HLE_RET(0); }
HLE_IMPL(XamGetCurrencyFormat) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamFormatCurrency) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamReportTLSConnect) { HLE_RET(0); }
HLE_IMPL(XamGetXSTSTokenExpiryPeriodMS) { HLE_RET(0); }
HLE_IMPL(XamGetUserBalance) { HLE_RET(0); }
HLE_IMPL(XamGetTLSConfig) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamGetServiceEndpoint) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamBuildSharedSystemResourceLocator) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamBuildResourceLocator) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamBuildLegacySystemResourceLocator) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamBuildGamercardResourceLocator) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamBuildDynamicResourceLocator) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamBuildXamResourceLocator) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamSessionCreateHandle) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamSessionRefObjByHandle) { HLE_RET(0); }
HLE_IMPL(Refresh) { HLE_RET(0); }
HLE_IMPL(Refresh_) { HLE_RET(0); }
HLE_IMPL(Refresh_0) { HLE_RET(0); }
HLE_IMPL(Refresh_1) { HLE_RET(0); }
HLE_IMPL(Destroy) { HLE_RET(0); }
HLE_IMPL(OnReconnect) { HLE_RET(0); }
HLE_IMPL(XamCodeCoverageFileOpen) { HLE_RET(0); }
HLE_IMPL(XamCodeCoverageFileClose) { HLE_RET(0); }
HLE_IMPL(XamCodeCoverageFileLseek) { HLE_RET(0); }
HLE_IMPL(XamCodeCoverageFileRead) { HLE_RET(0); }
HLE_IMPL(XamCodeCoverageFileWrite) { HLE_RET(0); }
HLE_IMPL(XampHeapGetInfo) { HLE_RET(0); }
HLE_IMPL(XampHeapGetCount) { HLE_RET(0); }
HLE_IMPL(XamXStudioRequest) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamContentRemoveCacheDevice) { HLE_RET(0); }
HLE_IMPL(XamContentAddCacheDevice) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamLocateTitle) { HLE_RET(2); }
HLE_IMPL(XamUserIsPartialProfile) { HLE_RET(0); }
HLE_IMPL(XamSetSecurityViolationDetected) { HLE_RET(0); }
HLE_IMPL(XamIsSecurityViolationDetected) { HLE_RET(0); }
HLE_IMPL(XamIsAnySecurityViolationDetected) { HLE_RET(0); }
HLE_IMPL(XamGetSecurityViolationsDetected) { HLE_RET(0); }
HLE_IMPL(XamActivateCounterMeasure) { HLE_RET(0); }
HLE_IMPL(XamDeactivateCounterMeasure) { HLE_RET(0); }
HLE_IMPL(XamIsCounterMeasureActivated) { HLE_RET(0); }
HLE_IMPL(XamGetActiveCounterMeasures) { HLE_RET(0); }
HLE_IMPL(XamPmdIdentify) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamPmdSendCommand) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamPmdReadReport) { HLE_RET(HLE_ERR_NOT_CONNECTED); }
HLE_IMPL(XamConvertEmoticons) { HLE_RET(0); }
HLE_IMPL(XamGetLocaleTimeFormat) { HLE_RET(0); }
HLE_IMPL(XamIsSystemExperienceTitleId) { HLE_RET(0); }
HLE_IMPL(XamIsCurrentTitleDatacenterClient) { HLE_RET(0); }
HLE_IMPL(XamIsCurrentTitleDatacenterDash) { HLE_RET(0); }
HLE_IMPL(XamLoaderRebootToServerDash) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(XamIsDataCenterMode) { HLE_RET(0); }
HLE_IMPL(XamUserGetXUIDForTFA) { HLE_RET(0); }
HLE_IMPL(XamVerifyXSignerSignature) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(LDICreateDecompression) { HLE_RET(0); }
HLE_IMPL(LDIDecompress) { HLE_RET(HLE_ERR_NOT_SUPPORTED); }
HLE_IMPL(LDIDestroyDecompression) { HLE_RET(0); }
HLE_IMPL(LDIResetDecompression) { HLE_RET(0); }
HLE_IMPL(__C_specific_handler) { HLE_RET(1); }

/* ---- NetDll specials (events real, rest offline) ---------------- */
HLE_IMPL(NetDll_WSACreateEvent) {
    HleObject *o = hle_new_object(HLE_OBJ_EVENT);
    HLE_RET(o ? hle_handle_for(o) : 0);
}
HLE_IMPL(NetDll_WSACloseEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    HLE_RET(o ? 1 : 0);
}
HLE_IMPL(NetDll_WSASetEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(0);
    hle_signal(o);
    HLE_RET(1);
}
HLE_IMPL(NetDll_WSAResetEvent) {
    HleObject *o = hle_from_handle(HLE_ARG(0));
    if (!o) HLE_RET(0);
    pthread_mutex_lock(&hle_lock);
    o->signaled = 0;
    pthread_mutex_unlock(&hle_lock);
    HLE_RET(1);
}
HLE_IMPL(NetDll_WSAWaitForMultipleEvents) {
    /* (count, events[], wait_all, timeout_ms, alertable) */
    uint32_t count = HLE_ARG(0), arr = HLE_ARG(1);
    uint32_t ms = HLE_ARG(3);
    if (!count || count > 64) HLE_RET(0xFFFFFFFFu);
    for (;;) {
        uint32_t i;
        int all = 1;
        for (i = 0; i < count; i++) {
            HleObject *o = hle_from_handle(
                PPC_LOAD32(base, arr + i * 4));
            int sig = o && !hle_wait_object(o, 0, 1);
            if (sig && !HLE_ARG(2)) HLE_RET(i);
            if (!sig) all = 0;
        }
        if (all && HLE_ARG(2)) HLE_RET(0);
        if (ms == 0) HLE_RET(0x102u);
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
        if (ms != 0xFFFFFFFFu && --ms == 0) HLE_RET(0x102u);
    }
}
HLE_IMPL(NetDll___WSAFDIsSet) { HLE_RET(0); }
HLE_IMPL(NetDll_XNetCreateKey) {
    /* (xnkid*, xnkey*) random session key material */
    if (hle_ptr_ok(HLE_ARG(0))) hle_random_bytes(base, HLE_ARG(0), 8);
    if (hle_ptr_ok(HLE_ARG(1))) hle_random_bytes(base, HLE_ARG(1), 16);
    HLE_RET(0);
}
HLE_IMPL(NetDll_XNetInAddrToString) {
    /* (in_addr, buf, size) dotted quad */
    uint32_t a = HLE_ARG(0);
    char s[32];
    snprintf(s, sizeof(s), "%u.%u.%u.%u", a >> 24,
             (a >> 16) & 255, (a >> 8) & 255, a & 255);
    if (hle_ptr_ok(HLE_ARG(1)) && HLE_ARG(2) > strlen(s))
        memcpy(base + HLE_ARG(1), s, strlen(s) + 1);
    HLE_RET(0);
}
HLE_IMPL(NetDll_XNetGetTitleXnAddr) {
    if (hle_ptr_ok(HLE_ARG(0))) memset(base + HLE_ARG(0), 0, 36);
    HLE_RET(0); /* no address: offline */
}
HLE_IMPL(NetDll_XNetGetDebugXnAddr) {
    if (hle_ptr_ok(HLE_ARG(0))) memset(base + HLE_ARG(0), 0, 36);
    HLE_RET(0);
}
HLE_IMPL(NetDll_XNetGetSystemLinkPort) {
    HLE_RET(hle_system_link_port);
}
HLE_IMPL(NetDll_XNetSetSystemLinkPort) {
    hle_system_link_port = HLE_ARG(0);
    HLE_RET(0);
}
HLE_IMPL(NetDll_XNetGetXnAddrPlatform) { HLE_RET(0); }
HLE_IMPL(NetDll_XNetGetBroadcastVersionStatus) { HLE_RET(0); }
HLE_IMPL(NetDll_WSAStartupEx) {
    hle_wsa_error = 10091;
    HLE_RET(10091);
}

/* ---- documented-error families (subsystem absent in guest) ---
 * XamShow* = no guide UI (ERROR_CANCELLED); NetDll_* = no network
 * stack (WSAENETDOWN, SOCKET_ERROR); voice/input/usb/wifi/nic =
 * device not connected; everything else here = ERROR_NOT_
 * SUPPORTED (Live/party/avatar/Kinect/fitness/network-storage/
 * background-download/XeKeys console keys/dashboard services).
 * D3DDevice, XG, Xui, RSA/DH/DES/ECC/GCM stay LOUD above. */
HLE_GRP(DumpGetRawDumpInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(DumpWriteDump, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetConsoleCertificate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(KeBlowFuses, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(KeContextFromKframes, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(KeContextToKframes, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetFactoryChallenge, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSetFactoryResponse, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysInitializeFuses, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSaveBootLoader, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSaveKeyVault, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGeneratePrivateKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetKeyProperties, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSetKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGenerateRandomKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetDigest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetConsoleID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetConsoleType, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysQwNeRsaPrvCrypt, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysHmacSha, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysAesCbc, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDes2Cbc, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDesCbc, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysObscureKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysHmacShaUsingKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSaveBootLoaderEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysAesCbcUsingKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDes2CbcUsingKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDesCbcUsingKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysObfuscate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysUnObfuscate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysConsolePrivateKeySign, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysConsoleSignatureVerification, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysVerifyRSASignature, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(StfsCreateDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(StfsControlDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSaveSystemUpdate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysLockSystemUpdate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysExecute, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetVersions, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(DumpSetCollectionFacility, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSetRevocationList, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysExSaveKeyVault, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysExSetKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysExGetKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecurityInitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecurityLoadSettings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecuritySaveSettings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecuritySetDetected, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecurityGetDetected, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecuritySetActivated, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecurityGetActivated, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDvdAuthAP25InstallTable, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDvdAuthAP25GetTableVersion, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetProtectedFlag, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSetProtectedFlag, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetUpdateSequence, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDvdAuthExActivate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysRevokeSaveSettings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetMediaID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysLoadKeyVault, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(IptvSetBoundaryKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(IptvSetSessionKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(IptvVerifyOmac1Signature, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(IptvGetAesCtrTransform, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(SataCdRomRecordReset, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(SvodCreateDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysRevokeUpdateDynamic, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysSecuritySetStat, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(IptvGetSessionKeyHash, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(NomnilGetExtension, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(NomnilStartCloseDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(DumpXitThread, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(NomnilSetLed, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysFcrtLoad, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysFcrtSave, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysFcrtSet, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysRevokeIsDeviceRevoked, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(DumpUpdateDumpSettings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(DumpRegisterDedicatedDataBlock, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDvdAuthExSave, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysDvdAuthExInstall, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysObfuscateEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysUnObfuscateEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysVerifyPIRSSignature, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(EmaExecute, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XeKeysGetTruncatedSecondaryConsoleId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XnpGetXwppMemoryLogSnapshot, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XnpGetXwppRuntimeFilter, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetLoggedOnUsers, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetNatType, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonTaskStart, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonTaskClose, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonTaskContinue, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetServiceInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetUserPrivileges, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonSetConsoleCertificate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetMachineID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetTitleID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetTitleVersion, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetServiceNetworkID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetDnsString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonSetTitleID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetExtendedStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonClearTicketCaches, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonInitOverrideInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetLastUPnPStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetFlowToken, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetTicketOpt, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonSetTicketOpt, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XNetLogonGetState, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAccountRecoveryRecoverTitle, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentLaunchImageFromFileInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentLaunchImage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentInstall, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentLockUnlockPackageHeaders, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentCopyInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentMoveInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentGetMetaDataInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentCreateEnumeratorInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentDeleteInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentCreateInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentSetThumbnailInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentLaunchImageInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentWritePackageHeader, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentDismountAndClosePackage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentResolveInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentGetAttributesInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentOpenFileInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentCreateAndMountPackage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentOpenPackageFile, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentMountPackage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentFlushPackage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentClosePackageFile, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentDuplicateFileHandle, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentInstallInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentSetMediaMetaDataInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentLaunchImageInternalEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserGetReportingInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserIsUnsafeProgrammingAllowed, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFamilyAddParentalExemptionToList, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFamilyIsParentalValidationRequired, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamTestShowNuiTroubleshooterUI, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXlfsInitializeUploadQueue, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXlfsUninitializeUploadQueue, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXlfsMountUploadQueueInstance, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXlfsUnmountUploadQueueInstance, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXlfsInitializeUploadQueueWithTestHooks, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXlfsNotifyContentDeletion, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserGetDeviceId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUpdateEtxLogUpdateTaskStart, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUpdateEtxLogUpdateTaskSuccess, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUpdateEtxLogUpdateTaskFailure, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamInactivityGetInactivityInterruptTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamInactivitySetInactivityInterruptTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamInactivityGetLastActivityTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamInactivitySetDetectionTaskPeriod, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamInactivityEnablePowerDown, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUpdateGetChainMarker, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLaunchURI, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPushBackURI, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserOverrideDeviceBindings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserOverrideBindingCallbacks, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserOverrideUserInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserContentRestrictionGetFlags, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserContentRestrictionGetRating, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserContentRestrictionCheckAccess, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessAddBodyProfileRecord, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFamilyGetMembers, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampXAuthStartup, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampXAuthShutdown, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetToken, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFreeToken, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetAppliesTo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessClearBodyProfileRecords, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetCurrentBodyProfileRecord, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetAllBodyProfileRecords, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetAllTitleSummaries, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetOverallSummary, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessAddFitnessEvent, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcGetInput, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcGetInputWithSeek, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcSetMediaState, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPixSetDirtyCounters, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessCreateFitnessEventEnumerator, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessInitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamRequestToken, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamResolveURI, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentGetOnlineCreator, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadNetworkStorageEnable, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadNetworkStorageIsEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamCertDecode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamCertDecodeRsaPublicKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamCertValidateStruct, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessConvertByteMetToFloatMet, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXgiBlobTrackerSetMockInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessMsgTimeToSystemTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessSystemTimeToMsgTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessUnInitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadNetworkStorageOnContentChange, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLiveBaseConfigureInMemoryMockResponse, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(InjectConnectionServerNotification, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessConvertFloatMetToByteMet, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetGamerTileKeyFromGamertag, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadNetworkStorageRegisterChangeCallback, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFindOrCreateInternalPassportAccount, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XOnlinepFriendsRequest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XOnlinepFriendsAcceptRequest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XOnlinepFriendsRejectRequest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XOnlinepFriendsRemove, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadNetworkStorageIsRunning, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamCertGetSerialNumber, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampXAuthGetTitleBuffer, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetSTSTokenCache, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserGetOnlineXUIDFromOfflineXUID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampKioskSetTestMock, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStatusGetInformation, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStatusAddAddress, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserReadUserPreference, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserWriteUserPreference, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessClearAll, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetPrivacySettings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamWaitForNSAL, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamMarkInternalAccountTrustedOnConsole, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadNetworkStorageGetProgress, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserOverrideGlobalState, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetAdaptersCollection, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampKioskIsSimulationMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerGetFilePathW, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudGetEngagedEnrollmentIndex, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamProfileSetCachedWindowsLiveEmail, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamProfileGetCachedWindowsLiveEmail, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcSetTitlePort, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcVerifyClientId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcEncryptDecryptTitleMessage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetSyncStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessInitializeForOneUser, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetSuggestedPrivacySettings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampFitnessLetFireAndForgetsCatchUpInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamMarketplaceAcquireFreeContent, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampCallXAccountTransitionStoredValuePointsToCurrency, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampSetMockCallXAccountTransitionStoredValuePointsToCurrency, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAskUserForCSVDrainagePermission, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReminderGetItems, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReminderClearItems, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReminderItemAdd, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReminderItemRemove, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReminderGetNextItem, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReminderGetModifiedTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReminderClearCache, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcKeyboardGetInput, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcKeyboardGetRequiredBufferSize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcKeyboardRegister, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcKeyboardUnregister, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcKeyboardUpdateText, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamValidateCountry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetOnlineCountryString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetCountryString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLanguageString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLanguageLocaleString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetOnlineLanguageAndCountryString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLanguageLocaleFallbackString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetOnlineLanguageAndCountry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLanguageTypeface, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLanguageTypefacePatch, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLocaleString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLocaleFromOnlineCountry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerSetData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerResume, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerSuspend, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerIsRunning, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerIsEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerGetTimeRemaining, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerGetContractData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerInitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerGetData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayToRegister, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayToReportPlaybackState, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayToUnregister, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetOnlineCountryFeatures, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLogLocalizationEtx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampXAuthIsLocalSocketAllowed, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayToGetRequest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayToCancelGetRequest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayToCompleteRequest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetTitleSummaries, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessGetTitleSummary, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerShutdown, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFitnessContainsFitnessData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLanguageFromOnlineLanguage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetOnlineLanguageString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetCountryFromOnlineCountry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamOfflineTimerForceQuery, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarInitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarShutdown, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetManifestLocalUser, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetManifestsByXuid, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetAssetsResultSize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetAssets, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGenerateMipMaps, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarSetCustomAsset, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarSetManifest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(EnumerateMediaObjects, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(EnumerateMediaObjects_, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarLoadAnimation, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarBeginEnumAssets, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarEndEnumAssets, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarEnumAssets, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetMetadataRandom, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(EnumerateMediaObjects_0, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(EnumerateMediaObjects_1, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetMetadataSignedOutProfileCount, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetMetadataSignedOutProfile, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(EnumerateMediaObjects_2, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarManifestGetBodyType, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetInstrumentation, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetAssetIcon, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarWearNow, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetAssetBinary, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarReinstallAwardedAsset, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarGetInstalledAssetPackageDescription, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAvatarSetMocks, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcKeyboardValidateTextChange, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcKeyboardApplyTextChange, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcLogSessionSummary, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLrcLogError, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentGetDeviceVolumePath, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamContentDeviceCheckUpdates, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetNetworkDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageDeviceHasCacheFile, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageCreateCacheOnDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageDeleteCacheOnDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageIsSupportedContentType, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageSetTestMock, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetLastSyncTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserIsLogonPreviewModeEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserLockLogonPreviewMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserUnlockLogonPreviewMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageIsUserInSync, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageSetUserInSync, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageOnSigninChanged, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageSignInTestMock, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetTitleProperties, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageLockFile, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageUserHasPrivilege, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageIsTitleExempt, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetBackingDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageIsEnabledInLiveHive, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageIsCheckingSyncStates, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageUserNeedsToSync, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetUserNetworkSyncTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetUserProperties, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageAppLauncherLaunchIfRunning, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageSetTitleProperties, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageGetUserLastError, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageCheckOutTitle, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageShouldHideFromTitle, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageOnUserSyncChange, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNetworkStorageHasUserEnabledStorage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerFindPackageContainingIndexedXEX, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerReinitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerGetAuthoritativeManifestVersion, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetCurrentSystemOnlineManifestRevision, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerDeleteExtendedPartition, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerHasExtendedPartition, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerGetExperienceMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerGetFeatureRequiresUpdateStrings, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPackageManagerGetFileSize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateGetAttributes, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateGetExtendedAttributes, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateGetInstance, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateSetRefreshTestFlags, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateIsRefreshTestFlagSet, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateGetManifestLocalPath, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateRefreshManifest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfInitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfShutdown, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfGetExpectedDownloadSize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfGetItem, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfCacheItem, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfLoadXexFromCache, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfLoadXex, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfCancelRequest, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfResumeDelayedItem, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XdfLaunchNewImageFromCache, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateRefreshManifestDuringLogon, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateCheckOnlineManifestChanged, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampDemandUpdateRunCacheCleaner, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLiveHiveValueA, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLiveHiveValueW, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLiveHiveValueDuringLogonAttemptA, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamSetUserPresetWindowsLiveCreds, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamQueryLiveHiveA, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamQueryLiveHiveW, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetLiveHiveValueDuringLogonAttemptExA, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetUserPresetWindowsLiveCreds, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetUserNeedTFA, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamSetUserNeedTFA, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetUserInMemoryWindowsLiveCreds, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamDownloadMarketplaceStoresList, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetStoreFront, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamSetStagingMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetStagingMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAccountRecoveryRecoverAllProfileData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAccountRecoveryGetProgress, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamLaunchAvatarEditor, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudGetEngagedTrackingID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudSetEngagedTrackingID, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamSetupTexture, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamSetupCameraPreviewStuff, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReleaseCameraPreviewStuff, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamRenderCameraPreviewStuff, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamAccountRecoveryGetSetTitleSyncTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReadBiometricData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamWriteBiometricData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFlushAgraTemperatureReport, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNatalDeviceAudioCalibrate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityGetEnrollmentInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityUnenroll, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityGetColorTexture, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamReportKinectSettingsChangedEvent, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiEnableChatMic, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIsChatMicEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetDepthCalibration, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiStoreDepthCalibration, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiIsBiometricEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiEnableBiometric, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraSetFlags, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraRememberFloor, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiGetUserIndexForBind, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiGetUserIndexForSignin, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiBind, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiGetUserIndex, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiGetEnrollmentIndex, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserNuiUnbind, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityGetQualityFlagsMessage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraTiltSetCallback, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudIsEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraGetTiltControllerType, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraTiltGetStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityGetQualityFlags, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityEnrollForSignIn, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityGetSessionId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityIdentifyWithBiometric, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamEnableNuiAutomation, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetSystemGestureControl, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetPasscodeKeyFromVirtualKey, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamEnableNatalPlayback, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudInterpretFrame, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudEnableInputFilter, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudGetInitializeFlags, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraElevationSetAngle, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraElevationGetAngle, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraElevationAutoTilt, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraElevationStopMovement, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraElevationSetCallback, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetDeviceStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiNatalCameraUpdateStarting, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiNatalCameraUpdateComplete, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiHudGetVersions, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetHUDElementByPath, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetHUDElementByAutoId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraElevationReverseAutoTilt, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamFindHUDElementByXuiId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIsDeviceReady, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiSetForceDeviceOff, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiPlayerEngagementUpdate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiSkeletonGetBestSkeletonIndex, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiSkeletonScoreUpdate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraTiltReportStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiCameraAdjustTilt, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiIdentityAbort, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetDeviceSerialNumber, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetLoadedDepthCalibration, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetTrueColorInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetCameraIntrinsics, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetFanRate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamNuiGetSupportString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamKinectGetHardwareType, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerGetVariableCount, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerGetId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerGetValue, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerSetValue, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerIncrement, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerDecrement, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerResetValue, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerResetAll, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerGetDataFilePath, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerDeleteDataFile, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerSave, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamXtwManagerLoad, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamGetXTweakManager, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamMediaVerificationCreate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamMediaVerificationClose, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamMediaVerificationVerify, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamMediaVerificationFailedBlocks, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamMediaVerificationInject, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadSetMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadIsEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetActiveItem, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetItems, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadClearItems, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemAdd, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemRemove, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemMakeFirst, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadSetForegroundPriority, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetForegroundPriority, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemToContentData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemGetStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadHistoryGetItem, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemGetHistoryStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemSetHistoryStatus, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemGetStatusAsync, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemGetStatusEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemGetHistoryStatusEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadBindItems, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadSetPollingActive, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetPollingActive, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetUnexpectedChangeCount, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadIsItemForThisConsole, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadSelectDevice, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadItemModify, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadCacheLegacyMappingInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetLegacyMappingInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadGetLegacyId, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamBackgroundDownloadDoFail, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamDownloadSingleItem, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamDownloadInSingleItemMode, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerGetData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerSetData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerResume, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerSuspend, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerIsRunning, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerIsEnabled, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerGetNextResetDate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerFormatDurationString, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerGetTimeRemaining, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerUpdateTimeRemaining, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerForceNotification, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPlayTimerRefreshResetDate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(UpnpAVServerSearchInitialize, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(UpnpAVServerSearchDestroy, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(UpnpAVServerSearchStart, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(UpnpAVServerSearchDoWork, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(UpnpAVServerSearchGetNextServer, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlCreateCacheEntry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlOpenCacheEntry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlSetCacheEntryExpireTime, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlReadCacheEntryHeaders, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlReadCacheEntryContent, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlWriteCacheEntryContent, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlCloseCacheEntry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlEnumerateCacheEntry, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlWipeBackingFiles, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(CurlOpenTitleBackingFile, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyCreate, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyLeave, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySendInviteDeprecated, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetUserList, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySendGameInvites, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyJoin, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyKickUser, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyAddLocalUsers, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyRemoveLocalUsers, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetUserListInternal, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySetJoinable, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetJoinable, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetInfo, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySetCustomData, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySetConnectivityGraph, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetRoutingTable, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyAutomationInprocCall, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetState, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetBandwidth, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetNetworkCounters, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyIsCoordinator, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetFormation, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySendInvite, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySetTestDelay, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyOverrideNatType, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetAccessLevel, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartySetTestFlags, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyJoinEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamPartyGetInfoEx, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamDataCenterLog, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamDataCenterGetDhcpOptionResponseHostnameAndPort, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamDataCenterLogEvent, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamDataCenterShowForceSignInMessage, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampSetSamplingRandomValue, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampWebInstrumentationSetProfileCounts, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XampSetOmnitureCallbackFunction, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(XamUserAllowedToPostToSocialNetwork, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(DebugXamShowMessageBoxUI_Wait, HLE_ERR_NOT_SUPPORTED)
HLE_GRP(KeAlertResumeThread, 0)
HLE_GRP(KeAlertThread, 0)
HLE_GRP(KeBoostPriorityThread, 0)
HLE_GRP(KeCreateUserMode, 0)
HLE_GRP(KeDeleteUserMode, 0)
HLE_GRP(KeEnableFpuExceptions, 0)
HLE_GRP(KeEnablePPUPerformanceMonitor, 0)
HLE_GRP(KeEnterUserMode, 0)
HLE_GRP(KeGetPMWRegister, 0)
HLE_GRP(KeGetPRVRegister, 0)
HLE_GRP(KeGetSocRegister, 0)
HLE_GRP(KeGetSpecialPurposeRegister, 0)
HLE_GRP(KeLockL2, 0)
HLE_GRP(KeUnlockL2, 0)
HLE_GRP(KeLeaveUserMode, 0)
HLE_GRP(KeRegisterDriverNotification, 0)
HLE_GRP(KeRestoreFloatingPointState, 0)
HLE_GRP(KeRestoreVectorUnitState, 0)
HLE_GRP(KeRetireDpcList, 0)
HLE_GRP(KeSaveFloatingPointState, 0)
HLE_GRP(KeSaveVectorUnitState, 0)
HLE_GRP(KeSetAffinityThread, 0)
HLE_GRP(KeSetCurrentProcessType, 0)
HLE_GRP(KeSetCurrentStackPointers, 0)
HLE_GRP(KeSetDisableBoostThread, 0)
HLE_GRP(KeSetEventBoostPriority, 0)
HLE_GRP(KeSetPMWRegister, 0)
HLE_GRP(KeSetPowerMode, 0)
HLE_GRP(KeSetPRVRegister, 0)
HLE_GRP(KeSetPriorityClassThread, 0)
HLE_GRP(KeSetSocRegister, 0)
HLE_GRP(KeSetSpecialPurposeRegister, 0)
HLE_GRP(KeTestAlertThread, 0)
HLE_GRP(DrvSetSysReqCallback, 0)
HLE_GRP(DrvSetUserBindingCallback, 0)
HLE_GRP(DrvSetContentStorageCallback, 0)
HLE_GRP(DrvSetAutobind, 0)
HLE_GRP(DrvGetContentStorageNotification, 0)
HLE_GRP(AniBlockOnAnimation, 0)
HLE_GRP(AniTerminateAnimation, 0)
HLE_GRP(AniSetLogo, 0)
HLE_GRP(DrvXenonButtonPressed, 0)
HLE_GRP(DrvBindToUser, 0)
HLE_GRP(DrvSetDeviceConfigChangeCallback, 0)
HLE_GRP(DrvDeviceConfigChange, 0)
HLE_GRP(KeEnablePFMInterrupt, 0)
HLE_GRP(KeDisablePFMInterrupt, 0)
HLE_GRP(KeSetProfilerISR, 0)
HLE_GRP(KeGetImagePageTableEntry, 0)
HLE_GRP(AniStartBootAnimation, 0)
HLE_GRP(KeGetVidInfo, 0)
HLE_GRP(KeFlushMultipleTb, 0)
HLE_GRP(DrvSetMicArrayStartCallback, 0)
HLE_GRP(EtxConsumerDisableEventType, 0)
HLE_GRP(EtxConsumerEnableEventType, 0)
HLE_GRP(EtxConsumerProcessLogs, 0)
HLE_GRP(EtxConsumerRegister, 0)
HLE_GRP(EtxConsumerUnregister, 0)
HLE_GRP(EtxProducerLog, 0)
HLE_GRP(EtxProducerLogV, 0)
HLE_GRP(EtxProducerRegister, 0)
HLE_GRP(EtxProducerUnregister, 0)
HLE_GRP(EtxConsumerFlushBuffers, 0)
HLE_GRP(EtxProducerLogXwpp, 0)
HLE_GRP(EtxProducerLogXwppV, 0)
HLE_GRP(EtxBufferRegister, 0)
HLE_GRP(EtxBufferUnregister, 0)
HLE_GRP(DrvSetAudioLatencyCallback, 0)
HLE_GRP(KeSetPageRelocationCallback, 0)
HLE_GRP(KeRegisterSwapNotification, 0)
HLE_GRP(XamEtxFlushLogs, 0)
HLE_GRP(XamIsOnPrivateNetwork, 0)
HLE_GRP(XamIsCSVDrainageSupported, 0)
HLE_GRP(XamIsNuiAutomationEnabled, 0)
HLE_GRP(XamIsNatalPlaybackEnabled, 0)
HLE_GRP(XamInstrumentationLogEvent, 0)
HLE_GRP(XamInstrumentationLogEventEx, 0)
HLE_GRP(XamInstrumentationGetSourceConfig, 0)
HLE_GRP(XamInstrumentationDebugConfig, 0)
HLE_GRP(XamWebInstrumentationCreateReport, 0)
HLE_GRP(XamWebInstrumentationSetUserVar, 0)
HLE_GRP(XamWebInstrumentationSetUserVarNoEscape, 0)
HLE_GRP(XamWebInstrumentationGetURL, 0)
HLE_GRP(XamWebInstrumentationSendReport, 0)
HLE_GRP(XamWebInstrumentationDestroyReport, 0)
HLE_GRP(XamWebInstrumentationCreateSampledReport, 0)
HLE_GRP(XamWebInstrumentationGetURLEx, 0)
HLE_GRP(XVoicedSubmitPacket, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XVoicedClose, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XVoicedActivate, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdNotify, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdRawState, HLE_ERR_NOT_CONNECTED)
HLE_GRP(HidGetCapabilities, HLE_ERR_NOT_CONNECTED)
HLE_GRP(HidReadKeys, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdGetDeviceStats, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdResetDevice, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetRingOfLight, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetRFPowerMode, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetRadioFrequency, HLE_ERR_NOT_CONNECTED)
HLE_GRP(HidGetLastInputTime, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicSetUnicastAddress, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicAttach, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicDetach, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicXmit, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicUpdateMcastMembership, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicFlushXmitQueue, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicShutdown, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicGetLinkState, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicGetStats, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicGetOpt, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicSetOpt, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdBeginTransaction, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdCancelTransaction, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdEndTransaction, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdGetCurrentDevices, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdReadData, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdReadEvent, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdResetDevice, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdSendData, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MtpdVerifyProximity, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamSetCaptureMode, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamGetConfig, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamSetConfig, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamGetState, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamReadFrame, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamSnapshot, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamSetView, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamGetView, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamCreate, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamDestroy, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdPassThroughRFCommand, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdPowerDownDevice, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XUsbcamReset, HLE_ERR_NOT_CONNECTED)
HLE_GRP(HidReadMouseChanges, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdReadTextKeystroke, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSendStayAliveRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XVoicedSendVPort, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XVoicedGetBatteryStatus, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFGetDeviceInfo, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFSetEffect, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFUpdateEffect, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFEffectOperation, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFDeviceControl, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFSetDeviceGain, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFCancelIo, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdFFSetRumble, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdGetLastTextInputTime, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetTextMessengerIndicator, HLE_ERR_NOT_CONNECTED)
HLE_GRP(MicDeviceRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetTextDeviceKeyLocks, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdGetTextDeviceKeyLocks, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdControl, HLE_ERR_NOT_CONNECTED)
HLE_GRP(RmcDeviceRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicRegisterDevice, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdAddDeviceComplete, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdCancelAsyncTransfer, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetDeviceSpeed, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetDeviceTopology, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetEndpointDescriptor, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdIsDeviceAuthenticated, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdOpenDefaultEndpoint, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdOpenEndpoint, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdQueueAsyncTransfer, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdQueueCloseDefaultEndpoint, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdQueueCloseEndpoint, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdRemoveDeviceComplete, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetRequiredDrivers, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdRegisterDriverObject, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdUnregisterDriverObject, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdCallAndBlockOnDpcRoutine, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdResetDevice, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetDeviceDescriptor, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiBeginAuthentication, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiCheckCounterMeasures, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiChooseAuthenCipherSetFromBSSID, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiCompleteAuthentication, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiGetAssociationIE, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiOnMICError, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiPrepareAuthenticationContext, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiRecvEAPOLPacket, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiDeduceNetworkType, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NicUnregisterDevice, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetWifiChannel, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiCalculateRegulatoryDomain, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiSelectAdHocChannel, HLE_ERR_NOT_CONNECTED)
HLE_GRP(WifiChannelToFrequency, HLE_ERR_NOT_CONNECTED)
HLE_GRP(PsCamDeviceRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(McaDeviceRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(DetroitDeviceRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdGetDevicePid, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XVoicedGetDirectionalData, HLE_ERR_NOT_CONNECTED)
HLE_GRP(DevAuthGetStatistics, HLE_ERR_NOT_CONNECTED)
HLE_GRP(NullCableRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdEnableDisableRootHubPort, HLE_ERR_NOT_CONNECTED)
HLE_GRP(DevAuthShouldAlwaysEnforce, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XVoicedIsActiveProcess, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetDeviceRootPortType, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetRootHubDeviceNode, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetPortDeviceNode, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetNatalHub, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdGetNatalHardwareVersion, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdNatalHubRegisterNotificationCallback, HLE_ERR_NOT_CONNECTED)
HLE_GRP(TidDeviceRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdTitleDriverResetAllUnrecognizedPorts, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdTitleDriverSetUnrecognizedPort, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdResetEndpoint, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdSetTimer, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdCancelTimer, HLE_ERR_NOT_CONNECTED)
HLE_GRP(UsbdQueueIsochTransfer, HLE_ERR_NOT_CONNECTED)
HLE_GRP(TitleDeviceAuthRequest, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdGetFailedConnectionOrBind, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetFailedConnectionOrBindCallback, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XInputdSetMinMaxAuthDelay, HLE_ERR_NOT_CONNECTED)
HLE_GRP(VgcHandler_SetHandlers, HLE_ERR_NOT_CONNECTED)
HLE_GRP(VvcHandlerCancelTransfers, HLE_ERR_NOT_CONNECTED)
HLE_GRP(VvcHandlerRetrieveVoiceExtension, HLE_ERR_NOT_CONNECTED)
HLE_GRP(VeSetHandlers, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceCreate, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceSubmitPacket, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceGetBatteryStatus, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceGetMicArrayStatus, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceSetAudioCaptureRoutine, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceGetDirectionalData, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceGetMicArrayAudio, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceRecordUserPrivileges, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceSetMicArrayIdleUsers, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceMuteMicArray, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceGetMicArrayUnderrunStatus, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceGetMicArrayAudioEx, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceDisableMicArray, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceIsActiveProcess, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceSetMicArrayBeamAngle, HLE_ERR_NOT_CONNECTED)
HLE_GRP(XamVoiceGetMicArrayFilenameDesc, HLE_ERR_NOT_CONNECTED)
HLE_GRP(ControlPackGetCursorPosition, HLE_ERR_NOT_CONNECTED)
HLE_GRP(ControlPackShouldShowCursor, HLE_ERR_NOT_CONNECTED)
HLE_GRP(ControlPackGetHandleManager, HLE_ERR_NOT_CONNECTED)
HLE_GRP(ControlpackNuiCursorSetTrackingId, HLE_ERR_NOT_CONNECTED)
HLE_GRP(ControlPackSimpleCursorGetRayFromScreenPosition, HLE_ERR_NOT_CONNECTED)
HLE_GRP(ControlPackSideNavControlGetNuiHandle, HLE_ERR_NOT_CONNECTED)
HLE_GRP_WSA(NetDll_socket)
HLE_GRP_WSA(NetDll_closesocket)
HLE_GRP_WSA(NetDll_shutdown)
HLE_GRP_WSA(NetDll_ioctlsocket)
HLE_GRP_WSA(NetDll_setsockopt)
HLE_GRP_WSA(NetDll_getsockopt)
HLE_GRP_WSA(NetDll_getsockname)
HLE_GRP_WSA(NetDll_getpeername)
HLE_GRP_WSA(NetDll_bind)
HLE_GRP_WSA(NetDll_connect)
HLE_GRP_WSA(NetDll_listen)
HLE_GRP_WSA(NetDll_accept)
HLE_GRP_WSA(NetDll_select)
HLE_GRP_WSA(NetDll_WSAGetOverlappedResult)
HLE_GRP_WSA(NetDll_WSACancelOverlappedIO)
HLE_GRP_WSA(NetDll_recv)
HLE_GRP_WSA(NetDll_WSARecv)
HLE_GRP_WSA(NetDll_recvfrom)
HLE_GRP_WSA(NetDll_WSARecvFrom)
HLE_GRP_WSA(NetDll_send)
HLE_GRP_WSA(NetDll_WSASend)
HLE_GRP_WSA(NetDll_sendto)
HLE_GRP_WSA(NetDll_WSASendTo)
HLE_GRP_WSA(NetDll_WSAEventSelect)
HLE_GRP_WSA(NetDll_XNetRegisterKey)
HLE_GRP_WSA(NetDll_XNetUnregisterKey)
HLE_GRP_WSA(NetDll_XNetXnAddrToInAddr)
HLE_GRP_WSA(NetDll_XNetServerToInAddr)
HLE_GRP_WSA(NetDll_XNetTsAddrToInAddr)
HLE_GRP_WSA(NetDll_XNetInAddrToXnAddr)
HLE_GRP_WSA(NetDll_XNetInAddrToServer)
HLE_GRP_WSA(NetDll_XNetUnregisterInAddr)
HLE_GRP_WSA(NetDll_XNetXnAddrToMachineId)
HLE_GRP_WSA(NetDll_XNetConnect)
HLE_GRP_WSA(NetDll_XNetGetConnectStatus)
HLE_GRP_WSA(NetDll_XNetDnsLookup)
HLE_GRP_WSA(NetDll_XNetDnsRelease)
HLE_GRP_WSA(NetDll_XNetQosListen)
HLE_GRP_WSA(NetDll_XNetQosLookup)
HLE_GRP_WSA(NetDll_XNetQosServiceLookup)
HLE_GRP_WSA(NetDll_XNetQosRelease)
HLE_GRP_WSA(NetDll_XNetQosGetListenStats)
HLE_GRP_WSA(NetDll_XNetStartupEx)
HLE_GRP_WSA(NetDll_XNetReplaceKey)
HLE_GRP_WSA(NetDll_XNetDnsReverseLookup)
HLE_GRP_WSA(NetDll_XNetDnsReverseRelease)
HLE_GRP_WSA(NetDll_XnpLoadConfigParams)
HLE_GRP_WSA(NetDll_XnpSaveConfigParams)
HLE_GRP_WSA(NetDll_XnpConfigUPnP)
HLE_GRP_WSA(NetDll_XnpConfig)
HLE_GRP_WSA(NetDll_XnpGetConfigStatus)
HLE_GRP_WSA(NetDll_XnpLoadMachineAccount)
HLE_GRP_WSA(NetDll_XnpSaveMachineAccount)
HLE_GRP_WSA(NetDll_XnpCapture)
HLE_GRP_WSA(NetDll_XnpEthernetInterceptSetCallbacks)
HLE_GRP_WSA(NetDll_XnpEthernetInterceptXmit)
HLE_GRP_WSA(NetDll_XnpEthernetInterceptRecv)
HLE_GRP_WSA(NetDll_XnpLogonGetStatus)
HLE_GRP_WSA(NetDll_XnpLogonGetQFlags)
HLE_GRP_WSA(NetDll_XnpLogonSetQFlags)
HLE_GRP_WSA(NetDll_XnpLogonSetQEvent)
HLE_GRP_WSA(NetDll_XnpLogonClearQEvent)
HLE_GRP_WSA(NetDll_XnpLogonGetQVals)
HLE_GRP_WSA(NetDll_XnpLogonSetQVals)
HLE_GRP_WSA(NetDll_XnpLogonSetPState)
HLE_GRP_WSA(NetDll_XnpGetVlanXboxName)
HLE_GRP_WSA(NetDll_XnpSetVlanXboxName)
HLE_GRP_WSA(NetDll_XnpGetActiveSocketList)
HLE_GRP_WSA(NetDll_XnpNoteSystemTime)
HLE_GRP_WSA(NetDll_XnpRegisterKeyForCallerType)
HLE_GRP_WSA(NetDll_XnpUnregisterKeyForCallerType)
HLE_GRP_WSA(NetDll_XnpLogonGetChallenge)
HLE_GRP_WSA(NetDll_XnpLogonClearChallenge)
HLE_GRP_WSA(NetDll_XnpLogonSetChallengeResponse)
HLE_GRP_WSA(NetDll_XnpGetSecAssocList)
HLE_GRP_WSA(NetDll_XnpGetKeyList)
HLE_GRP_WSA(NetDll_XnpGetQosLookupList)
HLE_GRP_WSA(NetDll_XnpPersistTitleState)
HLE_GRP_WSA(NetDll_XnpReplaceKeyForCallerType)
HLE_GRP_WSA(NetDll_XnpEthernetInterceptSetExtendedReceiveCallback)
HLE_GRP_WSA(NetDll_XnpQosHistoryLoad)
HLE_GRP_WSA(NetDll_XnpQosHistorySaveMeasurements)
HLE_GRP_WSA(NetDll_XnpQosHistoryGetEntries)
HLE_GRP_WSA(NetDll_XnpQosHistoryGetAggregateMeasurement)
HLE_GRP_WSA(NetDll_XnpToolSetCallbacks)
HLE_GRP_WSA(NetDll_XnpToolIpProxyInject)
HLE_GRP_WSA(NetDll_XnpUpdateConfigParams)
HLE_GRP_WSA(NetDll_XnpEthernetInterceptXmitAsIp)
HLE_GRP_WSA(NetDll_XnpConfigUPnPPortAndExternalAddr)
HLE_GRP_WSA(NetDll_XmlDownloadStart)
HLE_GRP_WSA(NetDll_XmlDownloadContinue)
HLE_GRP_WSA(NetDll_XmlDownloadStop)
HLE_GRP_WSA(NetDll_XmlDownloadGetParseTime)
HLE_GRP_WSA(NetDll_XmlDownloadGetReceivedDataSize)
HLE_GRP_WSA(NetDll_XHttpStartup)
HLE_GRP_WSA(NetDll_XHttpShutdown)
HLE_GRP_WSA(NetDll_XHttpOpen)
HLE_GRP_WSA(NetDll_XHttpCloseHandle)
HLE_GRP_WSA(NetDll_XHttpConnect)
HLE_GRP_WSA(NetDll_XHttpSetStatusCallback)
HLE_GRP_WSA(NetDll_XHttpOpenRequest)
HLE_GRP_WSA(NetDll_XHttpOpenRequestUsingMemory)
HLE_GRP_WSA(NetDll_XHttpSendRequest)
HLE_GRP_WSA(NetDll_XHttpReceiveResponse)
HLE_GRP_WSA(NetDll_XHttpQueryHeaders)
HLE_GRP_WSA(NetDll_XHttpReadData)
HLE_GRP_WSA(NetDll_XHttpWriteData)
HLE_GRP_WSA(NetDll_XHttpQueryOption)
HLE_GRP_WSA(NetDll_XHttpSetOption)
HLE_GRP_WSA(NetDll_XHttpDoWork)
HLE_GRP_WSA(NetDll_XHttpSetCredentials)
HLE_GRP_WSA(NetDll_XHttpQueryAuthSchemes)
HLE_GRP_WSA(NetDll_XHttpCrackUrlW)
HLE_GRP_WSA(NetDll_XHttpCrackUrl)
HLE_GRP_WSA(NetDll_XHttpCreateUrl)
HLE_GRP_WSA(NetDll_XHttpCreateUrlW)
HLE_GRP_WSA(NetDll_XHttpResetPerfCounters)
HLE_GRP_WSA(NetDll_XHttpGetPerfCounters)
HLE_GRP_WSA(NetDll_UpnpStartup)
HLE_GRP_WSA(NetDll_UpnpCleanup)
HLE_GRP_WSA(NetDll_UpnpSearchCreate)
HLE_GRP_WSA(NetDll_UpnpSearchGetDevices)
HLE_GRP_WSA(NetDll_UpnpDescribeCreate)
HLE_GRP_WSA(NetDll_UpnpDescribeGetResults)
HLE_GRP_WSA(NetDll_UpnpActionCalculateWorkBufferSize)
HLE_GRP_WSA(NetDll_UpnpActionCreate)
HLE_GRP_WSA(NetDll_UpnpActionGetResults)
HLE_GRP_WSA(NetDll_UpnpEventCreate)
HLE_GRP_WSA(NetDll_UpnpEventGetCurrentState)
HLE_GRP_WSA(NetDll_UpnpEventUnsubscribe)
HLE_GRP_WSA(NetDll_UpnpDoWork)
HLE_GRP_WSA(NetDll_UpnpCloseHandle)
HLE_GRP(XamShowSigninUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowSigninUIp, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMessagesUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowQuickChatUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowVoiceMailUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPlayerReviewUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPlayersUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowUpdaterUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMessageComposeUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGameInviteUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFriendRequestUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowCreateProfileUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGamesUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowLiveSignupUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFriendsUIp, HLE_ERR_CANCELLED)
HLE_GRP(XamShowComplaintUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowReputationUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGamerCardUIForXUID, HLE_ERR_CANCELLED)
HLE_GRP(XamShowForcedNameChangeUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowLiveUpsellUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPasscodeVerifyUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowDirtyDiscErrorUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowSignupCreditCardUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPrivateChatInviteUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMessageBoxUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowRecentMessageUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowRecentMessageUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMessagesUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowAchievementDetailsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPersonalizationUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowChangeGamerTileUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowVoiceSettingsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowVideoChatInviteUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowCustomMessageComposeUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowCustomPlayerListUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMarketplaceDownloadItemsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMarketplaceUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMessageBox, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMessengerUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowKeyboardUIMessenger, HLE_ERR_CANCELLED)
HLE_GRP(XamShowLiveUpsellUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowJoinSessionInProgressUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGraduateUserUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGamerCardUIForXUIDp, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGuideUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPartyUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPartyInviteUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowCommunitySessionsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowJoinSessionByIdInProgressUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPartyJoinInProgressUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiGuideUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowWhatsOnUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowEditProfileUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowStorePickerUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowTermsOfUseUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowJoinPartyUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowWordRegisterUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowAchievementsUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGameVoiceChannelUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowAvatarAwardsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowAvatarAwardGamesUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowVideoRichPresenceUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiTroubleshooterUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPasscodeVerifyUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiAchievementsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiCommunitySessionsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiDeviceSelectorUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiDirtyDiscErrorUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiFriendsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiGameInviteUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiGamerCardUIForXUID, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiMarketplaceDownloadItemsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiMarketplaceUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiMessageBoxUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiPartyUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiFriendRequestUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiSigninUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiControllerRequiredUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiGamesUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiHardwareRequiredUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiMessagesUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFitnessBodyProfileUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowBrandedKeyboardUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiJoinSessionInProgressUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFitnessWarnAboutPrivacyUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFitnessWarnAboutTimeUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowOptionsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNuiVideoRichPresenceUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFitnessClearUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowAndWaitForMessageBoxEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowCsvTransitionUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowTFAUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowCreateProfileUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowNetworkStorageSyncUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFofUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowAvatarMiniCreatorUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGoldUpgradeUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowDirectAcquireUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPaymentOptionsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMultiplayerUpgradeUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowOptionalMediaUpdateRequiredUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowOptionalMediaUpdateRequiredUIEx, HLE_ERR_CANCELLED)
HLE_GRP(XamShowFirstRunWelcomeUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowPamUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowBadDiscErrorUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowQuickLaunchUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowQuickChatUIp, HLE_ERR_CANCELLED)
HLE_GRP(XamShowSocialPostUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowBeaconsUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMarketplacePurchaseOrderUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMarketplaceGetOrderReceipts, HLE_ERR_CANCELLED)
HLE_GRP(XamShowGenericOnlineAppUI, HLE_ERR_CANCELLED)
HLE_GRP(XamShowMarketplacePurchaseOrderUIEx, HLE_ERR_CANCELLED)


/* ---- Xenos GPU: PM4 command processor + Vd* HLE ----------------
 * HONEST SCOPE: ring buffer walk, register file, memory/fence/
 * interrupt packets, swap present hook, vblank callback, shader
 * microcode capture (IM_LOAD / IM_LOAD_IMMEDIATE hashed +
 * CF-walked, weak hook to the MSL translator in guest
 * ShaderTranslator.swift), SET_CONSTANT into ALU/fetch/bool/loop
 * register windows, DRAW_INDX family parsing (prim/index count/
 * base/size/endian, index bounds scan) with a weak draw hook for
 * the Metal guest shell, and vertex/texture fetch-constant decode
 * exports, EDRAM resolve detection (draw with RB_MODECONTROL
 * edram_mode==6 is a resolve: RB_COPY_* decoded, weak resolve hook,
 * never queued as a draw), and a 31-dword render-state snapshot
 * per draw (surface/color0-3/depth info, depth+blend control
 * RT0-3, color mask, blend factor, stencil ref/mask, mode/color
 * control, PA_CL_VTE_CNTL + PA_CL_VPORT_XSCALE..ZOFFSET,
 * PA_SU_SC_MODE_CNTL, PA_SC_WINDOW_OFFSET + window scissor TL/BR,
 * RB_ALPHA_REF)
 * so the guest shell can bind real EDRAM MRT color+depth targets
 * with per-RT blend/write-mask/depth-stencil state, cull mode and
 * alpha test, and apply the guest viewport/window scissor.
 * Screen scissor is not captured
 * (register index not verified). Tiled untile/texture
 * upload/resolve execution live in the guest shell
 * (GuestTexture.swift) + tested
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
    uint64_t uniform_snapshots, state_snapshots;
    uint64_t draws_blend, draws_depth_test, draws_stencil;
    uint64_t draws_depth_only, draws_viewport, draws_scissor;
    uint64_t draws_mrt, draws_cull, draws_alpha_test;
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
    uint64_t state_snapshots, draws_blend, draws_depth_test;
    uint64_t draws_stencil, draws_depth_only;
    uint64_t draws_viewport, draws_scissor;
    uint64_t draws_mrt, draws_cull, draws_alpha_test;
    uint64_t resolves, resolve_clears, resolve_bad;
    uint32_t width, height, ring_dwords, ring_rptr;
    uint32_t last_surface_pitch, last_msaa, last_edram_mode;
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
    out->state_snapshots = gpu.state_snapshots;
    out->draws_blend = gpu.draws_blend;
    out->draws_depth_test = gpu.draws_depth_test;
    out->draws_stencil = gpu.draws_stencil;
    out->draws_depth_only = gpu.draws_depth_only;
    out->draws_viewport = gpu.draws_viewport;
    out->draws_scissor = gpu.draws_scissor;
    out->draws_mrt = gpu.draws_mrt;
    out->draws_cull = gpu.draws_cull;
    out->draws_alpha_test = gpu.draws_alpha_test;
    out->last_surface_pitch = gpu_regs[0x2000] & 0x3FFF;
    out->last_msaa = (gpu_regs[0x2000] >> 16) & 3;
    out->last_edram_mode = gpu_regs[0x2208] & 7;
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
 * The shell copies it and uploads per-stage XenosUniforms.
 * state_regs: render-state snapshot, 31 dwords valid only during
 * the call: [0] RB_SURFACE_INFO 0x2000, [1..4] RB_COLOR{,1,2,3}
 * _INFO 0x2001/0x2003/0x2004/0x2005 (non-contiguous: depth info
 * sits between RT0 and RT1), [5] RB_DEPTH_INFO 0x2002,
 * [6] RB_DEPTHCONTROL 0x2200, [7] RB_BLENDCONTROL0 0x2201,
 * [8] RB_COLOR_MASK 0x2104, [9..12] RB_BLEND_RED..ALPHA
 * 0x2105..0x2108 (float bits), [13] RB_STENCILREFMASK 0x210D,
 * [14] RB_MODECONTROL 0x2208, [15] RB_COLORCONTROL 0x2202,
 * [16] PA_CL_VTE_CNTL 0x2206, [17..22] PA_CL_VPORT_XSCALE..
 * ZOFFSET 0x210F..0x2114 (float bits), [23] PA_SU_SC_MODE_CNTL
 * 0x2205, [24] PA_SC_WINDOW_OFFSET 0x2080, [25] PA_SC_WINDOW
 * _SCISSOR_TL 0x2081, [26] PA_SC_WINDOW_SCISSOR_BR 0x2082,
 * [27] RB_ALPHA_REF 0x210E (float bits), [28..30]
 * RB_BLENDCONTROL1..3 0x2203/0x2204/0x2207 (non-contiguous).
 * RB_COLOR_MASK [8] carries one write-mask nibble per RT.
 * The shell copies it and binds cached EDRAM MRT color+depth
 * targets with per-RT pipeline blend/mask + depth-stencil state,
 * cull mode/front facing and alpha test, and applies
 * viewport/window scissor
 * (x360/fetch.py decode_render_state is the tested mirror). */
__attribute__((weak)) void applex360_gpu_draw(
        uint8_t *base, uint32_t prim, uint32_t index_count,
        uint32_t src_sel, uint32_t index_base, uint32_t index_size,
        uint32_t index_32bit, uint32_t endian,
        uint32_t vs_hash, uint32_t ps_hash,
        const uint32_t *fetch_regs, const uint32_t *const_regs,
        const uint32_t *state_regs) {
    (void)base; (void)index_size; (void)index_32bit; (void)endian;
    (void)vs_hash; (void)ps_hash; (void)fetch_regs;
    (void)const_regs; (void)state_regs;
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
    /* Persistent stack/PCR (was: fresh 256KB alloc leaked per
     * vblank/swap, r13=0) + serialize: CP-thread and vblank
     * delivery must not reenter the guest callback together. */
    static pthread_mutex_t irq_lock = PTHREAD_MUTEX_INITIALIZER;
    static uint32_t stack, pcr;
    if (pthread_mutex_trylock(&irq_lock) != 0) return;
    if (!stack)
        stack = hle_alloc(gpu.base, 256 * 1024, 0x47505520u, 16);
    if (stack && !pcr)
        pcr = hle_make_pcr(gpu.base, 0xFFFEu, stack, 256 * 1024,
                           gpu.irq_callback);
    if (!stack || !pcr) {
        /* No complete PCR/KTHREAD: skip this IRQ delivery
         * (retried on the next one) instead of running the
         * guest callback with r13 == 0 / a NULL current_thread. */
        fprintf(stderr, "[applex360] gpu irq skipped: "
                        "stack=0x%08x pcr=0x%08x\n", stack, pcr);
        pthread_mutex_unlock(&irq_lock);
        return;
    }
    PPCContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.r[1] = stack + 256 * 1024 - 0x70;
    ctx.r[13] = pcr;
    ctx.r[3] = source;
    ctx.r[4] = gpu.irq_context;
    ppc_call_indirect(&ctx, gpu.base, gpu.irq_callback);
    pthread_mutex_unlock(&irq_lock);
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
        static const uint32_t color_info_regs[4] =
            { 0x2001, 0x2003, 0x2004, 0x2005 };
        applex360_gpu_resolve(base, control, dest, pitch,
                              gpu_regs[0x231B], gpu_regs[0x2000],
                              gpu_regs[color_info_regs[src < 3
                                                       ? src : 3]],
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
    /* Render-state snapshot (see hook comment for layout). */
    static uint32_t state_snapshot[31];
    state_snapshot[0] = gpu_regs[0x2000];
    state_snapshot[1] = gpu_regs[0x2001];
    state_snapshot[2] = gpu_regs[0x2003];
    state_snapshot[3] = gpu_regs[0x2004];
    state_snapshot[4] = gpu_regs[0x2005];
    state_snapshot[5] = gpu_regs[0x2002];
    state_snapshot[6] = gpu_regs[0x2200];
    state_snapshot[7] = gpu_regs[0x2201];
    state_snapshot[8] = gpu_regs[0x2104];
    state_snapshot[9] = gpu_regs[0x2105];
    state_snapshot[10] = gpu_regs[0x2106];
    state_snapshot[11] = gpu_regs[0x2107];
    state_snapshot[12] = gpu_regs[0x2108];
    state_snapshot[13] = gpu_regs[0x210D];
    state_snapshot[14] = gpu_regs[0x2208];
    state_snapshot[15] = gpu_regs[0x2202];
    state_snapshot[16] = gpu_regs[0x2206];
    state_snapshot[17] = gpu_regs[0x210F];
    state_snapshot[18] = gpu_regs[0x2110];
    state_snapshot[19] = gpu_regs[0x2111];
    state_snapshot[20] = gpu_regs[0x2112];
    state_snapshot[21] = gpu_regs[0x2113];
    state_snapshot[22] = gpu_regs[0x2114];
    state_snapshot[23] = gpu_regs[0x2205];
    state_snapshot[24] = gpu_regs[0x2080];
    state_snapshot[25] = gpu_regs[0x2081];
    state_snapshot[26] = gpu_regs[0x2082];
    state_snapshot[27] = gpu_regs[0x210E];
    state_snapshot[28] = gpu_regs[0x2203];
    state_snapshot[29] = gpu_regs[0x2204];
    state_snapshot[30] = gpu_regs[0x2207];
    gpu.state_snapshots++;
    if ((state_snapshot[16] & 0xF) == 0xF) gpu.draws_viewport++;
    if (state_snapshot[26] != 0) gpu.draws_scissor++;
    /* Blend on = not plain overwrite (ONE/ZERO/ADD both eqs). */
    uint32_t bc = state_snapshot[7];
    if (!((bc & 0x1F) == 1 && ((bc >> 5) & 7) == 0
          && ((bc >> 8) & 0x1F) == 0
          && ((bc >> 16) & 0x1F) == 1 && ((bc >> 21) & 7) == 0
          && ((bc >> 24) & 0x1F) == 0))
        gpu.draws_blend++;
    if (state_snapshot[6] & 2) gpu.draws_depth_test++;
    if (state_snapshot[6] & 1) gpu.draws_stencil++;
    if ((state_snapshot[14] & 7) == 5) gpu.draws_depth_only++;
    /* MRT = a mask nibble beyond RT0 is written (not depth-only). */
    if ((state_snapshot[8] & 0xFFF0) && (state_snapshot[14] & 7) != 5)
        gpu.draws_mrt++;
    if (state_snapshot[23] & 3) gpu.draws_cull++;
    if (state_snapshot[15] & 8) gpu.draws_alpha_test++;
    applex360_gpu_draw(base, prim, index_count, src_sel, index_base,
                       index_size, index_32bit, endian,
                       gpu.shader_hash[0], gpu.shader_hash[1],
                       &gpu_regs[0x4800], const_snapshot,
                       state_snapshot);
    return;
bad:
    gpu.draw_bad++;
    fprintf(stderr, "[applex360] gpu malformed draw opcode=0x%02x "
            "count=%u — counted, not rendered\n", opcode, count);
}
static int gpu_execute(uint8_t *base, uint32_t addr, uint32_t dwords,
                       int depth, int *incomplete);
/* Execute one PM4 stream. Returns dwords consumed (>=0), or -1
 * only on indirect-buffer depth overflow. Unknown/malformed
 * packets are logged, counted and SKIPPED by their header
 * length so later fence packets still execute — stopping the
 * stream (or skipping to wptr) lost the fence D3D polls and
 * hung the title. *incomplete=1 when the tail packet extends
 * past dwords (ring wrap / not yet published): consumed stops
 * before it. Zero dwords are ring filler, not type-0 headers. */
static int gpu_execute(uint8_t *base, uint32_t addr, uint32_t dwords,
                       int depth, int *incomplete) {
    uint32_t i = 0;
    if (incomplete) *incomplete = 0;
    if (depth > 8) {
        fprintf(stderr, "[applex360] gpu indirect buffer depth>8\n");
        return -1;
    }
    while (i < dwords) {
        uint32_t h = PPC_LOAD32(base, addr + i * 4);
        if (h == 0) { i++; continue; } /* ring padding */
        uint32_t type = h >> 30;
        gpu.packets++;
        if (type == 2) { i++; continue; }
        if (type == 0 || type == 1) {
            uint32_t count = type == 1 ? 2
                             : (((h >> 16) & 0x3FFF) + 1);
            if (i + 1 + count > dwords) {
                if (incomplete) *incomplete = 1;
                return (int)i;
            }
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
        if (i + 1 + count > dwords) {
            if (incomplete) *incomplete = 1;
            return (int)i;
        }
        uint32_t p = addr + (i + 1) * 4; /* payload guest addr */
        switch (opcode) {
        case 0x10: /* NOP */
        case 0x48: /* ME_INIT */
        case 0x2C: /* INVALIDATE_STATE (approx) */
        case 0x26: /* WAIT_FOR_IDLE: CP is synchronous here */
            break;
        case 0x3F: /* INDIRECT_BUFFER */
        case 0x37: { /* INDIRECT_BUFFER_PFD */
            if (count < 2) break;
            uint32_t ib = gpu_phys(PPC_LOAD32(base, p) & ~3u);
            uint32_t ib_dwords = PPC_LOAD32(base, p + 4) & 0xFFFFF;
            gpu_execute(base, ib, ib_dwords, depth + 1, NULL);
            break;
        }
        case 0x3D: { /* MEM_WRITE: addr, values... */
            if (count < 2) break;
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
            if (count < 2) break;
            uint32_t a = PPC_LOAD32(base, p);
            uint32_t sz = PPC_LOAD32(base, p + 4) & 0xFFFF;
            gpu_shader_capture(base, a & 3, gpu_phys(a & ~3u), sz);
            break;
        }
        case 0x2B: { /* IM_LOAD_IMMEDIATE: {type, start<<16|size, ucode} */
            if (count < 2) break;
            uint32_t type = PPC_LOAD32(base, p) & 3;
            uint32_t sz = PPC_LOAD32(base, p + 4) & 0xFFFF;
            if (sz != count - 2) {
                fprintf(stderr, "[applex360] IM_LOAD_IMMEDIATE size "
                        "%u != payload %u — refused (misparse)\n",
                        sz, count - 2);
                break;
            }
            gpu_shader_capture(base, type, p + 8, sz);
            break;
        }
        case 0x2D: { /* SET_CONSTANT: index|type<<16, values... */
            if (count < 2) break;
            uint32_t offset_type = PPC_LOAD32(base, p);
            uint32_t index = offset_type & 0x7FF;
            uint32_t ctype = (offset_type >> 16) & 0xFF;
            static const uint32_t bases[4] = { 0x4000, 0x4800,
                                               0x4900, 0x4908 };
            if (ctype > 3) {
                fprintf(stderr, "[applex360] SET_CONSTANT type %u "
                        "unknown — packet skipped\n", ctype);
                break;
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
                        "0x%02x header=0x%08x at 0x%08x — packet "
                        "skipped, stream continues\n",
                        opcode, h, addr + i * 4);
            }
            break;
        }
        i += 1 + count;
    }
    return (int)i;
}
/* Drain ring up to CP_RB_WPTR (guest reg page), publish rptr. */
int applex360_gpu_pump(uint8_t *base) {
    if (!gpu.ring_base || !gpu.ring_dwords) return 0;
    /* CP thread and VdBlockUntilGUIIdle both pump: serialize
     * so ring_rptr/scratch never race. */
    static pthread_mutex_t pump_lock = PTHREAD_MUTEX_INITIALIZER;
    if (pthread_mutex_trylock(&pump_lock) != 0) return 0;
    gpu.base = base;
    uint32_t wptr = PPC_LOAD32(base, GPU_REG_PAGE + GPU_CP_RB_WPTR * 4)
                    % gpu.ring_dwords;
    int total = 0;
    while (gpu.ring_rptr != wptr) {
        uint32_t chunk = wptr > gpu.ring_rptr
            ? wptr - gpu.ring_rptr
            : gpu.ring_dwords - gpu.ring_rptr;
        int incomplete = 0, used;
        if (wptr < gpu.ring_rptr) {
            /* Wrapped: a packet may straddle the ring end.
             * Linearize tail+head into guest scratch and execute
             * once — never discard up to wptr (lost fences). */
            uint32_t avail = chunk + wptr;
            static uint32_t scratch;
            static uint32_t scratch_dwords;
            if (avail > scratch_dwords) {
                scratch = hle_alloc(base, avail * 4, 0x47505520u, 16);
                scratch_dwords = scratch ? avail : 0;
            }
            if (!scratch) break;
            memcpy(base + scratch,
                   base + gpu.ring_base + gpu.ring_rptr * 4,
                   chunk * 4);
            memcpy(base + scratch + chunk * 4,
                   base + gpu.ring_base, wptr * 4);
            used = gpu_execute(base, scratch, avail, 0, &incomplete);
        } else {
            used = gpu_execute(base,
                               gpu.ring_base + gpu.ring_rptr * 4,
                               chunk, 0, &incomplete);
        }
        if (used < 0) break; /* depth overflow: honest stop */
        if (used == 0) break; /* tail packet not fully published */
        gpu.ring_rptr = (gpu.ring_rptr + (uint32_t)used)
                        % gpu.ring_dwords;
        total += used;
        if (incomplete) break;
    }
    if (gpu.rptr_writeback)
        PPC_STORE32(base, gpu.rptr_writeback, gpu.ring_rptr);
    pthread_mutex_unlock(&pump_lock);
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
    uint32_t stack_alloc = 0, stack_size = 0;
    if (!ctx->r[1]) {
        stack_alloc = hle_alloc(base, 1024 * 1024, 0x5354414Bu, 16);
        stack_size = 1024 * 1024;
        ctx->r[1] = stack_alloc
            ? stack_alloc + stack_size - 0x70 : 0;
    } else if (ctx->r[1] <= 0xFFFFFFFFu
               && (uint32_t)ctx->r[1] >= 1024 * 1024 - 0x70) {
        /* Caller preset r1: keep it and its contents untouched.
         * Our stack convention is r1 = top - 0x70 over a 1 MiB
         * window, so describe that window in KTHREAD instead of
         * leaving stack_base/limit zero. (Previously stack_alloc/
         * stack_size stayed 0 here and the fields were bogus.) */
        stack_size = 1024 * 1024;
        stack_alloc = (uint32_t)ctx->r[1] + 0x70 - stack_size;
    } else {
        fprintf(stderr, "[applex360] preset r1=0x%08llx has no "
                        "room for the 1 MiB stack window — "
                        "refusing PCR\n",
                (unsigned long long)ctx->r[1]);
    }
    if (!ctx->r[13])
        ctx->r[13] = hle_make_pcr(base, 1, stack_alloc, stack_size, 0);
}
/*APPLEX360_HLE_CORE_END*/

"""#

}
