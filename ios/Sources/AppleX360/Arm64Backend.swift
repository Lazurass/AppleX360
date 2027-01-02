import Foundation

/// On-device PPC -> AArch64 direct backend (v3: integer core +
/// scalar FPU + VMX/VMX128 + interior-entry wrappers, traps,
/// reservations, segment/MSR state, D3D pack/unpack).
///
/// Swift mirror of the Python ARM64 backend: literal
/// instruction-by-instruction translation of every `.pdata`
/// function (Lifter.discover) to AArch64 machine code, emitted as
/// a Mach-O relocatable object (Documents/arm64.o) plus
/// Documents/arm64-manifest.json. This is the Compile stage's
/// first real output — there is no clang on iOS, so the backend
/// encodes instructions itself.
///
/// Honest scope: integer core incl. carry forms, rld, CR
/// logical/mcrf, lmw/stmw, lswi/stswi, mftb (cntvct_el0),
/// segment/MSR state (mfmsr/mtmsr/mfsr/mtsr/mfsrin/mtsrin),
/// single-thread reservations (lwarx/ldarx/lbarx/lharx +
/// stwcx./stdcx./stbcx./sthcx.), scalar FPU (loads/stores,
/// single+double A-form, X-form converts/compares/FPSCR moves
/// incl. mtfsf/mcrfs), and VMX/VMX128 (op4 AltiVec subset +
/// load/store incl. partial lvlx/lvrx, op5/op6 forms incl.
/// vcmpbfp/vcmpbfp128, vrlimi128, vupkd3d128 types 0-6,
/// vpkd3d128, vslo128/vsro128) mirroring lift.py/Translator
/// semantics incl. its documented approximations (D3D
/// mask/shift placement, Xenos half floats, mantissa-trick
/// unpack): FPSCR arithmetic bits are not modelled (Rc copies
/// FPSCR top nibble to CR1), VMX FP flushes denormals via FPCR
/// FZ, saturating vector add/sub sets VSCR SAT via FPSR QC.
/// Interior-entry wrappers are assigned globally (two-pass,
/// mirroring x360/arm64.py): every direct-branch target that
/// becomes a relocation (lk always; non-lk unless a local label
/// inside its own function) and lies inside some emitted
/// function range [address, end] without being a function start
/// gets a defined _sub_<target> wrapper (x2 = target, branch to
/// the containing function, which dispatches on x2 after its
/// prologue; target == end dispatches to the epilogue).
/// Overlapping containers: smallest range, then lowest address.
/// Targets outside every range stay external for HLE thunks /
/// unresolved stubs. Direct call/tail sites also set x2 = target.
/// Gap leaf functions (no .pdata entry) are discovered and
/// compiled as extra bodies (gapDiscovery) so calls to leaves
/// resolve; only targets outside code stay external.
/// twi/tdi (condition evaluated), tw and sc call the runtime
/// helper _ppc_trap(ctx, base, pc, word) — log-and-continue
/// semantics live in the runtime, not here. vexptefp/vlogefp
/// (+128) evaluate a float64 polynomial in NEON (<= 1 float
/// ulp vs exp2f/log2f, vecExpLog). Embedded data words in
/// .pdata ranges (nonzero op0, invalid rld forms, op6 VMX128
/// shift code4 10/11) are padding-counted and BRK-trapped if
/// executed, like Translator; op31 xo827 is sradi with sh
/// bit5 set (sh >= 32), a real instruction, and is translated.
/// OE forms, lswx/stswx, privileged and other SPRs and
/// everything else are counted unsupported
/// (named where known) and emit BRK — loud if ever executed,
/// never a silent miscompile. Even at 0 unsupported the object
/// is NOT a playable build: runtime/HLE are not native-linked
/// against it yet, so Compile stays orange. complete/playable
/// are false in the manifest, always, for v3.
///
/// ABI (matches Translator.swift's PPCContext layout):
///   sub_XXXXXXXX(ctx x0, base x1)
///   x19 = ctx, x20 = base (callee-saved, saved in prologue)
///   x8-x17 scratch, v0-v7 FP/NEON scratch; guest registers are
///   memory-resident: r[i] at ctx+i*8, f[i] doubles at 256,
///   vr[i] 16 bytes at 512 (lane 0 = guest leftmost = lowest
///   NEON lane), lr 2560, ctr 2568, cr 2576, xer 2580,
///   fpscr 2584, vscr 2588, sr[16] u32 at 2592, msr u64 at
///   2656, res_addr u32 at 2664, res_val u64 at 2672,
///   res_valid int at 2680 (CR0 LT/GT/EQ = field bits 8/4/2 +
///   SO; XER CA = bit 29).
/// External calls set guest LR = pc+4, x0=ctx, x1=base,
/// x2=target and BL through an ARM64_RELOC_BRANCH26 relocation
/// to _sub_<target> (an interior target's wrapper re-sets x2
/// and branches to its containing function); tail branches
/// restore the frame and B through the same relocation.
/// Indirect branches call _ppc_call_indirect (ctx, base,
/// uint32 target) and traps call _ppc_trap (ctx, base, pc,
/// word), mirroring the C translator.
enum Arm64Backend {
    struct NameCount {
        let name: String
        let count: Int
    }

    struct Result {
        let functions: Int
        let instructions: Int
        let supported: Int
        let unsupported: Int
        let padding: Int
        // Gap leaf bodies (no .pdata entry) compiled in addition
        // to the .pdata functions; see gapDiscovery. Their
        // unsupported words (data in tails, real gaps) BRK if
        // executed and are reported separately — they do not
        // block linking, unlike .pdata unsupported above.
        let gapFunctions: Int
        let gapEntries: Int
        let gapUnsupported: Int
        let objectBytes: Int
        let topUnsupported: [NameCount]
        // Link proof (docs/LINK.md): BRANCH26 resolution
        // measurement, not a link. Runtime/HLE hooks and
        // external _sub_* targets are still undefined.
        let relocations: Int
        let resolvedRelocations: Int
        let runtimeHookRelocations: Int
        let externalSubSymbols: Int
        let textBytes: Int
        let maxBranchDelta: Int
        let outOfRangeRelocations: Int
        var percent: Int {
            instructions > 0 ? supported * 100 / instructions : 0
        }
    }

    // PPCContext offsets (Translator.swift preamble layout).
    private static let lrOffset = 2560
    private static let ctrOffset = 2568
    private static let crOffset = 2576
    private static let xerOffset = 2580
    private static let fpscrOffset = 2584
    private static let vscrOffset = 2588
    private static let srOffset = 2592
    private static let msrOffset = 2656
    private static let resAddrOffset = 2664
    private static let resValOffset = 2672
    private static let resValidOffset = 2680

    private enum RelocTarget {
        case helper
        case trap
        case sub(UInt32)
        var symbol: String {
            switch self {
            case .helper: return "_ppc_call_indirect"
            case .trap: return "_ppc_trap"
            case .sub(let address):
                return "_sub_" + String(format: "%08x", address)
            }
        }
    }

    private struct Reloc {
        let offset: Int // byte offset into __text
        let target: RelocTarget
    }

    private enum Outcome {
        case ok
        case unsupported(String)
        case padding
    }

    // MARK: - emitter (one guest function)

    private final class Emitter {
        var words: [UInt32] = []
        var relocs: [(index: Int, target: RelocTarget)] = []
        var pcLabels: [UInt32: Int] = [:]
        private var idLabels: [Int: Int] = [:]
        private var nextId = 0
        private enum FixTarget { case pc(UInt32); case id(Int) }
        private var fixups: [(index: Int, target: FixTarget,
                              cond: Int?)] = []

        func e(_ word: UInt32) { words.append(word) }

        /// brk #0x361 + guest pc + guest word. BRK never returns,
        /// so the two words are only read by the crash handler.
        func dataTrap(pc: UInt32, word: UInt32) {
            e(0xD420_6C20)
            e(pc)
            e(word)
        }

        // Register-register op: base | rm<<16 | rn<<5 | rd.
        // 32-bit form clears bit 31 (W register operation).
        func rr(_ base: UInt32, _ rd: Int, _ rn: Int, _ rm: Int,
                w32: Bool = false) {
            e((w32 ? base & 0x7FFF_FFFF : base)
                | UInt32(rm) << 16 | UInt32(rn) << 5 | UInt32(rd))
        }

        func movImm(_ rd: Int, _ value: UInt64) {
            if value <= 0xFFFF {
                e(0xD280_0000 | UInt32(value) << 5 | UInt32(rd))
            } else if ~value <= 0xFFFF {
                e(0x9280_0000 | UInt32(~value & 0xFFFF) << 5
                    | UInt32(rd))
            } else {
                var first = true
                for hw in 0..<4 {
                    let chunk = UInt32((value >> UInt64(hw * 16))
                                       & 0xFFFF)
                    if chunk == 0 { continue }
                    if first {
                        e(0xD280_0000 | UInt32(hw) << 21
                            | chunk << 5 | UInt32(rd))
                        first = false
                    } else {
                        e(0xF280_0000 | UInt32(hw) << 21
                            | chunk << 5 | UInt32(rd))
                    }
                }
            }
        }

        /// rd = rn + v (64-bit), imm12 when it fits.
        func addImm(_ rd: Int, _ rn: Int, _ v: Int64) {
            if v >= 0 && v <= 4095 {
                e(0x9100_0000 | UInt32(v) << 10 | UInt32(rn) << 5
                    | UInt32(rd))
            } else if v < 0 && v >= -4095 {
                e(0xD100_0000 | UInt32(-v) << 10 | UInt32(rn) << 5
                    | UInt32(rd))
            } else {
                movImm(16, UInt64(bitPattern: v))
                rr(0x8B00_0000, rd, rn, 16) // add
            }
        }

        func loadG(_ rd: Int, _ reg: Int) { // ldr x, [x19, reg*8]
            e(0xF940_0000 | UInt32(reg) << 10 | 19 << 5 | UInt32(rd))
        }
        func storeG(_ rs: Int, _ reg: Int) { // str x, [x19, reg*8]
            e(0xF900_0000 | UInt32(reg) << 10 | 19 << 5 | UInt32(rs))
        }
        func loadCtxX(_ rd: Int, _ offset: Int) {
            e(0xF940_0000 | UInt32(offset / 8) << 10 | 19 << 5
                | UInt32(rd))
        }
        func storeCtxX(_ rs: Int, _ offset: Int) {
            e(0xF900_0000 | UInt32(offset / 8) << 10 | 19 << 5
                | UInt32(rs))
        }
        func loadCtxW(_ rd: Int, _ offset: Int) {
            e(0xB940_0000 | UInt32(offset / 4) << 10 | 19 << 5
                | UInt32(rd))
        }
        func storeCtxW(_ rs: Int, _ offset: Int) {
            e(0xB900_0000 | UInt32(offset / 4) << 10 | 19 << 5
                | UInt32(rs))
        }

        /// ubfx rd, rn, #lsb, #width (UBFM: immr=lsb,
        /// imms=lsb+width-1).
        func ubfx(_ rd: Int, _ rn: Int, _ lsb: Int, _ width: Int) {
            e(0xD340_0000 | UInt32(lsb) << 16
                | UInt32(lsb + width - 1) << 10 | UInt32(rn) << 5
                | UInt32(rd))
        }

        /// cset rd, cond (csinc rd, xzr, xzr, invert(cond)).
        func cset(_ rd: Int, _ cond: Int) {
            e(0x9A9F_07E0 | UInt32(cond ^ 1) << 12 | UInt32(rd))
        }

        func cmpImmX(_ rn: Int, _ v: Int) { // subs xzr, rn, #v
            e(0xF100_0000 | UInt32(v) << 10 | UInt32(rn) << 5 | 31)
        }

        /// Write CR field from x8=LT, x9=GT, x10=EQ (each 0/1),
        /// SO copied from XER bit 31. Field bits LT8 GT4 EQ2 SO1.
        func setCR(field: Int) {
            movImm(16, 3); rr(0x9AC0_2000, 8, 8, 16)   // lslv
            movImm(16, 2); rr(0x9AC0_2000, 9, 9, 16)
            movImm(16, 1); rr(0x9AC0_2000, 10, 10, 16)
            rr(0xAA00_0000, 11, 8, 9)                  // orr
            rr(0xAA00_0000, 11, 11, 10)
            loadCtxW(12, Arm64Backend.xerOffset)
            ubfx(12, 12, 31, 1)                        // SO
            rr(0xAA00_0000, 11, 11, 12)
            let shift = 28 - field * 4
            if shift > 0 {
                movImm(16, UInt64(shift))
                rr(0x9AC0_2000, 11, 11, 16)
            }
            loadCtxW(13, Arm64Backend.crOffset)
            movImm(16, UInt64(~(UInt32(0xF) << UInt32(shift))))
            rr(0x8A00_0000, 13, 13, 16)                // and
            rr(0xAA00_0000, 13, 13, 11)
            storeCtxW(13, Arm64Backend.crOffset)
        }

        /// CR0 from (int32)rs vs 0, as Translator's cr0().
        func setCR0(_ rs: Int) {
            e(0x7100_0000 | UInt32(rs) << 5 | 31) // subs wzr, wrs, #0
            cset(8, 11)  // lt
            cset(9, 12)  // gt
            cset(10, 0)  // eq
            setCR(field: 0)
        }

        /// Store XER CA (bit 29) from x10 (0/1, cset cs result).
        func storeCA() {
            loadCtxW(11, Arm64Backend.xerOffset)
            movImm(16, UInt64(~(UInt32(1) << 29)))
            rr(0x8A00_0000, 11, 11, 16)
            movImm(16, 29)
            rr(0x9AC0_2000, 10, 10, 16)
            rr(0xAA00_0000, 11, 11, 10)
            storeCtxW(11, Arm64Backend.xerOffset)
        }

        /// ldr d<rd>, [x19, #(256 + reg*8)] (guest f[reg]).
        func loadF(_ rd: Int, _ reg: Int) {
            e(0xFD40_0000 | UInt32(32 + reg) << 10 | 19 << 5
                | UInt32(rd))
        }
        /// str d<rs>, [x19, #(256 + reg*8)].
        func storeF(_ rs: Int, _ reg: Int) {
            e(0xFD00_0000 | UInt32(32 + reg) << 10 | 19 << 5
                | UInt32(rs))
        }
        /// ldr q<rd>, [x19, #(512 + reg*16)] (guest vr[reg]).
        func loadV(_ rd: Int, _ reg: Int) {
            e(0x3DC0_0000 | UInt32(32 + reg) << 10 | 19 << 5
                | UInt32(rd))
        }
        /// str q<rs>, [x19, #(512 + reg*16)].
        func storeV(_ rs: Int, _ reg: Int) {
            e(0x3D80_0000 | UInt32(32 + reg) << 10 | 19 << 5
                | UInt32(rs))
        }

        /// Write CR field from x8=LT, x9=GT, x10=EQ, x11=UNORD
        /// (each 0/1), no SO copy (fcmp / dotted VMX compares).
        /// Field bits LT8 GT4 EQ2 UNORD1.
        func setCRNoSO(field: Int) {
            movImm(16, 3); rr(0x9AC0_2000, 8, 8, 16)   // lslv
            movImm(16, 2); rr(0x9AC0_2000, 9, 9, 16)
            movImm(16, 1); rr(0x9AC0_2000, 10, 10, 16)
            rr(0xAA00_0000, 12, 8, 9)                  // orr
            rr(0xAA00_0000, 12, 12, 10)
            rr(0xAA00_0000, 12, 12, 11)
            let shift = 28 - field * 4
            if shift > 0 {
                movImm(16, UInt64(shift))
                rr(0x9AC0_2000, 12, 12, 16)
            }
            loadCtxW(13, Arm64Backend.crOffset)
            movImm(16, UInt64(~(UInt32(0xF) << UInt32(shift))))
            rr(0x8A00_0000, 13, 13, 16)                // and
            rr(0xAA00_0000, 13, 13, 12)
            storeCtxW(13, Arm64Backend.crOffset)
        }

        /// CR1 = FPSCR top nibble (FP Rc record, as lift.py).
        func setCR1FromFPSCR() {
            loadCtxW(8, Arm64Backend.fpscrOffset)
            ubfx(8, 8, 28, 4)
            movImm(16, 24)
            rr(0x9AC0_2000, 8, 8, 16)                  // lslv
            loadCtxW(9, Arm64Backend.crOffset)
            movImm(16, UInt64(~(UInt32(0xF) << 24)))
            rr(0x8A00_0000, 9, 9, 16)
            rr(0xAA00_0000, 9, 9, 8)
            storeCtxW(9, Arm64Backend.crOffset)
        }

        /// CR0 from (int64)rs vs 0 (rld Rc record).
        func setCR0_64(_ rs: Int) {
            cmpImmX(rs, 0)
            cset(8, 11)  // lt
            cset(9, 12)  // gt
            cset(10, 0)  // eq
            setCR(field: 0)
        }

        func epilogue() {
            e(0xA941_53F3) // ldp x19, x20, [sp, #16]
            e(0xA8C2_7BFD) // ldp x29, x30, [sp], #32
            e(0xD65F_03C0) // ret
        }

        func setGuestLR(_ pc: UInt32) {
            movImm(8, UInt64(pc &+ 4))
            storeCtxX(8, Arm64Backend.lrOffset)
        }

        /// x0=ctx, x1=base, x2=target (.sub only, for the
        /// interior-entry dispatch), BL reloc (external call).
        func callReloc(_ target: RelocTarget) {
            rr(0xAA00_0000, 0, 31, 19) // mov x0, x19
            rr(0xAA00_0000, 1, 31, 20) // mov x1, x20
            if case .sub(let address) = target {
                movImm(2, UInt64(address))
            }
            relocs.append((words.count, target))
            e(0x9400_0000) // bl (relocated)
        }

        /// x0=ctx, x1=base, x2=target, restore frame, B reloc
        /// (tail call).
        func tailReloc(_ target: RelocTarget) {
            rr(0xAA00_0000, 0, 31, 19)
            rr(0xAA00_0000, 1, 31, 20)
            if case .sub(let address) = target {
                movImm(2, UInt64(address))
            }
            e(0xA941_53F3)
            e(0xA8C2_7BFD)
            relocs.append((words.count, target))
            e(0x1400_0000) // b (relocated)
        }

        /// _ppc_call_indirect(ctx, base, (uint32)ctx->[offset]).
        /// Target captured before guest LR is overwritten (lk).
        func helperCall(lk: Bool, pc: UInt32, offset: Int) {
            e(0xB940_0000 | UInt32(offset / 4) << 10 | 19 << 5 | 2)
            if lk { setGuestLR(pc) }
            callReloc(.helper)
        }

        /// _ppc_trap(ctx, base, pc, word): twi/tdi/tw/sc.
        func trapCall(pc: UInt32, word: UInt32) {
            rr(0xAA00_0000, 0, 31, 19) // mov x0, x19
            rr(0xAA00_0000, 1, 31, 20) // mov x1, x20
            movImm(2, UInt64(pc))
            movImm(3, UInt64(word))
            relocs.append((words.count, .trap))
            e(0x9400_0000) // bl (relocated)
        }

        // Labels / fixups (intra-function branches only; external
        // branches are relocations, never fixups).
        func newLabel() -> Int { defer { nextId += 1 }; return nextId }
        func place(_ id: Int) { idLabels[id] = words.count }
        func branchToPc(_ pc: UInt32) {
            fixups.append((words.count, .pc(pc), nil))
            e(0x1400_0000)
        }
        func branchToId(_ id: Int) {
            fixups.append((words.count, .id(id), nil))
            e(0x1400_0000)
        }
        func branchCondToId(_ cond: Int, _ id: Int) {
            fixups.append((words.count, .id(id), cond))
            e(0x5400_0000 | UInt32(cond))
        }
        func branchCondToPc(_ cond: Int, _ pc: UInt32) {
            fixups.append((words.count, .pc(pc), cond))
            e(0x5400_0000 | UInt32(cond))
        }

        /// Resolve fixups once the whole function is emitted.
        func finish() {
            for fix in fixups {
                let targetIndex: Int
                switch fix.target {
                case .pc(let pc): targetIndex = pcLabels[pc] ?? words.count
                case .id(let id): targetIndex = idLabels[id] ?? words.count
                }
                let delta = targetIndex - fix.index
                if let cond = fix.cond {
                    words[fix.index] = 0x5400_0000
                        | (UInt32(bitPattern: Int32(delta)) & 0x7_FFFF) << 5
                        | UInt32(cond)
                } else {
                    words[fix.index] = 0x1400_0000
                        | (UInt32(bitPattern: Int32(delta)) & 0x3FF_FFFF)
                }
            }
        }

        /// Evaluate PPC branch condition. BO bit16: ignore CR,
        /// bit8: expected CR value, bit4: don't decrement CTR,
        /// bit2: CTR==0 expected (else CTR!=0). CTR decrement is
        /// a side effect even when the branch is not taken.
        /// Returns true when unconditional; otherwise x12 = taken.
        func evalCond(bo: Int, bi: Int) -> Bool {
            let testCTR = bo & 4 == 0
            let testCR = bo & 16 == 0
            if !testCTR && !testCR { return true }
            if testCTR {
                loadCtxX(12, Arm64Backend.ctrOffset)
                e(0xD100_0000 | 1 << 10 | 12 << 5 | 12) // sub x12,#1
                storeCtxX(12, Arm64Backend.ctrOffset)
                cmpImmX(12, 0)
                cset(12, bo & 2 != 0 ? 0 : 1) // eq / ne
            }
            if testCR {
                loadCtxW(13, Arm64Backend.crOffset)
                ubfx(13, 13, 31 - bi, 1)
                cmpImmX(13, bo & 8 != 0 ? 1 : 0)
                cset(13, 0) // eq
            }
            if testCTR && testCR {
                rr(0x8A00_0000, 12, 12, 13) // and
            } else if testCR {
                rr(0xAA00_0000, 12, 31, 13) // mov x12, x13
            }
            return false
        }

        /// Emit action under PPC branch condition (skip if false).
        func withCond(bo: Int, bi: Int, _ action: () -> Void) {
            if evalCond(bo: bo, bi: bi) {
                action()
                return
            }
            cmpImmX(12, 0)
            let skip = newLabel()
            branchCondToId(0, skip) // b.eq skip
            action()
            place(skip)
        }
    }

    // MARK: - compiler state

    private final class Compiler {
        let data: Data
        let entrySet: Set<UInt32>
        // Global interior-wrapper assignment, parallel to the
        // functions array passed to init (see globalInterior).
        let interiorByFunction: [[UInt32]]
        var code = Data()
        var relocs: [Reloc] = []
        var defined: [(name: String, offset: Int)] = []
        var definedNames: Set<String> = []
        var supported = 0
        var unsupported = 0
        var padding = 0
        var byName: [String: Int] = [:]

        init(data: Data, functions: [Lifter.Function],
             extraEntries: [UInt32] = []) {
            self.data = data
            self.entrySet = Set(functions.map { $0.address })
            self.interiorByFunction = Self.globalInterior(
                data: data, functions: functions,
                entrySet: self.entrySet,
                extraEntries: extraEntries)
        }

        /// Two-pass global interior-wrapper assignment (mirror of
        /// x360/arm64.py `_global_interior_wrappers`).
        ///
        /// Pass 1 pre-scans ALL functions' direct branches
        /// (op18/op16) and collects the unique targets that
        /// become relocations under branchAction semantics: lk
        /// always relocates; non-lk is a local label only inside
        /// its own function range [address, end] when it is not
        /// a known entry, otherwise a tail relocation. Function
        /// starts are dropped (already defined, no wrapper).
        ///
        /// Pass 2 claims each remaining target that lies inside
        /// an emitted range [address, end] (target == end is the
        /// epilogue wrapper) for exactly one containing function,
        /// which gains the x2 dispatch entry + defined wrapper.
        /// Targets outside every range stay external (HLE thunks
        /// / unresolved stubs). Overlapping containers resolve
        /// deterministically: smallest range, then lowest
        /// address (then lowest index, for duplicate ranges).
        /// A container is only eligible when the target is
        /// instruction-aligned inside it ((target - address) % 4
        /// == 0), so the dispatch label always exists; branch
        /// targets and function starts are 4-aligned in practice.
        ///
        /// Cost O((functions + targets) log targets): ranges are
        /// visited smallest-first and each target is claimed once
        /// via a disjoint-set "next unclaimed" index per
        /// alignment class, so Deadpool scale (55k functions,
        /// ~430k branch sites) never does an O(n^2)
        /// containing-function search.
        private static func globalInterior(
            data: Data, functions: [Lifter.Function],
            entrySet: Set<UInt32>,
            extraEntries: [UInt32] = []
        ) -> [[UInt32]] {
            var assigned = [[UInt32]](
                repeating: [], count: functions.count)
            // Extra entries (gap discovery: data-pointer targets
            // and leaf entries inside cluster bodies) get wrappers
            // even when no direct branch reaches them.
            var candidates: Set<UInt32> = Set(
                extraEntries.filter { !entrySet.contains($0) })
            data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
                for fn in functions {
                    var j = 0
                    while j + 4 <= fn.size {
                        let pc = fn.address &+ UInt32(j)
                        let offset = fn.fileOffset + j
                        let word = UInt32(raw[offset]) << 24
                            | UInt32(raw[offset + 1]) << 16
                            | UInt32(raw[offset + 2]) << 8
                            | UInt32(raw[offset + 3])
                        let op = word >> 26
                        if op == 18 || op == 16 {
                            let lk = word & 1 != 0
                            let aa = (word >> 1) & 1 != 0
                            let masked = op == 18
                                ? word & 0x03FF_FFFC
                                : word & 0xFFFC
                            let bits: UInt32 = op == 18 ? 26 : 16
                            let shift = 32 - bits
                            let disp = Int32(
                                bitPattern: masked << shift)
                                >> Int32(shift)
                            let target = aa
                                ? UInt32(bitPattern: disp)
                                : pc &+ UInt32(bitPattern: disp)
                            let local = !lk
                                && UInt64(target)
                                    >= UInt64(fn.address)
                                && UInt64(target) <= fn.end
                                && !entrySet.contains(target)
                            if !local
                                && !entrySet.contains(target) {
                                candidates.insert(target)
                            }
                        }
                        j += 4
                    }
                }
            }
            if candidates.isEmpty || functions.isEmpty {
                return assigned
            }
            // Sorted candidates split by alignment class: a
            // function can only claim targets with
            // target % 4 == address % 4.
            var byClass: [[UInt32]] = [[], [], [], []]
            for target in candidates {
                byClass[Int(target & 3)].append(target)
            }
            for cls in 0..<4 { byClass[cls].sort() }
            // parent[cls][i] = next possibly-unclaimed index
            // >= i in that class (count is the sentinel).
            var parent: [[Int]] = byClass.map {
                Array(0...$0.count)
            }
            func find(_ cls: Int, _ start: Int) -> Int {
                var root = start
                while parent[cls][root] != root {
                    root = parent[cls][root]
                }
                var idx = start
                while parent[cls][idx] != root {
                    let next = parent[cls][idx]
                    parent[cls][idx] = root
                    idx = next
                }
                return root
            }
            // Smallest range first, then lowest address: the
            // first range to claim a target is its container.
            let order = functions.indices.sorted { a, b in
                if functions[a].size != functions[b].size {
                    return functions[a].size < functions[b].size
                }
                if functions[a].address != functions[b].address {
                    return functions[a].address
                        < functions[b].address
                }
                return a < b
            }
            for fnIndex in order {
                let fn = functions[fnIndex]
                let cls = Int(fn.address & 3)
                let targets = byClass[cls]
                if targets.isEmpty { continue }
                // Binary search: first candidate >= fn.address.
                var lo = 0
                var hi = targets.count
                while lo < hi {
                    let mid = (lo + hi) / 2
                    if targets[mid] < fn.address {
                        lo = mid + 1
                    } else {
                        hi = mid
                    }
                }
                var idx = find(cls, lo)
                while idx < targets.count
                    && UInt64(targets[idx]) <= fn.end {
                    assigned[fnIndex].append(targets[idx])
                    parent[cls][idx] = idx + 1 // claimed
                    idx = find(cls, idx)
                }
            }
            for i in assigned.indices { assigned[i].sort() }
            return assigned
        }

        func be32(_ offset: Int) -> UInt32 {
            UInt32(data[offset]) << 24 | UInt32(data[offset + 1]) << 16
                | UInt32(data[offset + 2]) << 8
                | UInt32(data[offset + 3])
        }

        func compileFunction(_ fn: Lifter.Function,
                             interior: [UInt32]) {
            // `interior` is this function's global wrapper
            // assignment (globalInterior): reloc targets inside
            // [fn.address, fn.end], not the start, possibly
            // branched to only from other functions. Each gets
            // an x2 dispatch entry after the prologue (below)
            // and a defined wrapper after the body. Target may
            // be fn.end itself (dispatch to the epilogue =
            // return); the start needs no wrapper (fallthrough).

            let em = Emitter()
            let baseOffset = code.count
            em.e(0xA9BE_7BFD) // stp x29, x30, [sp, #-32]!
            em.e(0x9100_03FD) // add x29, sp, #0
            em.e(0xA901_53F3) // stp x19, x20, [sp, #16]
            em.rr(0xAA00_0000, 19, 31, 0) // mov x19, x0 (ctx)
            em.rr(0xAA00_0000, 20, 31, 1) // mov x20, x1 (base)
            // Interior-entry jump table (beta-99): x2 may be ANY
            // aligned pc in [address, end] -- computed/runtime-
            // built function pointers (base+0x1c alternate
            // entries) are invisible to static candidate
            // discovery, so dispatch must not depend on the
            // pre-registered interior set. Out-of-range/unaligned
            // x2 falls through to the function start (stale-x2
            // safety). Table (after epilogue): one s32 host
            // offset per guest instruction, relative to the table
            // base; guest byte offset x8 indexes it directly.
            var adrIndex: Int? = nil
            if fn.size >= 4 {
                em.movImm(8, UInt64(fn.address))
                em.rr(0xCB00_0000, 8, 2, 8) // sub x8, x2, x8
                em.movImm(9, UInt64(fn.size))
                em.rr(0xEB00_0000, 31, 8, 9) // cmp x8, size
                let hiIndex = em.words.count
                em.e(0x5400_0008) // b.hi start (patched below)
                em.e(0xF240_051F) // tst x8, #3
                let neIndex = em.words.count
                em.e(0x5400_0001) // b.ne start (patched below)
                adrIndex = em.words.count
                em.e(0x1000_0009) // adr x9, table (patched below)
                em.e(0xB868_692A) // ldr w10, [x9, x8]
                em.e(0x8B2A_C12A) // add x10, x9, w10, sxtw
                em.e(0xD61F_0140) // br x10
                for (index, cond) in [(hiIndex, 8), (neIndex, 1)] {
                    let delta = em.words.count - index
                    em.words[index] = 0x5400_0000
                        | (UInt32(delta) & 0x7_FFFF) << 5
                        | UInt32(cond)
                }
            }

            var i = 0
            while i + 4 <= fn.size {
                let pc = fn.address &+ UInt32(i)
                let word = be32(fn.fileOffset + i)
                em.pcLabels[pc] = em.words.count
                switch decode(em, word: word, pc: pc, fn: fn) {
                case .ok:
                    supported += 1
                case .unsupported(let name):
                    unsupported += 1
                    byName[name, default: 0] += 1
                case .padding:
                    padding += 1
                }
                i += 4
            }
            // Branch to fn.end lands on the epilogue.
            em.pcLabels[UInt32(truncatingIfNeeded: fn.end)]
                = em.words.count
            em.epilogue() // fall off the end = return
            em.finish()
            if let adrIndex {
                let tableIndex = em.words.count
                let delta = (tableIndex - adrIndex) * 4
                em.words[adrIndex] = 0x1000_0000
                    | (UInt32(delta) & 3) << 29
                    | ((UInt32(delta) >> 2) & 0x7_FFFF) << 5 | 9
                var offset = 0
                while offset <= fn.size {
                    let pc = fn.address &+ UInt32(offset)
                    let label = em.pcLabels[pc] ?? tableIndex
                    em.e(UInt32(bitPattern: Int32(
                        (label - tableIndex) * 4)))
                    offset += 4
                }
            }

            var chunk = Data(count: em.words.count * 4)
            chunk.withUnsafeMutableBytes { dst in
                em.words.withUnsafeBytes { src in
                    dst.copyMemory(from: src)
                }
            }
            code.append(chunk)
            for reloc in em.relocs {
                relocs.append(Reloc(offset: baseOffset
                                        + reloc.index * 4,
                                    target: reloc.target))
            }
            let fnName = "_sub_"
                + String(format: "%08x", fn.address)
            if !definedNames.contains(fnName) {
                definedNames.insert(fnName)
                defined.append((fnName, baseOffset))
            }
            // Body range for the linker's dispatch end field, so
            // the runtime can route an exact-match miss inside
            // [address, end] here with x2 = target.
            let endName = "_subend_"
                + String(format: "%08x_%08x", fn.address,
                         UInt32(truncatingIfNeeded: fn.end))
            if !definedNames.contains(endName) {
                definedNames.insert(endName)
                defined.append((endName, baseOffset))
            }
            // Interior-entry wrappers: x2 = target, then B to
            // the containing function (its prologue dispatch
            // jumps to the interior pc). No code duplication.
            for target in interior {
                let name = "_sub_"
                    + String(format: "%08x", target)
                if definedNames.contains(name) { continue }
                definedNames.insert(name)
                let wrapper = Emitter()
                wrapper.movImm(2, UInt64(target))
                let branchIndex = wrapper.words.count
                wrapper.e(0x1400_0000) // b (relocated)
                let wrapperOffset = code.count
                var wrapperChunk = Data(
                    count: wrapper.words.count * 4)
                wrapperChunk.withUnsafeMutableBytes { dst in
                    wrapper.words.withUnsafeBytes { src in
                        dst.copyMemory(from: src)
                    }
                }
                code.append(wrapperChunk)
                relocs.append(Reloc(
                    offset: wrapperOffset + branchIndex * 4,
                    target: .sub(fn.address)))
                defined.append((name, wrapperOffset))
            }
        }

        // MARK: effective address / guest memory

        /// x14 = truncate32((ra==0 ? 0 : r[ra]) + disp)
        func eaDisp(_ em: Emitter, ra: Int, disp: Int32) {
            if ra == 0 {
                em.movImm(14, UInt64(bitPattern: Int64(disp)))
            } else {
                em.loadG(8, ra)
                em.addImm(14, 8, Int64(disp))
            }
            em.ubfx(14, 14, 0, 32)
        }

        /// x14 = truncate32((ra==0 ? 0 : r[ra]) + r[rb])
        func eaIndexed(_ em: Emitter, ra: Int, rb: Int) {
            if ra == 0 {
                em.movImm(8, 0)
            } else {
                em.loadG(8, ra)
            }
            em.loadG(9, rb)
            em.rr(0x8B00_0000, 14, 8, 9) // add
            em.ubfx(14, 14, 0, 32)
        }

        /// Big-endian guest load [x20 + x14] -> r[rt].
        /// reverse = byte-reversed (little-endian) access.
        func memLoad(_ em: Emitter, size: Int, sext: Bool,
                     reverse: Bool, rt: Int) {
            let base: UInt32 = size == 8 ? 0xF860_6800
                : size == 4 ? 0xB860_6800
                : size == 2 ? 0x7860_6800 : 0x3860_6800
            em.e(base | 14 << 16 | 20 << 5 | 15)
            if !reverse && size > 1 {
                let rev: UInt32 = size == 8 ? 0xDAC0_0C00
                    : size == 4 ? 0x5AC0_0800 : 0x5AC0_0400
                em.e(rev | 15 << 5 | 15) // rev / rev16
            }
            if sext {
                // lha/lhax sign-extend 16, lwa sign-extends 32.
                em.e((size == 2 ? 0x9340_3C00 : 0x9340_7C00)
                    | 15 << 5 | 15) // sxth / sxtw
            }
            em.storeG(15, rt)
        }

        /// Big-endian guest store r[rt] -> [x20 + x14].
        func memStore(_ em: Emitter, size: Int, reverse: Bool,
                      rt: Int) {
            em.loadG(15, rt)
            if !reverse && size > 1 {
                let rev: UInt32 = size == 8 ? 0xDAC0_0C00
                    : size == 4 ? 0x5AC0_0800 : 0x5AC0_0400
                em.e(rev | 15 << 5 | 15)
            }
            let base: UInt32 = size == 8 ? 0xF820_6800
                : size == 4 ? 0xB820_6800
                : size == 2 ? 0x7820_6800 : 0x3820_6800
            em.e(base | 14 << 16 | 20 << 5 | 15)
        }

        // MARK: branches

        /// Direct branch action (condition already handled).
        /// Intra-function: jump label (fn.end = epilogue).
        /// Call: guest LR + BL reloc to _sub_<target> — a
        /// non-entry target inside any emitted function resolves
        /// to its global wrapper (x2 dispatch, see
        /// globalInterior). External tail:
        /// frame restore + B reloc.
        func branchAction(_ em: Emitter, target: UInt32, lk: Bool,
                          pc: UInt32, fn: Lifter.Function,
                          name: String) -> Outcome {
            _ = name // kept for call-site symmetry / logging
            let inside = UInt64(target) >= UInt64(fn.address)
                && UInt64(target) <= fn.end
            if lk {
                em.setGuestLR(pc)
                em.callReloc(.sub(target))
            } else if inside && !entrySet.contains(target) {
                em.branchToPc(target)
            } else {
                em.tailReloc(.sub(target))
            }
            return .ok
        }

        // MARK: decode (integer core; rest unsupported + BRK)

        func sign(_ value: UInt32, _ bits: Int) -> Int32 {
            let shift = UInt32(32 - bits)
            return Int32(bitPattern: value << shift) >> Int32(shift)
        }

        func unsupported(_ em: Emitter, _ name: String) -> Outcome {
            em.e(0xD420_6C00) // brk #0x360: loud, never silent
            return .unsupported(name)
        }

        func decode(_ em: Emitter, word: UInt32, pc: UInt32,
                    fn: Lifter.Function) -> Outcome {
            let op = Int(word >> 26)
            let rt = Int((word >> 21) & 31)
            let ra = Int((word >> 16) & 31)
            let rb = Int((word >> 11) & 31)
            let si = sign(word & 0xFFFF, 16)
            let ui = word & 0xFFFF

            if word == 0 {
                return .padding // alignment padding, skipped
            }
            // XEX import thunk: record 0x01, second data word,
            // mtctr r11, bctr. The loader never patches r11 here,
            // so route the thunk address to HLE instead.
            let at = Int(pc &- fn.address)
            if word >> 24 == 1, at + 16 <= fn.size,
               be32(fn.fileOffset + at + 8) == 0x7D69_03A6,
               be32(fn.fileOffset + at + 12) == 0x4E80_0420 {
                em.movImm(2, UInt64(pc))
                em.tailReloc(.helper)
                return .ok
            }
            if op == 0 {
                // Nonzero op0 is data embedded in .pdata ranges
                // (jump tables / constants), counted with padding
                // like Translator; BRK if ever executed.
                em.dataTrap(pc: pc, word: word)
                return .padding
            }
            if word == 0x6000_0000 {
                em.e(0xD503_201F) // nop
                return .ok
            }

            switch op {
            case 14, 15: // addi / addis (ra==0 is li / lis)
                let imm = op == 14 ? Int64(si) : Int64(si) << 16
                if ra == 0 {
                    em.movImm(8, UInt64(bitPattern: imm))
                } else {
                    em.loadG(8, ra)
                    em.addImm(8, 8, imm)
                }
                em.storeG(8, rt)
                return .ok
            case 12, 13: // addic / addic. (XER CA; CR0 for 13)
                em.loadG(8, ra)
                em.movImm(9, UInt64(bitPattern: Int64(si)))
                em.rr(0xAB00_0000, 8, 8, 9) // adds
                em.cset(10, 2) // cs = carry out
                em.storeG(8, rt)
                em.storeCA()
                if op == 13 { em.setCR0(8) }
                return .ok
            case 8: // subfic: ~ra + si + 1, XER CA
                em.loadG(8, ra)
                em.rr(0xCA20_0000, 8, 31, 8) // eon x8, xzr, x8 = ~ra
                em.movImm(9, UInt64(bitPattern: Int64(si) + 1))
                em.rr(0xAB00_0000, 8, 8, 9) // adds
                em.cset(10, 2)
                em.storeG(8, rt)
                em.storeCA()
                return .ok
            case 7: // mulli
                em.loadG(8, ra)
                em.movImm(9, UInt64(bitPattern: Int64(si)))
                em.rr(0x9B00_7C00, 8, 8, 9) // mul
                em.storeG(8, rt)
                return .ok
            case 24, 25, 26, 27, 28, 29:
                // ori/oris/xori/xoris/andi./andis. (64-bit, imm
                // zero-extended; CR0 for andi./andis.)
                let imm = (op == 25 || op == 27 || op == 29)
                    ? ui << 16 : ui
                em.loadG(8, rt)
                em.movImm(9, UInt64(imm))
                let base: UInt32 = (op == 24 || op == 25)
                    ? 0xAA00_0000 // orr
                    : (op == 26 || op == 27)
                        ? 0xCA00_0000 // eor
                        : 0x8A00_0000 // and
                em.rr(base, 8, 8, 9)
                em.storeG(8, ra)
                if op == 28 || op == 29 { em.setCR0(8) }
                return .ok
            case 10, 11: // cmpli / cmpi
                let bf = Int((word >> 23) & 7)
                let is64 = (word >> 21) & 1 != 0
                em.loadG(8, ra)
                if op == 11 { // cmpi signed
                    if !is64 {
                        em.e(0x9340_7C00 | 8 << 5 | 8) // sxtw
                    }
                    em.movImm(9, UInt64(bitPattern: Int64(si)))
                    em.rr(0xEB00_0000, 31, 8, 9) // cmp
                    em.cset(8, 11); em.cset(9, 12); em.cset(10, 0)
                } else { // cmpli unsigned
                    if !is64 { em.ubfx(8, 8, 0, 32) }
                    em.movImm(9, UInt64(ui))
                    em.rr(0xEB00_0000, 31, 8, 9)
                    em.cset(8, 3); em.cset(9, 8); em.cset(10, 0)
                }
                em.setCR(field: bf)
                return .ok
            case 32...45: // D-form loads/stores
                return decodeLoadStore(em, op: op, rt: rt, ra: ra,
                                       si: si)
            case 58, 62: // DS-form ld/ldu/lwa/std/stdu
                return decodeDs(em, op: op, rt: rt, ra: ra,
                                word: word)
            case 18: // b / bl
                let li = sign(word & 0x03FF_FFFC, 26)
                let aa = (word >> 1) & 1 != 0
                let lk = word & 1 != 0
                let target = aa ? UInt32(bitPattern: li)
                    : pc &+ UInt32(bitPattern: li)
                return branchAction(em, target: target, lk: lk,
                                    pc: pc, fn: fn,
                                    name: lk ? "bl-intra" : "b")
            case 16: // bc / bcl
                let bo = rt
                let bi = ra
                let bd = sign(word & 0xFFFC, 16)
                let aa = (word >> 1) & 1 != 0
                let lk = word & 1 != 0
                let target = aa ? UInt32(bitPattern: bd)
                    : pc &+ UInt32(bitPattern: bd)
                var outcome = Outcome.ok
                em.withCond(bo: bo, bi: bi) {
                    outcome = self.branchAction(
                        em, target: target, lk: lk, pc: pc, fn: fn,
                        name: lk ? "bcl-intra" : "bc")
                }
                return outcome
            case 19: // bclr/blr/bcctr/bctr/bctrl, isync, CR ops
                let xo = Int((word >> 1) & 0x3FF)
                let bo = rt
                let bi = ra
                let lk = word & 1 != 0
                if xo == 150 { // isync: host barrier nop
                    em.e(0xD503_201F) // nop
                    return .ok
                }
                if xo == 0 { // mcrf cr<bf>, cr<bfa>
                    let bf = Int((word >> 23) & 7)
                    let bfa = Int((word >> 18) & 7)
                    em.loadCtxW(8, Arm64Backend.crOffset)
                    em.ubfx(9, 8, 28 - bfa * 4, 4)
                    if bf != 7 {
                        em.movImm(10, UInt64(28 - bf * 4))
                        em.rr(0x9AC0_2000, 9, 9, 10) // lslv
                    }
                    em.movImm(10, UInt64(~(UInt32(0xF)
                                           << UInt32(28 - bf * 4))))
                    em.rr(0x8A00_0000, 8, 8, 10) // and
                    em.rr(0xAA00_0000, 8, 8, 9) // orr
                    em.storeCtxW(8, Arm64Backend.crOffset)
                    return .ok
                }
                if [257, 129, 289, 225, 33, 449, 417, 193]
                    .contains(xo) {
                    // crand/crandc/creqv/crnand/crnor/cror/
                    // crorc/crxor bt, ba, bb (bt=rt, ba=ra,
                    // bb=rb; CR bit n is at position 31-n).
                    em.loadCtxW(8, Arm64Backend.crOffset)
                    em.ubfx(9, 8, 31 - ra, 1)
                    em.ubfx(10, 8, 31 - rb, 1)
                    switch xo {
                    case 257: em.rr(0x8A00_0000, 11, 9, 10)
                    case 129: em.rr(0x8A20_0000, 11, 9, 10) // bic
                    case 449: em.rr(0xAA00_0000, 11, 9, 10)
                    case 417: em.rr(0xAA20_0000, 11, 9, 10) // orn
                    case 193: em.rr(0xCA00_0000, 11, 9, 10)
                    case 289: // creqv = ~(a ^ b)
                        em.rr(0xCA00_0000, 11, 9, 10)
                        em.rr(0xCA20_0000, 11, 11, 31) // eon ~x
                    case 225: // crnand = ~(a & b)
                        em.rr(0x8A00_0000, 11, 9, 10)
                        em.rr(0xCA20_0000, 11, 11, 31)
                    default: // crnor = ~(a | b)
                        em.rr(0xAA00_0000, 11, 9, 10)
                        em.rr(0xCA20_0000, 11, 11, 31)
                    }
                    em.ubfx(11, 11, 0, 1)
                    if rt != 31 {
                        em.movImm(12, UInt64(31 - rt))
                        em.rr(0x9AC0_2000, 11, 11, 12) // lslv
                    }
                    em.movImm(12, UInt64(~(UInt32(1)
                                           << UInt32(31 - rt))))
                    em.rr(0x8A00_0000, 8, 8, 12) // and
                    em.rr(0xAA00_0000, 8, 8, 11) // orr
                    em.storeCtxW(8, Arm64Backend.crOffset)
                    return .ok
                }
                guard xo == 16 || xo == 528 else {
                    return unsupported(em, "op19-xo\(xo)")
                }
                if xo == 16 && !lk {
                    // bclr any BO (blr/beqlr/bnelr/...): return
                    // to host caller when condition holds. LR is
                    // an interior return address, NOT a dispatch
                    // target — helperCall(lr) fatals on the first
                    // taken conditional return.
                    em.withCond(bo: bo, bi: bi) { em.epilogue() }
                    return .ok
                }
                let offset = xo == 16
                    ? Arm64Backend.lrOffset : Arm64Backend.ctrOffset
                em.withCond(bo: bo, bi: bi) {
                    em.helperCall(lk: lk, pc: pc, offset: offset)
                    if !lk { em.epilogue() }
                }
                return .ok
            case 20, 21, 23: // rlwimi / rlwinm / rlwnm
                return decodeRlw(em, op: op, rt: rt, ra: ra, rb: rb,
                                 word: word)
            case 31:
                return decodeOp31(em, word: word, pc: pc, rt: rt,
                                  ra: ra, rb: rb)
            case 48...55: // FP loads/stores (D-form)
                return decodeFpLoadStore(em, op: op, rt: rt, ra: ra,
                                         si: si)
            case 59, 63: // FP A-form (single/double) + X-form
                return decodeFp(em, word: word, op: op, rt: rt,
                                ra: ra, rb: rb)
            case 4, 5, 6: // VMX AltiVec + VMX128
                return decodeVmx(em, word: word, pc: pc, op: op, rt: rt,
                                 ra: ra, rb: rb)
            case 30: // rldicl/rldicr/rldic/rldimi + rldcl/rldcr
                return decodeRld(em, word: word, pc: pc, rt: rt, ra: ra,
                                 rb: rb)
            case 17: // sc: trap helper, always
                em.trapCall(pc: pc, word: word)
                return .ok
            case 3, 2: // twi / tdi: trap helper if TO fires
                let to = rt
                if to == 0 {
                    em.e(0xD503_201F) // nop: never traps
                    return .ok
                }
                // TO: 16 signed <, 8 signed >, 4 eq (signed vs
                // si; twi lhs is int32, tdi int64), 2 unsigned
                // <, 1 unsigned > (full r[ra] vs zero-ext si).
                em.movImm(12, 0) // fired accumulator
                if to & 0x1C != 0 {
                    em.loadG(8, ra)
                    if op == 3 {
                        em.e(0x9340_7C00 | 8 << 5 | 8) // sxtw
                    }
                    em.movImm(9, UInt64(bitPattern: Int64(si)))
                    em.rr(0xEB00_0000, 31, 8, 9) // cmp
                    if to & 16 != 0 {
                        em.cset(10, 11) // lt
                        em.rr(0xAA00_0000, 12, 12, 10)
                    }
                    if to & 8 != 0 {
                        em.cset(10, 12) // gt
                        em.rr(0xAA00_0000, 12, 12, 10)
                    }
                    if to & 4 != 0 {
                        em.cset(10, 0) // eq
                        em.rr(0xAA00_0000, 12, 12, 10)
                    }
                }
                if to & 3 != 0 {
                    em.loadG(8, ra)
                    em.movImm(9, UInt64(ui))
                    em.rr(0xEB00_0000, 31, 8, 9) // cmp
                    if to & 2 != 0 {
                        em.cset(10, 3) // lo (unsigned <)
                        em.rr(0xAA00_0000, 12, 12, 10)
                    }
                    if to & 1 != 0 {
                        em.cset(10, 8) // hi (unsigned >)
                        em.rr(0xAA00_0000, 12, 12, 10)
                    }
                }
                em.cmpImmX(12, 0)
                let skip = em.newLabel()
                em.branchCondToId(0, skip) // b.eq not fired
                em.trapCall(pc: pc, word: word)
                em.place(skip)
                return .ok
            case 46, 47: // lmw / stmw r<rt>..r31, EA captured
                eaDisp(em, ra: ra, disp: si)
                em.rr(0xAA00_0000, 13, 31, 14) // mov x13, x14
                for reg in rt...31 {
                    em.addImm(14, 13, Int64((reg - rt) * 4))
                    em.ubfx(14, 14, 0, 32)
                    if op == 46 {
                        memLoad(em, size: 4, sext: false,
                                reverse: false, rt: reg)
                    } else {
                        memStore(em, size: 4, reverse: false,
                                 rt: reg)
                    }
                }
                return .ok
            default:
                return unsupported(em, Self.opName(op))
            }
        }

        static func opName(_ op: Int) -> String {
            switch op {
            case 2: return "tdi"
            case 3: return "twi"
            case 4, 5, 6: return "vmx128"
            case 17: return "sc"
            case 30: return "rld"
            case 46: return "lmw"
            case 47: return "stmw"
            case 48: return "lfs"
            case 49: return "lfsu"
            case 50: return "lfd"
            case 51: return "lfdu"
            case 52: return "stfs"
            case 53: return "stfsu"
            case 54: return "stfd"
            case 55: return "stfdu"
            case 56, 57, 59, 60, 61, 63: return "fpu"
            default: return "op\(op)"
            }
        }

        // op: (name, size, isLoad, update, signExtend)
        private static let loadStoreTable:
            [Int: (String, Int, Bool, Bool, Bool)] = [
                32: ("lwz", 4, true, false, false),
                33: ("lwzu", 4, true, true, false),
                34: ("lbz", 1, true, false, false),
                35: ("lbzu", 1, true, true, false),
                36: ("stw", 4, false, false, false),
                37: ("stwu", 4, false, true, false),
                38: ("stb", 1, false, false, false),
                39: ("stbu", 1, false, true, false),
                40: ("lhz", 2, true, false, false),
                41: ("lhzu", 2, true, true, false),
                42: ("lha", 2, true, false, true),
                43: ("lhau", 2, true, true, true),
                44: ("sth", 2, false, false, false),
                45: ("sthu", 2, false, true, false),
            ]

        func decodeLoadStore(_ em: Emitter, op: Int, rt: Int,
                             ra: Int, si: Int32) -> Outcome {
            guard let (name, size, isLoad, update, sext)
                = Self.loadStoreTable[op] else {
                return unsupported(em, "op\(op)")
            }
            if update && ra == 0 {
                return unsupported(em, name)
            }
            eaDisp(em, ra: ra, disp: si)
            if isLoad {
                memLoad(em, size: size, sext: sext,
                        reverse: false, rt: rt)
            } else {
                memStore(em, size: size, reverse: false, rt: rt)
            }
            if update { em.storeG(14, ra) } // EA wins over load
            return .ok
        }

        func decodeDs(_ em: Emitter, op: Int, rt: Int, ra: Int,
                      word: UInt32) -> Outcome {
            let xo = Int(word & 3)
            let disp = sign(word & 0xFFFC, 16)
            let names = ["58-0": "ld", "58-1": "ldu", "58-2": "lwa",
                         "62-0": "std", "62-1": "stdu"]
            guard let name = names["\(op)-\(xo)"] else {
                return unsupported(em, "ds-form")
            }
            let update = name == "ldu" || name == "stdu"
            if update && ra == 0 {
                return unsupported(em, name)
            }
            eaDisp(em, ra: ra, disp: disp)
            switch name {
            case "ld", "ldu":
                memLoad(em, size: 8, sext: false,
                        reverse: false, rt: rt)
            case "lwa":
                memLoad(em, size: 4, sext: true,
                        reverse: false, rt: rt)
            default: // std / stdu
                memStore(em, size: 8, reverse: false, rt: rt)
            }
            if update { em.storeG(14, ra) }
            return .ok
        }

        func rlwMask(_ mb: Int, _ me: Int) -> UInt32 {
            if mb <= me {
                return (0xFFFF_FFFF >> UInt32(mb))
                    & (0xFFFF_FFFF << UInt32(31 - me))
            }
            return (0xFFFF_FFFF >> UInt32(mb))
                | (0xFFFF_FFFF << UInt32(31 - me))
        }

        func decodeRlw(_ em: Emitter, op: Int, rt: Int, ra: Int,
                       rb: Int, word: UInt32) -> Outcome {
            let sh = rb
            let mb = Int((word >> 6) & 31)
            let me = Int((word >> 1) & 31)
            let rc = word & 1 != 0
            let mask = rlwMask(mb, me)
            em.loadG(8, rt)
            if op == 23 { // rlwnm: rotate by r[rb] & 31
                em.loadG(9, rb)
                em.ubfx(9, 9, 0, 5)
                em.rr(0xCB00_0000, 9, 31, 9) // sub x9, xzr, x9
                em.rr(0x9AC0_2C00, 8, 8, 9, w32: true) // rorv w
            } else if sh == 0 {
                em.ubfx(8, 8, 0, 32)
            } else { // rol sh = ror (32 - sh)
                em.movImm(9, UInt64(32 - sh))
                em.rr(0x9AC0_2C00, 8, 8, 9, w32: true)
            }
            em.movImm(9, UInt64(mask))
            em.rr(0x8A00_0000, 8, 8, 9) // and mask
            if op == 20 { // rlwimi: merge into r[ra]
                em.loadG(10, ra)
                em.movImm(9, UInt64(~mask))
                em.rr(0x8A00_0000, 10, 10, 9)
                em.rr(0xAA00_0000, 8, 8, 10) // orr
            }
            em.storeG(8, ra)
            if rc { em.setCR0(8) }
            return .ok
        }

        func decodeOp31(_ em: Emitter, word: UInt32, pc: UInt32,
                        rt: Int, ra: Int, rb: Int) -> Outcome {
            let xo = Int((word >> 1) & 0x3FF)
            let rc = word & 1 != 0
            func record(_ reg: Int) {
                if rc { em.setCR0(reg) }
            }

            switch xo {
            case 266, 40: // add / subf (OE forms unsupported)
                em.loadG(8, ra)
                em.loadG(9, rb)
                if xo == 266 {
                    em.rr(0x8B00_0000, 8, 8, 9) // add
                } else {
                    em.rr(0xCB00_0000, 8, 9, 8) // sub rb - ra
                }
                em.storeG(8, rt)
                record(8)
                return .ok
            case 28, 444, 316, 476, 124, 284, 412, 60:
                // and/or(mr)/xor/nand/nor/eqv/orc/andc
                em.loadG(8, rt)
                em.loadG(9, rb)
                switch xo {
                case 28: em.rr(0x8A00_0000, 8, 8, 9)  // and
                case 444: em.rr(0xAA00_0000, 8, 8, 9) // orr
                case 316: em.rr(0xCA00_0000, 8, 8, 9) // eor
                case 476: // nand
                    em.rr(0x8A00_0000, 8, 8, 9)
                    em.rr(0xCA20_0000, 8, 8, 31) // eon ~x
                case 124: // nor
                    em.rr(0xAA00_0000, 8, 8, 9)
                    em.rr(0xCA20_0000, 8, 8, 31)
                case 284: // eqv
                    em.rr(0xCA00_0000, 8, 8, 9)
                    em.rr(0xCA20_0000, 8, 8, 31)
                case 412: em.rr(0xAA20_0000, 8, 8, 9) // orn
                default: em.rr(0x8A20_0000, 8, 8, 9)  // bic
                }
                em.storeG(8, ra)
                record(8)
                return .ok
            case 104: // neg
                em.loadG(8, ra)
                em.rr(0xCB00_0000, 8, 31, 8) // sub xzr - ra
                em.storeG(8, rt)
                record(8)
                return .ok
            case 24, 536, 792: // slw / srw / sraw
                em.loadG(8, rt)
                em.loadG(9, rb)
                em.ubfx(9, 9, 0, 6) // count & 63
                em.cmpImmX(9, 32)
                let fallback = em.newLabel()
                let done = em.newLabel()
                em.branchCondToId(2, fallback) // b.cs count >= 32
                let base: UInt32 = xo == 24 ? 0x9AC0_2000 // lslv
                    : xo == 536 ? 0x9AC0_2400 // lsrv
                    : 0x9AC0_2800 // asrv
                em.rr(base, 8, 8, 9, w32: true)
                em.branchToId(done)
                em.place(fallback)
                if xo == 792 { // sign fill
                    em.movImm(16, 31)
                    em.rr(0x9AC0_2800, 8, 8, 16, w32: true)
                } else {
                    em.movImm(8, 0)
                }
                em.place(done)
                em.storeG(8, ra)
                record(8)
                return .ok
            case 824: // srawi (CA not modelled, as Translator)
                em.loadG(8, rt)
                em.movImm(9, UInt64(rb))
                em.rr(0x9AC0_2800, 8, 8, 9, w32: true) // asrv w
                em.storeG(8, ra)
                record(8)
                return .ok
            case 954, 922, 986: // extsb / extsh / extsw
                em.loadG(8, rt)
                let base: UInt32 = xo == 954 ? 0x9340_1C00
                    : xo == 922 ? 0x9340_3C00 : 0x9340_7C00
                em.e(base | 8 << 5 | 8) // sxtb / sxth / sxtw
                em.storeG(8, ra)
                record(8)
                return .ok
            case 235, 75, 11, 491, 459:
                // mullw / mulhw / mulhwu / divw / divwu
                em.loadG(8, ra)
                em.loadG(9, rb)
                switch xo {
                case 235:
                    em.rr(0x9B00_7C00, 8, 8, 9, w32: true) // mul w
                case 75: // mulhw: high word of 32x32->64
                    em.e(0x9340_7C00 | 8 << 5 | 8) // sxtw
                    em.e(0x9340_7C00 | 9 << 5 | 9)
                    em.rr(0x9B00_7C00, 8, 8, 9) // mul x
                    em.ubfx(8, 8, 32, 32)
                case 11: // mulhwu
                    em.ubfx(8, 8, 0, 32)
                    em.ubfx(9, 9, 0, 32)
                    em.rr(0x9B00_7C00, 8, 8, 9) // mul x
                    em.ubfx(8, 8, 32, 32)
                default: // divw / divwu: divisor 0 -> 0
                    em.e(0x7100_0000 | 9 << 5 | 31) // cmp w9, #0
                    let zero = em.newLabel()
                    let done = em.newLabel()
                    em.branchCondToId(0, zero) // b.eq
                    em.rr(xo == 491 ? 0x9AC0_0C00 : 0x9AC0_0800,
                          8, 8, 9, w32: true) // sdiv/udiv w
                    em.branchToId(done)
                    em.place(zero)
                    em.movImm(8, 0)
                    em.place(done)
                }
                em.storeG(8, rt)
                record(8)
                return .ok
            case 233, 489, 457, 73, 9:
                // mulld / divd / divdu / mulhd / mulhdu (non-OE)
                em.loadG(8, ra)
                em.loadG(9, rb)
                if xo == 233 {
                    em.rr(0x9B00_7C00, 8, 8, 9) // mul
                } else if xo == 73 {
                    em.rr(0x9B40_7C00, 8, 8, 9) // smulh
                } else if xo == 9 {
                    em.rr(0x9BC0_7C00, 8, 8, 9) // umulh
                } else {
                    em.cmpImmX(9, 0)
                    let zero = em.newLabel()
                    let done = em.newLabel()
                    em.branchCondToId(0, zero)
                    em.rr(xo == 489 ? 0x9AC0_0C00 : 0x9AC0_0800,
                          8, 8, 9) // sdiv / udiv
                    em.branchToId(done)
                    em.place(zero)
                    em.movImm(8, 0)
                    em.place(done)
                }
                em.storeG(8, rt)
                record(8)
                return .ok
            case 23, 151, 87, 215, 279, 407, 343,
                 534, 790, 662, 918,
                 55, 119, 183, 247, 311, 439, 375,
                 21, 53, 149, 181, 341, 532, 660:
                // indexed lwzx/stwx/lbzx/stbx/lhzx/sthx/lhax,
                // update lwzux/lbzux/stwux/stbux/lhzux/sthux/
                // lhaux, 64-bit ldx/ldux/stdx/stdux/lwax,
                // byte-reversed lwbrx/lhbrx/stwbrx/sthbrx/
                // ldbrx/stdbrx
                let update = [55, 119, 183, 247, 311, 439, 375,
                              53, 181].contains(xo)
                if update && ra == 0 {
                    return unsupported(em, Self.op31Name(xo))
                }
                let size = [21, 53, 149, 181, 532, 660].contains(xo)
                    ? 8
                    : [23, 151, 534, 662, 55, 183, 341].contains(xo)
                        ? 4
                        : [87, 215, 119, 247].contains(xo) ? 1 : 2
                let isLoad = [23, 87, 279, 343, 534, 790, 55, 119,
                              311, 375, 21, 53, 341, 532].contains(xo)
                let reverse = [534, 790, 662, 918, 532, 660]
                    .contains(xo)
                eaIndexed(em, ra: ra, rb: rb)
                if isLoad {
                    memLoad(em, size: size,
                            sext: xo == 343 || xo == 375
                                || xo == 341,
                            reverse: reverse, rt: rt)
                } else {
                    memStore(em, size: size, reverse: reverse,
                             rt: rt)
                }
                if update { em.storeG(14, ra) } // EA wins over load
                return .ok
            case 339, 467: // mfspr/mtspr: xer/lr/ctr/vrsave only
                let spr = (rb << 5) | ra
                guard spr == 1 || spr == 8 || spr == 9
                    || spr == 256 else {
                    return unsupported(
                        em, xo == 339 ? "mfspr" : "mtspr")
                }
                if spr == 256 { // VRSAVE: no hardware effect
                    if xo == 339 {
                        em.movImm(8, 0)
                        em.storeG(8, rt)
                    } else {
                        em.e(0xD503_201F) // nop
                    }
                    return .ok
                }
                if spr == 1 { // XER (32-bit)
                    if xo == 339 {
                        em.loadCtxW(8, Arm64Backend.xerOffset)
                        em.storeG(8, rt)
                    } else {
                        em.loadG(8, rt)
                        em.storeCtxW(8, Arm64Backend.xerOffset)
                    }
                    return .ok
                }
                let offset = spr == 8
                    ? Arm64Backend.lrOffset : Arm64Backend.ctrOffset
                if xo == 339 {
                    em.loadCtxX(8, offset)
                    em.storeG(8, rt)
                } else {
                    em.loadG(8, rt)
                    em.storeCtxX(8, offset)
                }
                return .ok
            case 0, 32: // cmp / cmpl (bf in rt>>2, L in rt&1)
                let bf = rt >> 2
                let is64 = rt & 1 != 0
                em.loadG(8, ra)
                em.loadG(9, rb)
                if xo == 0 {
                    if !is64 {
                        em.e(0x9340_7C00 | 8 << 5 | 8) // sxtw
                        em.e(0x9340_7C00 | 9 << 5 | 9)
                    }
                    em.rr(0xEB00_0000, 31, 8, 9)
                    em.cset(8, 11); em.cset(9, 12); em.cset(10, 0)
                } else {
                    if !is64 {
                        em.ubfx(8, 8, 0, 32)
                        em.ubfx(9, 9, 0, 32)
                    }
                    em.rr(0xEB00_0000, 31, 8, 9)
                    em.cset(8, 3); em.cset(9, 8); em.cset(10, 0)
                }
                em.setCR(field: bf)
                return .ok
            case 26: // cntlzw
                em.loadG(8, rt)
                em.e(0x5AC0_1000 | 8 << 5 | 8) // clz w8, w8
                em.storeG(8, ra)
                record(8)
                return .ok
            case 19: // mfcr
                em.loadCtxW(8, Arm64Backend.crOffset)
                em.storeG(8, rt)
                return .ok
            case 10, 138, 8, 136, 202, 200, 234, 232:
                // addc/adde/subfc/subfe/addze/subfze/addme/
                // subfme (non-OE only; OE forms named in
                // op31Name). CA preset into the carry flag, then
                // adcs/sbcs; CA out via storeCA, Rc CR0 low32.
                em.loadG(8, ra)
                if xo == 10 || xo == 138 || xo == 8 || xo == 136 {
                    em.loadG(9, rb)
                } else if xo == 234 || xo == 232 {
                    em.movImm(9, UInt64.max) // -1
                }
                if xo == 10 {
                    em.cmpImmX(31, 1) // C = 0
                } else if xo == 8 {
                    em.cmpImmX(31, 0) // C = 1
                } else {
                    em.loadCtxW(11, Arm64Backend.xerOffset)
                    em.ubfx(11, 11, 29, 1) // CA
                    em.cmpImmX(11, 1) // C = CA
                }
                switch xo {
                case 10, 138: // adcs ra, rb
                    em.rr(0xBA00_0000, 8, 8, 9)
                case 8, 136: // sbcs rb, ra
                    em.rr(0xFA00_0000, 8, 9, 8)
                case 202: // adcs ra, xzr
                    em.rr(0xBA00_0000, 8, 8, 31)
                case 200: // sbcs xzr, ra
                    em.rr(0xFA00_0000, 8, 31, 8)
                case 234: // adcs ra, -1
                    em.rr(0xBA00_0000, 8, 8, 9)
                default: // subfme: sbcs -1, ra
                    em.rr(0xFA00_0000, 8, 9, 8)
                }
                em.cset(10, 2) // cs = carry out
                em.storeG(8, rt)
                em.storeCA()
                record(8)
                return .ok
            case 27, 539, 794: // sld / srd / srad
                em.loadG(8, rt)
                em.loadG(9, rb)
                em.ubfx(9, 9, 0, 7) // count & 127
                em.cmpImmX(9, 64)
                let fallback = em.newLabel()
                let done = em.newLabel()
                em.branchCondToId(2, fallback) // b.cs count >= 64
                em.ubfx(9, 9, 0, 6)
                let base: UInt32 = xo == 27 ? 0x9AC0_2000 // lslv
                    : xo == 539 ? 0x9AC0_2400 // lsrv
                    : 0x9AC0_2800 // asrv
                em.rr(base, 8, 8, 9)
                em.branchToId(done)
                em.place(fallback)
                if xo == 794 { // sign fill: asr by 63
                    em.movImm(16, 63)
                    em.rr(0x9AC0_2800, 8, 8, 16)
                } else {
                    em.movImm(8, 0)
                }
                em.place(done)
                em.storeG(8, ra)
                record(8)
                return .ok
            case 826, 827: // sradi (XS-form: 9-bit XO 413 in
                // bits 2-10, sh bit5 in bit1, Rc in bit0, so
                // xo is 826 for sh < 32 and 827 for sh >= 32;
                // both real, sh extraction below handles both)
                let sh = rb | (Int(word & 2) << 4)
                em.loadG(8, rt)
                em.movImm(9, UInt64(sh))
                em.rr(0x9AC0_2800, 8, 8, 9) // asrv
                em.storeG(8, ra)
                record(8)
                return .ok
            case 58: // cntlzd
                em.loadG(8, rt)
                em.e(0xDAC0_1000 | 8 << 5 | 8) // clz x8, x8
                em.storeG(8, ra)
                record(8)
                return .ok
            case 598, 854, 86, 54, 278, 246, 982, 470:
                // sync/eieio/dcbf/dcbst/dcbt/dcbtst/icbi/dcbi:
                // host-coherent nops
                em.e(0xD503_201F) // nop
                return .ok
            case 1014: // dcbz: Xenon line is 128B, zero EA & ~127
                eaIndexed(em, ra: ra, rb: rb)
                em.movImm(16, UInt64(bitPattern: Int64(-128)))
                em.rr(0x8A00_0000, 14, 14, 16) // and
                em.rr(0x8B00_0000, 8, 20, 14) // add x8, x20, x14
                for off in stride(from: 0, through: 120, by: 8) {
                    em.e(0xF900_0000 | UInt32(off / 8) << 10
                        | 8 << 5 | 31) // str xzr, [x8, #off]
                }
                return .ok
            case 144: // mtcrf: CR fields selected by FXM mask
                let fxm = Int((word >> 12) & 0xFF)
                var mask: UInt32 = 0
                for i in 0..<8 where fxm & (1 << (7 - i)) != 0 {
                    mask |= UInt32(0xF) << UInt32(28 - i * 4)
                }
                em.loadG(8, rt)
                em.movImm(9, UInt64(mask))
                em.rr(0x8A00_0000, 8, 8, 9) // and
                em.loadCtxW(10, Arm64Backend.crOffset)
                em.movImm(9, UInt64(~mask))
                em.rr(0x8A00_0000, 10, 10, 9)
                em.rr(0xAA00_0000, 10, 10, 8) // orr
                em.storeCtxW(10, Arm64Backend.crOffset)
                return .ok
            case 535, 567, 599, 631, 663, 695, 727, 759, 983:
                // lfsx/lfsux/lfdx/lfdux/stfsx/stfsux/stfdx/
                // stfdux/stfiwx
                let update = [567, 631, 695, 759].contains(xo)
                if update && ra == 0 {
                    return unsupported(em, Self.op31Name(xo))
                }
                eaIndexed(em, ra: ra, rb: rb)
                let kind = xo == 535 || xo == 567 ? "lfs"
                    : xo == 599 || xo == 631 ? "lfd"
                    : xo == 663 || xo == 695 ? "stfs"
                    : xo == 983 ? "stfiwx" : "stfd"
                fpMem(em, kind: kind, frt: rt)
                if update { em.storeG(14, ra) }
                return .ok
            case 103, 231, 359, 487, 6, 38, 71, 199,
                 519, 551, 647, 679:
                // Standard VMX lvx/stvx/lvxl/stvxl/lvsl/lvsr/
                // lvewx/stvewx/lvlx/lvrx/stvlx/stvrx: same
                // semantics as the 128 forms, 5-bit dest.
                let name128 = [103: "lvx128", 231: "stvx128",
                               359: "lvxl128", 487: "stvxl128",
                               6: "lvsl128", 38: "lvsr128",
                               71: "lvewx128", 199: "stvewx128",
                               519: "lvlx128", 551: "lvrx128",
                               647: "stvlx128", 679: "stvrx128"][xo]!
                return vecLoadStore128(em, name: name128,
                                       vd: rt, ra: ra, rb: rb)
            case 7, 39, 135, 167:
                // lvebx/lvehx/stvebx/stvehx: element lane from
                // EA bits, addr EA & ~(size-1), big-endian.
                let size = xo == 7 || xo == 135 ? 1 : 2
                let isLoad = xo == 7 || xo == 39
                eaIndexed(em, ra: ra, rb: rb) // x14 = EA
                em.movImm(16, UInt64(bitPattern:
                                        Int64(-size)))
                em.rr(0x8A00_0000, 13, 14, 16) // EA & ~(size-1)
                em.loadV(0, rt)
                if isLoad {
                    let base: UInt32 = size == 1
                        ? 0x3860_6800 : 0x7860_6800
                    em.e(base | 13 << 16 | 20 << 5 | 8)
                    if size == 2 {
                        em.e(0x5AC0_0400 | 8 << 5 | 8)
                        // rev16 w8
                    }
                }
                if size == 1 {
                    em.ubfx(9, 14, 0, 4) // lane 0-15
                } else {
                    em.ubfx(9, 14, 1, 3) // lane 0-7
                }
                let lanes = 16 / size
                let done = em.newLabel()
                var cases: [Int] = []
                for lane in 0..<lanes {
                    let label = em.newLabel()
                    cases.append(label)
                    em.cmpImmX(9, lane)
                    em.branchCondToId(0, label) // b.eq
                }
                em.branchToId(done)
                for lane in 0..<lanes {
                    em.place(cases[lane])
                    let imm5 = size == 1 ? lane * 2 + 1
                        : lane * 4 + 2
                    if isLoad {
                        em.e(0x4E00_1C00 | UInt32(imm5) << 16
                            | 8 << 5 | 0) // ins v0.lane, w8
                    } else {
                        em.e(0x0E00_3C00 | UInt32(imm5) << 16
                            | 0 << 5 | 8) // umov w8, v0.lane
                    }
                    em.branchToId(done)
                }
                em.place(done)
                if isLoad {
                    em.storeV(0, rt)
                } else {
                    if size == 2 {
                        em.e(0x5AC0_0400 | 8 << 5 | 8)
                    }
                    let base: UInt32 = size == 1
                        ? 0x3820_6800 : 0x7820_6800
                    em.e(base | 13 << 16 | 20 << 5 | 8)
                }
                return .ok
            case 83, 146, 114, 178, 242, 210:
                // mfmsr/mtmsr/mfsr/mtsr/mfsrin/mtsrin: segment
                // + MSR state in context (Translator). SR index
                // is ra>>1, or top nibble of r[rb] for *srin.
                if rc {
                    return unsupported(em, Self.op31Name(xo))
                }
                switch xo {
                case 83: // mfmsr
                    em.loadCtxX(8, Arm64Backend.msrOffset)
                    em.storeG(8, rt)
                case 146: // mtmsr
                    em.loadG(8, rt)
                    em.storeCtxX(8, Arm64Backend.msrOffset)
                case 114: // mfsr
                    em.loadCtxW(8, Arm64Backend.srOffset
                                + (ra >> 1) * 4)
                    em.storeG(8, rt)
                case 178: // mtsr
                    em.loadG(8, rt)
                    em.storeCtxW(8, Arm64Backend.srOffset
                                 + (ra >> 1) * 4)
                case 242: // mfsrin
                    em.loadG(8, rb)
                    em.ubfx(8, 8, 28, 4) // index
                    em.addImm(9, 19,
                              Int64(Arm64Backend.srOffset))
                    em.e(0xB860_7800 | 8 << 16 | 9 << 5 | 8)
                    // ldr w8, [x9, x8, lsl #2]
                    em.storeG(8, rt)
                default: // mtsrin
                    em.loadG(8, rb)
                    em.ubfx(8, 8, 28, 4) // index
                    em.addImm(9, 19,
                              Int64(Arm64Backend.srOffset))
                    em.loadG(10, rt)
                    em.e(0xB820_7800 | 8 << 16 | 9 << 5 | 10)
                    // str w10, [x9, x8, lsl #2]
                }
                return .ok
            case 20, 84, 52, 116:
                // lwarx/ldarx/lbarx/lharx: load + reservation
                // (single-thread, Translator). memLoad leaves
                // the zero-extended value in x15.
                let size = xo == 20 ? 4 : xo == 84 ? 8
                    : xo == 52 ? 1 : 2
                eaIndexed(em, ra: ra, rb: rb)
                memLoad(em, size: size, sext: false,
                        reverse: false, rt: rt)
                em.storeCtxW(14, Arm64Backend.resAddrOffset)
                em.storeCtxX(15, Arm64Backend.resValOffset)
                em.movImm(8, 1)
                em.storeCtxW(8, Arm64Backend.resValidOffset)
                return .ok
            case 150, 214, 228, 364:
                // stwcx./stdcx./stbcx./sthcx.: store only if
                // the reservation matches EA; always clear it;
                // CR0 = SO | (ok ? EQ : 0). Rc is architectural
                // here (the dot), not a guard.
                let size = xo == 150 ? 4 : xo == 214 ? 8
                    : xo == 228 ? 1 : 2
                eaIndexed(em, ra: ra, rb: rb)
                em.loadCtxW(8, Arm64Backend.resValidOffset)
                em.cmpImmX(8, 0)
                em.cset(10, 1) // ne = reservation valid
                em.loadCtxW(8, Arm64Backend.resAddrOffset)
                em.rr(0xEB00_0000, 31, 8, 14) // cmp x8, x14
                em.cset(9, 0) // eq = address matches
                em.rr(0x8A00_0000, 10, 10, 9) // and: ok in x10
                em.cmpImmX(10, 0)
                let skip = em.newLabel()
                em.branchCondToId(0, skip) // b.eq no store
                memStore(em, size: size, reverse: false, rt: rt)
                em.place(skip)
                em.movImm(8, 0)
                em.storeCtxW(8, Arm64Backend.resValidOffset)
                em.movImm(8, 0) // LT
                em.movImm(9, 0) // GT; EQ = ok in x10
                em.setCR(field: 0)
                return .ok
            case 4: // tw: trap helper, always (Translator)
                em.trapCall(pc: pc, word: word)
                return .ok
            case 371: // mftb: host virtual counter
                if rc {
                    return unsupported(em, Self.op31Name(xo))
                }
                em.e(0xD53B_E040 | 8) // mrs x8, cntvct_el0
                em.storeG(8, rt)
                return .ok
            case 597, 725: // lswi / stswi (lswx/stswx stay loud)
                if rc {
                    return unsupported(em, Self.op31Name(xo))
                }
                let count = rb == 0 ? 32 : rb
                eaDisp(em, ra: ra, disp: 0) // ra==0 means EA 0
                em.rr(0xAA00_0000, 13, 31, 14) // mov x13, x14
                for i in 0..<count {
                    let reg = (rt + i / 4) & 31
                    let shift = 24 - 8 * (i % 4)
                    if xo == 597 { // lswi
                        if i % 4 == 0 {
                            em.movImm(8, 0)
                            em.storeG(8, reg)
                        }
                        em.addImm(14, 13, Int64(i))
                        em.ubfx(14, 14, 0, 32)
                        em.e(0x3860_6800 | 14 << 16 | 20 << 5 | 8)
                        // ldrb w8, [x20, x14]
                        if shift != 0 {
                            em.movImm(9, UInt64(shift))
                            em.rr(0x9AC0_2000, 8, 8, 9) // lslv
                        }
                        em.loadG(9, reg)
                        em.rr(0xAA00_0000, 8, 9, 8) // orr
                        em.storeG(8, reg)
                    } else { // stswi
                        em.loadG(8, reg)
                        em.ubfx(8, 8, shift, 8)
                        em.addImm(14, 13, Int64(i))
                        em.ubfx(14, 14, 0, 32)
                        em.e(0x3820_6800 | 14 << 16 | 20 << 5 | 8)
                        // strb w8, [x20, x14]
                    }
                }
                return .ok
            default:
                return unsupported(em, Self.op31Name(xo))
            }
        }

        // MARK: scalar FPU

        /// FP memory access at guest EA in x14 ([x20 + x14]),
        /// big-endian. kind: lfs/lfd/stfs/stfd/stfiwx.
        func fpMem(_ em: Emitter, kind: String, frt: Int) {
            switch kind {
            case "lfs":
                em.e(0xB860_6800 | 14 << 16 | 20 << 5 | 15)
                em.e(0x5AC0_0800 | 15 << 5 | 15) // rev w15
                em.e(0x1E27_0000 | 15 << 5 | 0) // fmov s0, w15
                em.e(0x1E22_C000 | 0 << 5 | 0) // fcvt d0, s0
                em.storeF(0, frt)
            case "lfd":
                em.e(0xF860_6800 | 14 << 16 | 20 << 5 | 15)
                em.e(0xDAC0_0C00 | 15 << 5 | 15) // rev x15
                em.e(0x9E67_0000 | 15 << 5 | 0) // fmov d0, x15
                em.storeF(0, frt)
            case "stfs":
                em.loadF(0, frt)
                em.e(0x1E62_4000 | 0 << 5 | 0) // fcvt s0, d0
                em.e(0x1E26_0000 | 0 << 5 | 15) // fmov w15, s0
                em.e(0x5AC0_0800 | 15 << 5 | 15) // rev w15
                em.e(0xB820_6800 | 14 << 16 | 20 << 5 | 15)
            case "stfiwx":
                em.loadF(0, frt)
                em.e(0x9E66_0000 | 0 << 5 | 15) // fmov x15, d0
                em.ubfx(15, 15, 0, 32) // low 32 bits
                em.e(0x5AC0_0800 | 15 << 5 | 15) // rev w15
                em.e(0xB820_6800 | 14 << 16 | 20 << 5 | 15)
            default: // stfd
                em.loadF(0, frt)
                em.e(0x9E66_0000 | 0 << 5 | 15) // fmov x15, d0
                em.e(0xDAC0_0C00 | 15 << 5 | 15) // rev x15
                em.e(0xF820_6800 | 14 << 16 | 20 << 5 | 15)
            }
        }

        func decodeFpLoadStore(_ em: Emitter, op: Int, rt: Int,
                               ra: Int, si: Int32) -> Outcome {
            let names = [48: "lfs", 49: "lfsu", 50: "lfd",
                         51: "lfdu", 52: "stfs", 53: "stfsu",
                         54: "stfd", 55: "stfdu"]
            guard let name = names[op] else {
                return unsupported(em, "fpu")
            }
            let update = op == 49 || op == 51 || op == 53
                || op == 55
            if update && ra == 0 {
                return unsupported(em, name)
            }
            eaDisp(em, ra: ra, disp: si)
            let kind = op == 48 || op == 49 ? "lfs"
                : op == 50 || op == 51 ? "lfd"
                : op == 52 || op == 53 ? "stfs" : "stfd"
            fpMem(em, kind: kind, frt: rt)
            if update { em.storeG(14, ra) }
            return .ok
        }

        /// Scalar FPU A-form (op59 single / op63 double) and
        /// op63 X-form, mirroring lift.py _decode_fp: single
        /// operands/results round through S registers, Rc copies
        /// FPSCR top nibble to CR1 only (FPSCR arithmetic bits
        /// not modelled), fre/frsqrte are exact 1/b, 1/sqrt(b).
        func decodeFp(_ em: Emitter, word: UInt32, op: Int,
                      rt: Int, ra: Int, rb: Int) -> Outcome {
            let rc = word & 1 != 0
            let frc = Int((word >> 6) & 31)
            let xoA = Int((word >> 1) & 31)
            let xoX = Int((word >> 1) & 0x3FF)
            func record() {
                if rc { em.setCR1FromFPSCR() }
            }
            // X-form first for op63: fneg xo40 has xoA 20, which
            // collides with fsub A-form.
            if op == 63 {
                switch xoX {
                case 0, 32: // fcmpu / fcmpo (no Rc, no SO)
                    let bf = Int((word >> 23) & 7)
                    em.loadF(1, ra)
                    em.loadF(2, rb)
                    em.e(0x1E60_2000 | 2 << 16 | 1 << 5)
                    em.cset(8, 4) // mi = LT (lt is true on NaN)
                    em.cset(9, 12) // gt
                    em.cset(10, 0) // eq
                    em.cset(11, 6) // vs = unordered
                    em.setCRNoSO(field: bf)
                    return .ok
                case 12: // frsp
                    em.loadF(1, rb)
                    em.e(0x1E62_4000 | 1 << 5 | 1) // fcvt s1, d1
                    em.e(0x1E22_C000 | 1 << 5 | 0) // fcvt d0, s1
                    em.storeF(0, rt)
                    record()
                    return .ok
                case 14, 15, 814, 815:
                    // fctiw/fctiwz/fctid/fctidz: result is the
                    // integer bit pattern in the F register.
                    em.loadF(1, rb)
                    if xoX == 14 || xoX == 814 {
                        em.e(0x1E64_4000 | 1 << 5 | 1) // frintn
                    }
                    if xoX == 14 || xoX == 15 {
                        em.e(0x1E78_0000 | 1 << 5 | 8)
                        em.e(0x9340_7C00 | 8 << 5 | 8) // sxtw
                    } else {
                        em.e(0x9E78_0000 | 1 << 5 | 8)
                    }
                    em.e(0x9E67_0000 | 8 << 5 | 0) // fmov d0, x8
                    em.storeF(0, rt)
                    record()
                    return .ok
                case 846: // fcfid
                    em.loadF(1, rb)
                    em.e(0x9E66_0000 | 1 << 5 | 8) // fmov x8, d1
                    em.e(0x9E62_0000 | 8 << 5 | 0) // scvtf d0, x8
                    em.storeF(0, rt)
                    record()
                    return .ok
                case 72, 40, 264, 136:
                    // fmr / fneg / fabs / fnabs
                    em.loadF(1, rb)
                    let base: UInt32 = xoX == 72 ? 0x1E60_4000
                        : xoX == 40 ? 0x1E61_4000 : 0x1E60_C000
                    em.e(base | 1 << 5 | 0)
                    if xoX == 136 { // fnabs = -fabs
                        em.e(0x1E61_4000 | 0 << 5 | 0)
                    }
                    em.storeF(0, rt)
                    record()
                    return .ok
                case 583: // mffs
                    em.loadCtxW(8, Arm64Backend.fpscrOffset)
                    em.e(0x9E67_0000 | 8 << 5 | 0)
                    em.storeF(0, rt)
                    record()
                    return .ok
                case 38, 70: // mtfsb1 / mtfsb0
                    let bit = UInt32(1) << UInt32(31 - rt)
                    em.loadCtxW(8, Arm64Backend.fpscrOffset)
                    em.movImm(9, UInt64(bit))
                    if xoX == 38 {
                        em.rr(0xAA00_0000, 8, 8, 9) // orr
                    } else {
                        em.rr(0x8A20_0000, 8, 8, 9) // bic
                    }
                    em.storeCtxW(8, Arm64Backend.fpscrOffset)
                    record()
                    return .ok
                case 134: // mtfsfi
                    let bf = Int((word >> 23) & 7)
                    let imm = Int((word >> 12) & 15)
                    let shift = 28 - bf * 4
                    em.loadCtxW(8, Arm64Backend.fpscrOffset)
                    em.movImm(9, UInt64(~(UInt32(0xF)
                                          << UInt32(shift))))
                    em.rr(0x8A00_0000, 8, 8, 9)
                    em.movImm(9, UInt64(UInt32(imm)
                                        << UInt32(shift)))
                    em.rr(0xAA00_0000, 8, 8, 9)
                    em.storeCtxW(8, Arm64Backend.fpscrOffset)
                    record()
                    return .ok
                case 711: // mtfsf: FPSCR fields selected by FM
                    let fm = ra
                    var mask: UInt32 = 0
                    for i in 0..<8 where fm & (1 << (7 - i)) != 0 {
                        mask |= UInt32(0xF) << UInt32(28 - i * 4)
                    }
                    em.loadF(1, rb)
                    em.e(0x9E66_0000 | 1 << 5 | 8)
                    // fmov x8, d1 (low 32 = FPSCR source)
                    em.movImm(9, UInt64(mask))
                    em.rr(0x8A00_0000, 8, 8, 9) // and
                    em.loadCtxW(10, Arm64Backend.fpscrOffset)
                    em.movImm(9, UInt64(~mask))
                    em.rr(0x8A00_0000, 10, 10, 9)
                    em.rr(0xAA00_0000, 10, 10, 8) // orr
                    em.storeCtxW(10, Arm64Backend.fpscrOffset)
                    record()
                    return .ok
                case 64: // mcrfs: FPSCR field -> CR field
                    let bf = Int((word >> 23) & 7)
                    let bfa = Int((word >> 18) & 7)
                    em.loadCtxW(8, Arm64Backend.fpscrOffset)
                    em.ubfx(9, 8, 28 - bfa * 4, 4)
                    if bf != 7 {
                        em.movImm(10, UInt64(28 - bf * 4))
                        em.rr(0x9AC0_2000, 9, 9, 10) // lslv
                    }
                    em.loadCtxW(10, Arm64Backend.crOffset)
                    em.movImm(11, UInt64(~(UInt32(0xF)
                                           << UInt32(28 - bf * 4))))
                    em.rr(0x8A00_0000, 10, 10, 11) // and
                    em.rr(0xAA00_0000, 10, 10, 9) // orr
                    em.storeCtxW(10, Arm64Backend.crOffset)
                    record()
                    return .ok
                default:
                    break // fall through to A-form
                }
            }
            let aForm = [18: "fdiv", 20: "fsub", 21: "fadd",
                         22: "fsqrt", 23: "fsel", 24: "fre",
                         25: "fmul", 26: "frsqrte", 28: "fmsub",
                         29: "fmadd", 30: "fnmsub", 31: "fnmadd"]
            guard let base = aForm[xoA] else {
                return unsupported(em, "fpu")
            }
            let single = op == 59
            // v1 = fra, v2 = frb, v3 = frc (converted to S for
            // single, except fsel's fra which compares as
            // double exactly as lift.py does).
            func loadOperand(_ dest: Int, _ guest: Int,
                             convert: Bool) {
                em.loadF(dest, guest)
                if single && convert {
                    em.e(0x1E62_4000 | UInt32(dest) << 5
                        | UInt32(dest)) // fcvt s, d
                }
            }
            switch base {
            case "fadd", "fsub", "fdiv":
                loadOperand(1, ra, convert: true)
                loadOperand(2, rb, convert: true)
                let b: UInt32 = single
                    ? (base == "fadd" ? 0x1E20_2800
                       : base == "fsub" ? 0x1E20_3800
                       : 0x1E20_1800)
                    : (base == "fadd" ? 0x1E60_2800
                       : base == "fsub" ? 0x1E60_3800
                       : 0x1E60_1800)
                em.rr(b, 0, 1, 2)
            case "fmul":
                loadOperand(1, ra, convert: true)
                loadOperand(3, frc, convert: true)
                em.rr(single ? 0x1E20_0800 : 0x1E60_0800, 0, 1, 3)
            case "fmadd", "fmsub", "fnmadd", "fnmsub":
                // PPC fmadd a*c+b, fmsub a*c-b, fnmadd
                // -(a*c+b), fnmsub b-a*c. ARM fused forms:
                // fmadd/fnmadd match by name; PPC fmsub is ARM
                // fnmsub and PPC fnmsub is ARM fmsub (clang
                // verified). rn=a, rm=c, ra=b.
                loadOperand(1, ra, convert: true)
                loadOperand(2, rb, convert: true)
                loadOperand(3, frc, convert: true)
                let b: UInt32
                if single {
                    b = base == "fmadd" ? 0x1F00_0000
                        : base == "fmsub" ? 0x1F20_8000
                        : base == "fnmadd" ? 0x1F20_0000
                        : 0x1F00_8000
                } else {
                    b = base == "fmadd" ? 0x1F40_0000
                        : base == "fmsub" ? 0x1F60_8000
                        : base == "fnmadd" ? 0x1F60_0000
                        : 0x1F40_8000
                }
                em.e(b | 3 << 16 | 2 << 10 | 1 << 5 | 0)
            case "fsel": // fra >= 0 ? frc : frb, NaN -> frb
                loadOperand(1, ra, convert: false)
                loadOperand(2, rb, convert: true)
                loadOperand(3, frc, convert: true)
                em.e(0x1E60_2008 | 1 << 5) // fcmp d1, #0.0
                em.e((single ? 0x1E20_0C00 : 0x1E60_0C00)
                    | 10 << 12 | 2 << 16 | 3 << 5 | 0)
                // fcsel 0, frc, frb, ge
            case "fsqrt":
                loadOperand(2, rb, convert: true)
                em.e((single ? 0x1E21_C000 : 0x1E61_C000)
                    | 2 << 5 | 0)
            case "fre": // exact 1/b
                loadOperand(2, rb, convert: true)
                em.e((single ? 0x1E2E_1000 : 0x1E6E_1000) | 4)
                em.rr(single ? 0x1E20_1800 : 0x1E60_1800, 0, 4, 2)
            default: // frsqrte: exact 1/sqrt(b)
                loadOperand(2, rb, convert: true)
                em.e((single ? 0x1E21_C000 : 0x1E61_C000)
                    | 2 << 5 | 2) // fsqrt b, b
                em.e((single ? 0x1E2E_1000 : 0x1E6E_1000) | 4)
                em.rr(single ? 0x1E20_1800 : 0x1E60_1800, 0, 4, 2)
            }
            if single {
                em.e(0x1E22_C000 | 0 << 5 | 0) // fcvt d0, s0
            }
            em.storeF(0, rt)
            record()
            return .ok
        }

        // MARK: rld (op30)

        func decodeRld(_ em: Emitter, word: UInt32, pc: UInt32, rt: Int,
                       ra: Int, rb: Int) -> Outcome {
            let rc = word & 1 != 0
            let xoMd = Int((word >> 3) & 7)
            let xoMds = Int((word >> 2) & 0xF)
            var mask: UInt64 = 0
            var merge = false
            var shiftImm: Int? = nil
            if xoMd <= 3 && xoMds != 8 && xoMds != 9 {
                let sh = rb | (Int((word >> 1) & 1) << 5)
                let mb = Int((word >> 6) & 31)
                    | (Int((word >> 2) & 1) << 5)
                shiftImm = sh
                switch xoMd {
                case 0: // rldicl
                    mask = mb == 0 ? ~0
                        : (UInt64(1) << UInt64(64 - mb)) - 1
                case 1: // rldicr
                    mask = mb >= 63 ? ~0
                        : ((UInt64(1) << UInt64(mb + 1)) - 1)
                            << UInt64(63 - mb)
                default: // rldic / rldimi
                    let me = 63 - sh
                    mask = me < mb ? 0
                        : me - mb + 1 >= 64 ? ~0
                        : ((UInt64(1) << UInt64(me - mb + 1)) - 1)
                            << UInt64(63 - me)
                    merge = xoMd == 3
                }
            } else if xoMds == 8 || xoMds == 9 {
                let mb = Int((word >> 6) & 31)
                    | (Int((word >> 1) & 1) << 5)
                mask = xoMds == 8
                    ? (mb == 0 ? ~0
                       : (UInt64(1) << UInt64(64 - mb)) - 1)
                    : (mb >= 63 ? ~0
                       : ((UInt64(1) << UInt64(mb + 1)) - 1)
                           << UInt64(63 - mb))
            } else {
                // Invalid rld form (xoMd/xoMds combo hardware
                // does not define): embedded data word,
                // padding-counted, BRK if executed
                // (Translator; Deadpool rld:10).
                em.dataTrap(pc: pc, word: word)
                return .padding
            }
            em.loadG(8, rt)
            if let sh = shiftImm {
                if sh != 0 {
                    em.movImm(9, UInt64(64 - sh))
                    em.rr(0x9AC0_2C00, 8, 8, 9) // rorv = rol sh
                }
            } else { // rldcl/rldcr: rotate by r[rb] & 63
                em.loadG(9, rb)
                em.ubfx(9, 9, 0, 6)
                em.rr(0xCB00_0000, 9, 31, 9) // sub x9, xzr, x9
                em.rr(0x9AC0_2C00, 8, 8, 9) // rorv
            }
            em.movImm(9, mask)
            em.rr(0x8A00_0000, 8, 8, 9) // and mask
            if merge { // rldimi
                em.loadG(10, ra)
                em.movImm(9, ~mask)
                em.rr(0x8A00_0000, 10, 10, 9)
                em.rr(0xAA00_0000, 8, 8, 10) // orr
            }
            em.storeG(8, ra)
            if rc { em.setCR0_64(8) } // 64-bit signed, not low32
            return .ok
        }

        // MARK: VMX helpers
        // NEON scratch: v0 result, v1/v2/v3 operands, v4/v5
        // temporaries. Binary bases are field-zeroed
        // (base | rm<<16 | rn<<5 | rd), unary bases take
        // rn<<5 | rd; all clang-verified encodings.

        /// VMX FP flushes denormals: set FPCR FZ (bit24),
        /// saving the old FPCR in x16 (restore with fzEnd).
        /// Nothing between begin/end may clobber x16.
        func fzBegin(_ em: Emitter) {
            em.e(0xD53B_4400 | 16) // mrs x16, fpcr
            em.movImm(17, 0x100_0000)
            em.rr(0xAA00_0000, 17, 16, 17) // orr
            em.e(0xD51B_4400 | 17) // msr fpcr, x17
        }
        func fzEnd(_ em: Emitter) {
            em.e(0xD51B_4400 | 16) // msr fpcr, x16
        }

        func vecBin(_ em: Emitter, base: UInt32, vd: Int,
                    va: Int, vb: Int, fz: Bool) {
            em.loadV(1, va)
            em.loadV(2, vb)
            if fz { fzBegin(em) }
            em.rr(base, 0, 1, 2)
            if fz { fzEnd(em) }
            em.storeV(0, vd)
        }

        func vecUnary(_ em: Emitter, base: UInt32, vd: Int,
                      vb: Int, fz: Bool) {
            em.loadV(1, vb)
            if fz { fzBegin(em) }
            em.e(base | 1 << 5 | 0)
            if fz { fzEnd(em) }
            em.storeV(0, vd)
        }


        /// dup v<dest>.2d, x8 with x8 = bits (float64/int64
        /// pattern), for vecExpLog constants.
        func vecConstD(_ em: Emitter, dest: Int, bits: UInt64) {
            em.movImm(8, bits)
            em.e(0x4E08_0C00 | 8 << 5 | UInt32(dest)) // dup.2d
        }

        /// dup v<dest>.4s, w8 with w8 = bits (float32 pattern).
        func vecConstS(_ em: Emitter, dest: Int, bits: UInt32) {
            em.movImm(8, UInt64(bits))
            dupW(em, dest: dest, wreg: 8, bits: 32)
        }

        /// Float64 Horner: sum coeffs[i] * x^i, FMLA, p/tmp
        /// alternate as accumulator; returns accumulator reg.
        /// Mirrors arm64.py _vec_horner_d exactly.
        func vecHornerD(_ em: Emitter, coeffs: [UInt64],
                        x: Int, p: Int, tmp: Int) -> Int {
            vecConstD(em, dest: p, bits: coeffs[coeffs.count - 1])
            var cur = p
            var nxt = tmp
            for coeff in coeffs.dropLast().reversed() {
                vecConstD(em, dest: nxt, bits: coeff)
                em.rr(0x4E60_CC00, nxt, x, cur) // fmla.2d
                let swap = cur
                cur = nxt
                nxt = swap
            }
            return cur
        }

        /// vexptefp/vlogefp (+128). NEON has no exp2/log2, so
        /// each lane widens to float64 (fcvtl/2), evaluates a
        /// polynomial there, and narrows back (fcvtn/2):
        /// exp2 via k = rint(clamp(x, -150, 128)), r = x - k,
        /// 2^k * sum (ln2^i / i!) r^i (i = 0..9, scaling adds
        /// k << 52 to the exponent bits); log2 via exponent
        /// extraction (denormal inputs widen to normal doubles
        /// and stay finite -- Translator flushes only the
        /// result), m in [sqrt(1/2), sqrt(2)), s = (m-1)/(m+1),
        /// e + s * sum ((2/ln2)/(2i+1)) s^(2i) (i = 0..7).
        /// Truncation < 7e-12 relative (exp) / < 2e-14 abs
        /// (log): correctly rounded to float except rare
        /// double-rounding boundaries, <= 1 ulp vs exp2f/log2f
        /// (model verified in tests/test_arm64.py). Specials
        /// mirror PPC_FLUSHF(exp2f/log2f(x)): NaN -> quiet NaN
        /// (payload | 0x400000), exp2(+inf/overflow) = +inf,
        /// exp2(-inf) = +0, log2(+-0) = -inf, log2(x < 0 incl.
        /// -inf) = qNaN 0x7FC00000, log2(+inf) = +inf. Result
        /// denormal flush is explicit bit masking (exponent
        /// field 0 -> sign only), not FPCR.FZ, so denormal
        /// inputs are not flushed. v1 = input (preserved for
        /// selects), v2/v3 = float64 halves, v0 = result.
        /// Instruction-for-instruction mirror of arm64.py
        /// _vec_exp_log; coefficient bit patterns identical.
        func vecExpLog(_ em: Emitter, isExp: Bool, vd: Int,
                       vb: Int) {
            let expCoeffs: [UInt64] = [
                0x3FF0_0000_0000_0000, 0x3FE6_2E42_FEFA_39EF,
                0x3FCE_BFBD_FF82_C58F, 0x3FAC_6B08_D704_A0C0,
                0x3F83_B2AB_6FBA_4E77, 0x3F55_D87F_E78A_6731,
                0x3F24_3091_2F86_C787, 0x3EEF_FCBF_C588_B0C7,
                0x3EB6_2C02_23A5_C824, 0x3E7B_5253_D395_E7C4,
            ]
            let logCoeffs: [UInt64] = [
                0x4007_1547_652B_82FE, 0x3FEE_C709_DC3A_03FD,
                0x3FE2_776C_50EF_9BFE, 0x3FDA_6176_2A7A_DED9,
                0x3FD4_84B1_3D7C_02A9, 0x3FD0_C9A8_4994_022D,
                0x3FCC_68F5_68D3_1760, 0x3FC8_9F3B_1694_CFFE,
            ]
            em.loadV(1, vb)
            for half in 0..<2 {
                let d = 2 + half
                let cvtBase: UInt32 = half == 0
                    ? 0x0E61_7800 : 0x4E61_7800 // fcvtl / fcvtl2
                em.e(cvtBase | 1 << 5 | UInt32(d))
                if isExp {
                    vecConstD(em, dest: 7,
                              bits: 0x4060_0000_0000_0000) // 128
                    em.rr(0x4EE0_F400, d, d, 7) // fmin.2d
                    vecConstD(em, dest: 7,
                              bits: 0xC062_C000_0000_0000) // -150
                    em.rr(0x4E60_F400, d, d, 7) // fmax.2d
                    em.e(0x4E61_8800 | UInt32(d) << 5 | 4)
                    // frintn v4.2d, d.2d (k)
                    em.rr(0x4EE0_D400, 5, d, 4) // fsub r = x - k
                    let p = vecHornerD(em, coeffs: expCoeffs,
                                       x: 5, p: 6, tmp: 7)
                    em.e(0x4EE1_B800 | 4 << 5 | 4) // fcvtzs.2d k
                    em.e(0x4F00_5400 | UInt32(64 + 52) << 16
                         | 4 << 5 | 4) // shl v4.2d, v4.2d, #52
                    em.rr(0x4EE0_8400, d, p, 4) // add.2d scale
                } else {
                    em.e(0x6F00_0400 | UInt32(128 - 52) << 16
                         | UInt32(d) << 5 | 4)
                    // ushr v4.2d, d.2d, #52 (exponent field)
                    vecConstD(em, dest: 7, bits: 0x7FF)
                    em.rr(0x4E20_1C00, 4, 4, 7) // and.16b
                    vecConstD(em, dest: 7, bits: 1023)
                    em.rr(0x6EE0_8400, 4, 4, 7) // sub.2d
                    em.e(0x4E61_D800 | 4 << 5 | 4) // scvtf.2d e
                    vecConstD(em, dest: 7,
                              bits: 0x000F_FFFF_FFFF_FFFF)
                    em.rr(0x4E20_1C00, d, d, 7) // and mantissa
                    vecConstD(em, dest: 7,
                              bits: 0x3FF0_0000_0000_0000) // 1.0
                    em.rr(0x4EA0_1C00, d, d, 7) // orr m in [1,2)
                    vecConstD(em, dest: 7,
                              bits: 0x3FF6_A09E_667F_3BCD) // sqrt2
                    em.rr(0x6EE0_E400, 6, d, 7) // fcmgt m > sqrt2
                    vecConstD(em, dest: 7,
                              bits: 0x3FE0_0000_0000_0000) // 0.5
                    em.rr(0x6E60_DC00, 5, d, 7) // fmul m / 2
                    em.rr(0x4EA0_1C00, 7, 6, 6) // orr mask copy
                    em.rr(0x6E60_1C00, 7, 5, d) // bsl m select
                    em.rr(0x4EA0_1C00, d, 7, 7) // orr mov m
                    vecConstD(em, dest: 7,
                              bits: 0x3FF0_0000_0000_0000) // 1.0
                    em.rr(0x4E60_D400, 5, 4, 7) // fadd e + 1
                    em.rr(0x6E60_1C00, 6, 5, 4) // bsl e select
                    em.rr(0x4EA0_1C00, 4, 6, 6) // orr mov e
                    vecConstD(em, dest: 7,
                              bits: 0x3FF0_0000_0000_0000) // 1.0
                    em.rr(0x4EE0_D400, d, d, 7) // fsub f = m - 1
                    vecConstD(em, dest: 7,
                              bits: 0x4000_0000_0000_0000) // 2.0
                    em.rr(0x4E60_D400, 6, d, 7) // fadd 2 + f
                    em.rr(0x6E60_FC00, 5, d, 6) // fdiv s
                    em.rr(0x6E60_DC00, 6, 5, 5) // fmul s^2
                    let q = vecHornerD(em, coeffs: logCoeffs,
                                       x: 6, p: d, tmp: 7)
                    em.rr(0x4E60_CC00, 4, 5, q) // fmla e += s*q
                    em.rr(0x4EA0_1C00, d, 4, 4) // orr mov result
                }
            }
            em.e(0x0E61_6800 | 2 << 5 | 0) // fcvtn v0.2s, v2.2d
            em.e(0x4E61_6800 | 3 << 5 | 0) // fcvtn2 v0.4s, v3.2d
            if !isExp {
                em.e(0x4F00_E400 | 2) // movi v2.16b, #0
                em.rr(0x4E20_E400, 3, 1, 2) // fcmeq x == 0
                vecConstS(em, dest: 4, bits: 0xFF80_0000) // -inf
                em.rr(0x6E60_1C00, 3, 4, 0) // bsl log2(+-0)
                em.rr(0x4EA0_1C00, 0, 3, 3) // orr mov
                em.rr(0x6EA0_E400, 3, 2, 1) // fcmgt 0 > x
                vecConstS(em, dest: 4, bits: 0x7FC0_0000) // qNaN
                em.rr(0x6E60_1C00, 3, 4, 0) // bsl log2(x < 0)
                em.rr(0x4EA0_1C00, 0, 3, 3) // orr mov
                vecConstS(em, dest: 3, bits: 0x7F80_0000) // +inf
                em.rr(0x6EA0_8C00, 3, 1, 3) // cmeq x == +inf
                vecConstS(em, dest: 4, bits: 0x7F80_0000) // +inf
                em.rr(0x6E60_1C00, 3, 4, 0) // bsl log2(+inf)
                em.rr(0x4EA0_1C00, 0, 3, 3) // orr mov
            }
            em.rr(0x4E20_E400, 3, 1, 1) // fcmeq x == x
            em.e(0x6E20_5800 | 3 << 5 | 3) // mvn NaN mask
            vecConstS(em, dest: 4, bits: 0x0040_0000) // quiet
            em.rr(0x4EA0_1C00, 4, 1, 4) // orr qNaN payload
            em.rr(0x6E60_1C00, 3, 4, 0) // bsl NaN select
            em.rr(0x4EA0_1C00, 0, 3, 3) // orr mov
            // PPC_FLUSHF result: exponent 0 -> sign bit only.
            em.e(0x6F20_0400 | UInt32(32 - 23) << 16 | 0 << 5 | 3)
            // ushr v3.4s, v0.4s, #23
            vecConstS(em, dest: 4, bits: 0xFF)
            em.rr(0x4E20_1C00, 3, 3, 4) // and exponent field
            em.e(0x4EA0_9800 | 3 << 5 | 3) // cmeq v3.4s, #0
            vecConstS(em, dest: 4, bits: 0x8000_0000) // sign
            em.rr(0x4E20_1C00, 4, 0, 4) // and sign bit
            em.rr(0x6E60_1C00, 3, 4, 0) // bsl flush select
            em.rr(0x4EA0_1C00, 0, 3, 3) // orr mov
            em.storeV(0, vd)
        }

        /// CR6 all-ones (8) / all-zero (2) from mask in v0,
        /// no SO (dotted VMX compares).
        func cr6FromMask(_ em: Emitter) {
            em.e(0x4E00_3C00 | 8 << 16 | 0 << 5 | 8)
            // umov x8, v0.d[0]
            em.e(0x4E00_3C00 | 24 << 16 | 0 << 5 | 9)
            // umov x9, v0.d[1]
            em.rr(0xAA00_0000, 10, 8, 9) // orr: none if 0
            em.rr(0x8A00_0000, 11, 8, 9) // and: all if ~0
            em.cmpImmX(10, 0)
            em.cset(10, 0) // eq = none
            em.movImm(12, UInt64.max)
            em.rr(0xEB00_0000, 31, 11, 12) // cmp
            em.cset(8, 0) // eq = all
            em.movImm(9, 0)
            em.movImm(11, 0)
            em.setCRNoSO(field: 6)
        }

        func vecCmp(_ em: Emitter, base: UInt32, vd: Int,
                    va: Int, vb: Int, dotted: Bool) {
            vecBin(em, base: base, vd: vd, va: va, vb: vb,
                   fz: false) // compares are raw, no FZ
            if dotted { cr6FromMask(em) }
        }

        /// dup v<dest>.<size>, w<wreg> (size = lane bits).
        func dupW(_ em: Emitter, dest: Int, wreg: Int,
                  bits: Int) {
            let imm5 = bits == 8 ? 1 : bits == 16 ? 2 : 4
            em.e(0x4E00_0C00 | UInt32(imm5) << 16
                | UInt32(wreg) << 5 | UInt32(dest))
        }

        /// Sized NEON three-same base. baseB is the
        /// 8-bit-lane base WITHOUT bit21 (the three-same
        /// marker, e.g. add.16b 0x4E208400 = baseB
        /// 0x4E008400 | 0x200000); bits 23-22 are the lane
        /// size (8b=0, 16b=1, 32b=2), so OR in bit21 plus
        /// size<<22: 8:|0x200000, 16:|0x600000,
        /// 32:|0xA00000. Callers must pass baseB with
        /// bits 23-21 clear (clang-verified vs arm64.py).
        func sizedBase(_ baseB: UInt32, bits: Int) -> UInt32 {
            bits == 16 ? baseB | 0x0060_0000
                : bits == 32 ? baseB | 0x00A0_0000
                : baseB | 0x0020_0000
        }

        /// Saturating/max/min/avg vector op. Saturating
        /// add/sub sets VSCR SAT (bit31) when FPSR QC (bit27)
        /// reports saturation.
        func vecSat(_ em: Emitter, base: UInt32, vd: Int,
                    va: Int, vb: Int, saturating: Bool) {
            em.loadV(1, va)
            em.loadV(2, vb)
            if saturating {
                em.e(0xD53B_4420 | 8) // mrs x8, fpsr
                em.movImm(9, UInt64(~(UInt32(1) << 27)))
                em.rr(0x8A00_0000, 8, 8, 9) // clear QC
                em.e(0xD51B_4420 | 8) // msr fpsr, x8
            }
            em.rr(base, 0, 1, 2)
            em.storeV(0, vd)
            if saturating {
                em.e(0xD53B_4420 | 8) // mrs x8, fpsr
                em.ubfx(8, 8, 27, 1) // QC
                em.cmpImmX(8, 0)
                let skip = em.newLabel()
                em.branchCondToId(0, skip) // b.eq no saturation
                em.loadCtxW(9, Arm64Backend.vscrOffset)
                em.movImm(10, UInt64(UInt32(1) << 31))
                em.rr(0xAA00_0000, 9, 9, 10) // orr SAT
                em.storeCtxW(9, Arm64Backend.vscrOffset)
                em.place(skip)
            }
        }

        /// Pack va into the low half, vb into the high half
        /// (narrowing; low/high are xtn-family unary bases).
        func vecPack(_ em: Emitter, low: UInt32, high: UInt32,
                     vd: Int, va: Int, vb: Int) {
            em.loadV(1, va)
            em.loadV(2, vb)
            em.e(low | 1 << 5 | 0)
            em.e(high | 2 << 5 | 0)
            em.storeV(0, vd)
        }

        /// Pack by PPC name (vpkuhum/vpkshss/... + 128 forms):
        /// half->byte when the name has sh/uh, else word->half;
        /// modulo for *um, else saturate signed/unsigned.
        func vecPackNamed(_ em: Emitter, name: String, vd: Int,
                          va: Int, vb: Int) {
            let half = name.contains("sh") || name.contains("uh")
            let signedSrc = Array(name)[3] == "s"
            let unsignedDst = Array(name)[5] == "u"
            let modulo = name.hasSuffix("um")
                || name.hasSuffix("um128")
            var low: UInt32 = 0
            var high: UInt32 = 0
            if modulo { // xtn
                low = half ? 0x0E21_2800 : 0x0E61_2800
                high = half ? 0x4E21_2800 : 0x4E61_2800
            } else if unsignedDst && signedSrc { // sqxtun
                low = half ? 0x2E21_2800 : 0x2E61_2800
                high = half ? 0x6E21_2800 : 0x6E61_2800
            } else if unsignedDst { // uqxtn
                low = half ? 0x2E21_4800 : 0x2E61_4800
                high = half ? 0x6E21_4800 : 0x6E61_4800
            } else { // sqxtn
                low = half ? 0x0E21_4800 : 0x0E61_4800
                high = half ? 0x4E21_4800 : 0x4E61_4800
            }
            vecPack(em, low: low, high: high, vd: vd, va: va,
                    vb: vb)
        }

        /// Fixed-point convert .4s with scale (fbits); scale 0
        /// uses the plain convert encoding. FZ wrapped.
        func vecConvert(_ em: Emitter, plain: UInt32,
                        fixed: UInt32, vd: Int, vb: Int,
                        scale: Int) {
            em.loadV(1, vb)
            fzBegin(em)
            if scale == 0 {
                em.e(plain | 1 << 5 | 0)
            } else {
                em.e(fixed | UInt32(64 - scale) << 16
                    | 1 << 5 | 0)
            }
            fzEnd(em)
            em.storeV(0, vd)
        }

        /// Element shift by masked per-lane counts; right
        /// shifts use negated counts (ushl/sshl).
        func vecElemShift(_ em: Emitter, bits: Int,
                          arithmetic: Bool, left: Bool,
                          vd: Int, va: Int, vb: Int) {
            em.loadV(1, va)
            em.loadV(2, vb)
            em.movImm(8, UInt64(bits - 1))
            dupW(em, dest: 3, wreg: 8, bits: bits)
            em.rr(0x4E20_1C00, 2, 2, 3) // and mask counts
            if !left {
                em.rr(0x6E20_1C00, 3, 3, 3) // eor zero
                em.rr(sizedBase(0x6E00_8400, bits: bits), 2, 3, 2)
                // sub counts = -counts
            }
            let base = sizedBase(arithmetic ? 0x4E00_4400
                                    : 0x6E00_4400, bits: bits)
            em.rr(base, 0, 1, 2) // sshl / ushl
            em.storeV(0, vd)
        }

        /// Per-lane rotate left by masked counts:
        /// (x << sh) | (x >> (bits - sh)) via ushl both ways.
        func vecRotate(_ em: Emitter, bits: Int, vd: Int,
                       va: Int, vb: Int) {
            em.loadV(1, va)
            em.loadV(2, vb)
            em.movImm(8, UInt64(bits - 1))
            dupW(em, dest: 3, wreg: 8, bits: bits)
            em.rr(0x4E20_1C00, 2, 2, 3) // and mask counts
            em.movImm(8, UInt64(bits))
            dupW(em, dest: 3, wreg: 8, bits: bits)
            em.rr(sizedBase(0x6E00_8400, bits: bits), 4, 2, 3)
            // v4 = sh - bits (right shift count, negated)
            let ushl = sizedBase(0x6E00_4400, bits: bits)
            em.rr(ushl, 0, 1, 2)
            em.rr(ushl, 3, 1, 4)
            em.rr(0x4EA0_1C00, 0, 0, 3) // orr
            em.storeV(0, vd)
        }

        /// Index pattern vector 0,1,...,15 into v<dest>.
        func vecPattern(_ em: Emitter, dest: Int) {
            em.movImm(8, 0x0706_0504_0302_0100)
            em.e(0x4E00_1C00 | 8 << 16 | 8 << 5
                | UInt32(dest)) // ins v.d[0], x8
            em.movImm(8, 0x0F0E_0D0C_0B0A_0908)
            em.e(0x4E00_1C00 | 24 << 16 | 8 << 5
                | UInt32(dest)) // ins v.d[1], x8
        }

        /// vperm/vperm128: tbl over va/vb with vc indices & 31.
        /// vc is a guest vr index (0-31 for AltiVec, 0-7 for
        /// vperm128's split field).
        func vecPerm(_ em: Emitter, vd: Int, va: Int, vb: Int,
                     vc: Int) {
            em.loadV(1, va)
            em.loadV(2, vb)
            em.loadV(3, vc)
            em.e(0x4F00_E400 | 31 << 5 | 4) // movi v4.16b, #31
            em.rr(0x4E20_1C00, 3, 3, 4) // and indices
            em.rr(0x4E00_2000, 0, 1, 3) // tbl v0, {v1,v2}, v3
            em.storeV(0, vd)
        }

        /// vsldoi/vsldoi128: ext va/vb by shb bytes.
        func vecSldoi(_ em: Emitter, vd: Int, va: Int, vb: Int,
                      shb: Int) {
            em.loadV(1, va)
            em.loadV(2, vb)
            em.e(0x6E00_0000 | 2 << 16 | UInt32(shb) << 11
                | 1 << 5 | 0) // ext v0, v1, v2, #shb
            em.storeV(0, vd)
        }

        /// vcmpbfp/vcmpbfp128 bounds compare (Translator):
        /// lane = NaN ? 0xC0000000 : (a < -b ? 0x80000000 : 0)
        /// | (a > b ? 0x40000000 : 0). Dotted: CR6 = all lanes
        /// zero ? 2 : 0, no SO. Compares are raw (no FZ).
        func vecCmpBfp(_ em: Emitter, vd: Int, va: Int,
                       vb: Int, dotted: Bool) {
            em.loadV(1, va)
            em.loadV(2, vb)
            em.e(0x6EA0_F800 | 2 << 5 | 3) // fneg v3.4s, v2.4s
            em.rr(0x6EA0_E400, 4, 3, 1) // fcmgt v4: -b > a
            em.rr(0x6EA0_E400, 5, 1, 2) // fcmgt v5: a > b
            em.rr(0x4E20_E400, 6, 1, 1) // fcmeq v6: a == a
            em.rr(0x4E20_E400, 7, 2, 2) // fcmeq v7: b == b
            em.rr(0x4E20_1C00, 6, 6, 7) // and: neither NaN
            em.e(0x6E20_5800 | 6 << 5 | 6) // mvn: NaN mask
            em.movImm(8, 0x8000_0000)
            dupW(em, dest: 3, wreg: 8, bits: 32)
            em.rr(0x4E20_1C00, 4, 4, 3) // and below bits
            em.movImm(8, 0x4000_0000)
            dupW(em, dest: 3, wreg: 8, bits: 32)
            em.rr(0x4E20_1C00, 5, 5, 3) // and above bits
            em.movImm(8, 0xC000_0000)
            dupW(em, dest: 3, wreg: 8, bits: 32)
            em.rr(0x4E20_1C00, 6, 6, 3) // and NaN bits
            em.rr(0x4EA0_1C00, 0, 4, 5) // orr
            em.rr(0x4EA0_1C00, 0, 0, 6) // orr
            em.storeV(0, vd)
            if dotted {
                em.e(0x4E00_3C00 | 8 << 16 | 0 << 5 | 8)
                // umov x8, v0.d[0]
                em.e(0x4E00_3C00 | 24 << 16 | 0 << 5 | 9)
                // umov x9, v0.d[1]
                em.rr(0xAA00_0000, 10, 8, 9) // orr
                em.cmpImmX(10, 0)
                em.cset(10, 0) // eq = all in bounds
                em.movImm(8, 0)
                em.movImm(9, 0)
                em.movImm(11, 0)
                em.setCRNoSO(field: 6)
            }
        }

        /// PPC_HALF_TO_FLOAT (Xenos half: exponent 31 is
        /// normal, denormals flush to signed zero) from
        /// v1.h[halfLane] into v0.s[wordLane], exact bit math.
        func emitHalfToFloat(_ em: Emitter, halfLane: Int,
                             wordLane: Int) {
            em.e(0x0E00_3C00 | UInt32(halfLane * 4 + 2) << 16
                | 1 << 5 | 8) // umov w8, v1.h[lane]
            em.ubfx(9, 8, 10, 5) // exponent
            em.movImm(10, 0x3FF)
            em.rr(0x8A00_0000, 10, 8, 10) // mantissa
            em.cmpImmX(9, 0)
            em.cset(11, 1) // ne = exponent != 0
            em.rr(0xCB00_0000, 11, 31, 11) // sub: 0 / ~0 mask
            em.rr(0x8A00_0000, 10, 10, 11) // flush mantissa
            em.addImm(9, 9, 112)
            em.rr(0x8A00_0000, 9, 9, 11) // exp field (0 if den)
            em.ubfx(8, 8, 15, 1) // sign bit (h bit15)
            em.movImm(12, 31)
            em.rr(0x9AC0_2000, 8, 8, 12) // lslv sign << 31
            em.movImm(12, 23)
            em.rr(0x9AC0_2000, 9, 9, 12) // lslv exp << 23
            em.rr(0xAA00_0000, 8, 8, 9) // orr
            em.movImm(12, 13)
            em.rr(0x9AC0_2000, 10, 10, 12) // lslv mant << 13
            em.rr(0xAA00_0000, 8, 8, 10) // orr
            em.e(0x4E00_1C00 | UInt32(wordLane * 8 + 4) << 16
                | 8 << 5 | 0) // ins v0.s[lane], w8
        }

        /// (int16)v1.h[halfLane] / 32767.0f into v0.s[wordLane]
        /// (vupkd3d128 SHORT2N/SHORT4N).
        func emitShortNorm(_ em: Emitter, halfLane: Int,
                           wordLane: Int) {
            em.e(0x0E00_3C00 | UInt32(halfLane * 4 + 2) << 16
                | 1 << 5 | 8) // umov w8, v1.h[lane]
            em.e(0x9340_3C00 | 8 << 5 | 8) // sxth x8, w8
            em.e(0x1E22_0000 | 8 << 5 | 4) // scvtf s4, w8
            em.movImm(9, 0x46FF_FE00) // 32767.0f
            em.e(0x1E27_0000 | 9 << 5 | 5) // fmov s5, w9
            em.rr(0x1E20_1800, 4, 4, 5) // fdiv s4, s4, s5
            em.e(0x1E26_0000 | 4 << 5 | 8) // fmov w8, s4
            em.e(0x4E00_1C00 | UInt32(wordLane * 8 + 4) << 16
                | 8 << 5 | 0) // ins v0.s[lane], w8
        }

        /// vupkd3d128 types 0-6 (Translator exact): source
        /// captured in v1 first, all four lanes written.
        func vecUnpackD3d(_ em: Emitter, vd: Int, vb: Int,
                          type: Int) {
            em.loadV(1, vb)
            switch type {
            case 3: // FLOAT16_2: h6,h7,0,1
                emitHalfToFloat(em, halfLane: 6, wordLane: 0)
                emitHalfToFloat(em, halfLane: 7, wordLane: 1)
                em.movImm(8, 0)
                em.e(0x4E00_1C00 | 20 << 16 | 8 << 5 | 0)
                em.movImm(8, 0x3F80_0000) // 1.0f
                em.e(0x4E00_1C00 | 28 << 16 | 8 << 5 | 0)
            case 5: // FLOAT16_4: h4..h7
                for i in 0..<4 {
                    emitHalfToFloat(em, halfLane: 4 + i,
                                    wordLane: i)
                }
            case 4: // SHORT2N: h6,h7,0,1
                emitShortNorm(em, halfLane: 6, wordLane: 0)
                emitShortNorm(em, halfLane: 7, wordLane: 1)
                em.movImm(8, 0)
                em.e(0x4E00_1C00 | 20 << 16 | 8 << 5 | 0)
                em.movImm(8, 0x3F80_0000)
                em.e(0x4E00_1C00 | 28 << 16 | 8 << 5 | 0)
            case 6: // SHORT4N: h4..h7
                for i in 0..<4 {
                    emitShortNorm(em, halfLane: 4 + i,
                                  wordLane: i)
                }
            case 0: // D3DCOLOR: 0x40400000 | b[12+i] << 15
                for i in 0..<4 {
                    em.e(0x0E00_3C00
                        | UInt32((12 + i) * 2 + 1) << 16
                        | 1 << 5 | 8) // umov w8, v1.b[12+i]
                    em.movImm(9, 15)
                    em.rr(0x9AC0_2000, 8, 8, 9) // lslv
                    em.movImm(9, 0x4040_0000)
                    em.rr(0xAA00_0000, 8, 8, 9) // orr
                    em.e(0x4E00_1C00
                        | UInt32(i * 8 + 4) << 16
                        | 8 << 5 | 0) // ins v0.s[i], w8
                }
            default: // 1 UDEC3 / 2 DEC3N: fields of w[3]
                em.e(0x0E00_3C00 | 28 << 16 | 1 << 5 | 13)
                // umov w13, v1.s[3]
                for i in 0..<3 {
                    em.ubfx(9, 13, 22 - 10 * i, 10)
                    em.movImm(10, 13)
                    em.rr(0x9AC0_2000, 9, 9, 10) // lslv << 13
                    em.movImm(10, 0x4040_0000)
                    em.rr(0xAA00_0000, 9, 9, 10) // orr
                    em.e(0x4E00_1C00
                        | UInt32(i * 8 + 4) << 16
                        | 9 << 5 | 0) // ins v0.s[i], w9
                }
                em.ubfx(9, 13, 0, 2)
                em.movImm(10, 21)
                em.rr(0x9AC0_2000, 9, 9, 10) // lslv << 21
                em.movImm(10, 0x4040_0000)
                em.rr(0xAA00_0000, 9, 9, 10) // orr
                em.e(0x4E00_1C00 | 28 << 16 | 9 << 5 | 0)
            }
            em.storeV(0, vd)
        }

        /// PPC_FLOAT_TO_HALF (Xenos half: exp >= 31 saturates
        /// to 0x7FFF, exp <= 0 flushes to signed zero, mantissa
        /// truncated) from v1.s[wordLane] into v0.h[halfLane].
        func emitFloatToHalf(_ em: Emitter, wordLane: Int,
                             halfLane: Int) {
            em.e(0x0E00_3C00 | UInt32(wordLane * 8 + 4) << 16
                | 1 << 5 | 8) // umov w8, v1.s[lane]
            em.ubfx(9, 8, 23, 8) // exponent raw
            em.addImm(9, 9, -112) // exp = raw - 127 + 15
            em.ubfx(10, 8, 31, 1) // sign
            em.movImm(11, 15)
            em.rr(0x9AC0_2000, 10, 10, 11) // lslv sign << 15
            let big = em.newLabel()
            let small = em.newLabel()
            let done = em.newLabel()
            em.cmpImmX(9, 31)
            em.branchCondToId(10, big) // b.ge exp >= 31
            em.cmpImmX(9, 0)
            em.branchCondToId(13, small) // b.le exp <= 0
            em.movImm(11, 10)
            em.rr(0x9AC0_2000, 9, 9, 11) // lslv exp << 10
            em.ubfx(12, 8, 13, 10) // mantissa >> 13
            em.rr(0xAA00_0000, 10, 10, 9) // orr
            em.rr(0xAA00_0000, 10, 10, 12) // orr
            em.branchToId(done)
            em.place(big)
            em.movImm(11, 0x7FFF)
            em.rr(0xAA00_0000, 10, 10, 11) // orr saturate
            em.branchToId(done)
            em.place(small) // x10 = sign only
            em.place(done)
            em.e(0x4E00_1C00 | UInt32(halfLane * 4 + 2) << 16
                | 10 << 5 | 0) // ins v0.h[lane], w10
        }

        /// clamp(trunc(v1.f[wordLane] * scale + bias), lo, hi)
        /// into x10, mirroring PPC_PACK_D3D's ternaries
        /// (NaN falls through to fcvtzs = 0). Float constants
        /// are passed as bit patterns; biasBits 0 = no bias.
        /// Clobbers x8-x12, s4/s5; preserves x13, v0, v1.
        func packClamp(_ em: Emitter, wordLane: Int,
                       scaleBits: UInt32, biasBits: UInt32,
                       lo: Int, loBits: UInt32,
                       hi: Int, hiBits: UInt32) {
            em.e(0x0E00_3C00 | UInt32(wordLane * 8 + 4) << 16
                | 1 << 5 | 8) // umov w8, v1.s[lane]
            em.e(0x1E27_0000 | 8 << 5 | 4) // fmov s4, w8
            em.movImm(9, UInt64(scaleBits))
            em.e(0x1E27_0000 | 9 << 5 | 5) // fmov s5, w9
            em.rr(0x1E20_0800, 4, 4, 5) // fmul s4, s4, s5
            if biasBits != 0 {
                em.movImm(9, UInt64(biasBits))
                em.e(0x1E27_0000 | 9 << 5 | 5)
                em.rr(0x1E20_2800, 4, 4, 5) // fadd s4, s4, s5
            }
            let loLabel = em.newLabel()
            let hiLabel = em.newLabel()
            let done = em.newLabel()
            em.movImm(9, UInt64(loBits))
            em.e(0x1E27_0000 | 9 << 5 | 5)
            em.e(0x1E20_2000 | 5 << 16 | 4 << 5) // fcmp s4, s5
            em.branchCondToId(4, loLabel) // b.mi x < lo
            em.movImm(9, UInt64(hiBits))
            em.e(0x1E27_0000 | 9 << 5 | 5)
            em.e(0x1E20_2000 | 5 << 16 | 4 << 5) // fcmp s4, s5
            em.branchCondToId(12, hiLabel) // b.gt x > hi
            em.e(0x1E38_0000 | 4 << 5 | 10) // fcvtzs w10, s4
            em.branchToId(done)
            em.place(loLabel)
            em.movImm(10, UInt64(bitPattern: Int64(lo)))
            em.branchToId(done)
            em.place(hiLabel)
            em.movImm(10, UInt64(hi))
            em.place(done)
        }

        /// vpkd3d128 / PPC_PACK_D3D exact (Translator
        /// approximation): vb and vd_old captured first;
        /// mask 0 zeroes unwritten lanes, other masks keep
        /// them. 64-bit types write low halfwords, 32-bit
        /// types write word lane 3-shift.
        func vecPackD3d(_ em: Emitter, vd: Int, vb: Int,
                        type: Int, mask: Int, shift: Int) {
            em.loadV(1, vb)
            if mask == 0 {
                em.rr(0x6E20_1C00, 0, 0, 0) // eor zero
            } else {
                em.loadV(0, vd)
            }
            if type == 3 || type == 5 { // float -> half
                let n = type == 3 ? 2 : 4
                for i in 0..<n {
                    emitFloatToHalf(em, wordLane: i,
                                    halfLane: 8 - n + i)
                }
            } else if type == 4 || type == 6 { // SHORTn
                let n = type == 4 ? 2 : 4
                for i in 0..<n {
                    packClamp(em, wordLane: i,
                              scaleBits: 0x46FF_FE00, // 32767
                              biasBits: 0,
                              lo: -32767, loBits: 0xC6FF_FE00,
                              hi: 32767, hiBits: 0x46FF_FE00)
                    em.e(0x4E00_1C00
                        | UInt32((8 - n + i) * 4 + 2) << 16
                        | 10 << 5 | 0) // ins v0.h[lane], w10
                }
            } else {
                em.movImm(13, 0) // packed word accumulator
                if type == 0 { // D3DCOLOR bytes
                    for i in 0..<4 {
                        packClamp(em, wordLane: i,
                                  scaleBits: 0x437F_0000, // 255
                                  biasBits: 0,
                                  lo: 0, loBits: 0,
                                  hi: 255, hiBits: 0x437F_0000)
                        if i < 3 {
                            em.movImm(11, UInt64(24 - 8 * i))
                            em.rr(0x9AC0_2000, 10, 10, 11)
                        }
                        em.rr(0xAA00_0000, 13, 13, 10) // orr
                    }
                } else { // 1 UDEC3 / 2,7 DEC3N fields
                    let scale: UInt32 = type == 1
                        ? 0x447F_C000 : 0x43FF_8000 // 1023/511
                    let bias: UInt32 = type == 1
                        ? 0 : 0x43FF_8000 // 0 / 511
                    for i in 0..<3 {
                        packClamp(em, wordLane: i,
                                  scaleBits: scale,
                                  biasBits: bias,
                                  lo: 0, loBits: 0,
                                  hi: 1023, hiBits: 0x447F_C000)
                        em.movImm(11, UInt64(22 - 10 * i))
                        em.rr(0x9AC0_2000, 10, 10, 11)
                        em.rr(0xAA00_0000, 13, 13, 10) // orr
                    }
                    packClamp(em, wordLane: 3,
                              scaleBits: type == 1
                                  ? 0x4040_0000 : 0x3F80_0000,
                              biasBits: type == 1
                                  ? 0 : 0x3F80_0000,
                              lo: 0, loBits: 0,
                              hi: 3, hiBits: 0x4040_0000)
                    em.rr(0xAA00_0000, 13, 13, 10) // orr
                }
                em.e(0x4E00_1C00
                    | UInt32((3 - shift) * 8 + 4) << 16
                    | 13 << 5 | 0) // ins v0.s[3-shift], w13
            }
            em.storeV(0, vd)
        }

        // MARK: VMX (op4 AltiVec + VMX128 loads, op5/op6)

        func decodeVmx(_ em: Emitter, word: UInt32, pc: UInt32, op: Int,
                       rt: Int, ra: Int, rb: Int) -> Outcome {
            // VMX128 split 7-bit register fields.
            let vd128 = rt | (Int((word >> 2) & 3) << 5)
            let va128 = ra | (Int((word >> 10) & 1) << 6)
                | (Int((word >> 5) & 1) << 5)
            let vb128 = rb | (Int(word & 3) << 5)

            if op == 4 && word & 3 == 3 {
                // VMX128 load/store. Unknown xo falls through
                // to AltiVec (VA forms vperm/vnmsubfp/... have
                // low bits 11), as Translator does.
                let xo = Int((word >> 4) & 0x7F)
                let names = [0x00: "lvsl128", 0x04: "lvsr128",
                             0x08: "lvewx128", 0x0C: "lvx128",
                             0x2C: "lvxl128", 0x40: "lvlx128",
                             0x44: "lvrx128", 0x60: "lvlxl128",
                             0x64: "lvrxl128", 0x1C: "stvx128",
                             0x3C: "stvxl128", 0x18: "stvewx128",
                             0x50: "stvlx128", 0x54: "stvrx128",
                             0x70: "stvlxl128", 0x74: "stvrxl128"]
                if let name = names[xo] {
                    return vecLoadStore128(em, name: name,
                                           vd: vd128, ra: ra,
                                           rb: rb)
                }
            }
            if op == 5 || op == 6 {
                return decodeVmx128(em, word: word, pc: pc, op: op,
                                    ra: ra, vd: vd128, va: va128,
                                    vb: vb128)
            }
            if op == 4 && (word >> 4) & 1 != 0 {
                // vsldoi128 (marker bit4; AltiVec forms below
                // all have bit4 = 0)
                vecSldoi(em, vd: vd128, va: va128, vb: vb128,
                         shb: Int((word >> 6) & 15))
                return .ok
            }
            // Standard AltiVec op4.
            let xo = Int(word & 0x7FF)
            let vd = rt
            let va = ra
            let vb = rb
            let vc = Int((word >> 6) & 31)
            let vaForm = Int(word & 0x3F)

            switch xo {
            case 10, 74: // vaddfp / vsubfp
                vecBin(em, base: xo == 10 ? 0x4E20_D400
                           : 0x4EA0_D400,
                       vd: vd, va: va, vb: vb, fz: true)
                return .ok
            case 1034, 1098: // vmaxfp / vminfp
                vecBin(em, base: xo == 1034 ? 0x4E20_F400
                           : 0x4EA0_F400,
                       vd: vd, va: va, vb: vb, fz: true)
                return .ok
            case 1028, 1156, 1220, 1092, 1284:
                // vand / vor / vxor / vandc / vnor
                if xo == 1284 { // vnor = ~(va | vb)
                    em.loadV(1, va)
                    em.loadV(2, vb)
                    em.rr(0x4EA0_1C00, 0, 1, 2) // orr
                    em.e(0x6E20_5800 | 0 << 5 | 0) // mvn
                    em.storeV(0, vd)
                } else {
                    let base: UInt32 = xo == 1028 ? 0x4E20_1C00
                        : xo == 1156 ? 0x4EA0_1C00
                        : xo == 1220 ? 0x6E20_1C00 : 0x4E60_1C00
                    vecBin(em, base: base, vd: vd, va: va,
                           vb: vb, fz: false)
                }
                return .ok
            case 0, 64, 128, 1024, 1088, 1152:
                // vaddubm/vadduhm/vadduwm/vsububm/vsubuhm/
                // vsubuwm (modulo)
                let bits = xo == 0 || xo == 1024 ? 8
                    : xo == 64 || xo == 1088 ? 16 : 32
                let base = sizedBase(xo < 1024 ? 0x4E00_8400
                                         : 0x6E00_8400,
                                     bits: bits)
                vecBin(em, base: base, vd: vd, va: va, vb: vb,
                       fz: false)
                return .ok
            case 12, 76, 268, 332, 140, 396:
                // vmrghb/vmrghh/vmrglb/vmrglh/vmrghw/vmrglw
                let base: UInt32
                switch xo {
                case 12: base = 0x4E00_3800 // zip1.16b
                case 268: base = 0x4E00_7800 // zip2.16b
                case 76: base = 0x4E40_3800 // zip1.8h
                case 332: base = 0x4E40_7800 // zip2.8h
                case 140: base = 0x4E80_3800 // zip1.4s
                default: base = 0x4E80_7800 // zip2.4s
                }
                vecBin(em, base: base, vd: vd, va: va, vb: vb,
                       fz: false)
                return .ok
            case 652, 524, 588: // vspltw / vspltb / vsplth
                em.loadV(1, vb)
                let imm5: Int
                if xo == 652 {
                    imm5 = (va & 3) * 8 + 4
                } else if xo == 524 {
                    imm5 = (va & 15) * 2 + 1
                } else {
                    imm5 = (va & 7) * 4 + 2
                }
                em.e(0x4E00_0400 | UInt32(imm5) << 16
                    | 1 << 5 | 0) // dup v0, v1.elem[idx]
                em.storeV(0, vd)
                return .ok
            case 780, 844, 908:
                // vspltisb / vspltish / vspltisw (simm in va)
                let simm = sign(UInt32(va), 5)
                em.movImm(8, UInt64(bitPattern: Int64(simm)))
                dupW(em, dest: 0, wreg: 8,
                     bits: xo == 780 ? 8 : xo == 844 ? 16 : 32)
                em.storeV(0, vd)
                return .ok
            case 778, 842, 906, 970:
                // vcfux/vcfsx/vctuxs/vctsxs, scale in va
                if xo == 778 {
                    vecConvert(em, plain: 0x6E21_D800,
                               fixed: 0x6F00_E400, vd: vd,
                               vb: vb, scale: va) // ucvtf
                } else if xo == 842 {
                    vecConvert(em, plain: 0x4E21_D800,
                               fixed: 0x4F00_E400, vd: vd,
                               vb: vb, scale: va) // scvtf
                } else if xo == 906 {
                    vecConvert(em, plain: 0x6EA1_B800,
                               fixed: 0x6F00_FC00, vd: vd,
                               vb: vb, scale: va) // fcvtzu
                } else {
                    vecConvert(em, plain: 0x4EA1_B800,
                               fixed: 0x4F00_FC00, vd: vd,
                               vb: vb, scale: va) // fcvtzs
                }
                return .ok
            case 522, 586, 650, 714:
                // vrfin / vrfiz / vrfip / vrfim
                let base: UInt32 = xo == 522 ? 0x4E21_8800
                    : xo == 586 ? 0x4EA1_9800
                    : xo == 650 ? 0x4EA1_8800 : 0x4E21_9800
                vecUnary(em, base: base, vd: vd, vb: vb,
                         fz: true)
                return .ok
            case 266, 330: // vrefp / vrsqrtefp (exact)
                em.loadV(1, vb)
                fzBegin(em)
                if xo == 330 {
                    em.e(0x6EA1_F800 | 1 << 5 | 1) // fsqrt.4s
                }
                em.e(0x4F03_F600 | 2) // fmov v2.4s, #1.0
                em.rr(0x6E20_FC00, 0, 2, 1) // fdiv.4s
                fzEnd(em)
                em.storeV(0, vd)
                return .ok
            case 394, 458: // vexptefp / vlogefp
                vecExpLog(em, isExp: xo == 394, vd: vd, vb: vb)
                return .ok
            case 1540: // mfvscr: VSCR into word lane 3
                em.rr(0x6E20_1C00, 0, 0, 0) // eor zero
                em.loadCtxW(8, Arm64Backend.vscrOffset)
                em.e(0x4E00_1C00 | 28 << 16 | 8 << 5 | 0)
                // ins v0.s[3], w8
                em.storeV(0, vd)
                return .ok
            case 1604: // mtvscr
                em.loadV(0, vb)
                em.e(0x0E00_3C00 | 28 << 16 | 0 << 5 | 8)
                // umov w8, v0.s[3]
                em.storeCtxW(8, Arm64Backend.vscrOffset)
                return .ok
            case 526, 590, 654, 718:
                // vupkhsb / vupkhsh / vupklsb / vupklsh (sxtl)
                let base: UInt32 = xo == 526 ? 0x0F08_A400
                    : xo == 654 ? 0x4F08_A400
                    : xo == 590 ? 0x0F10_A400 : 0x4F10_A400
                vecUnary(em, base: base, vd: vd, vb: vb,
                         fz: false)
                return .ok
            case 4, 68, 132: // vrlb / vrlh / vrlw
                vecRotate(em, bits: xo == 4 ? 8
                              : xo == 68 ? 16 : 32,
                          vd: vd, va: va, vb: vb)
                return .ok
            case 260, 324, 388, 516, 580, 644, 772, 836, 900:
                // vslb/vslh/vslw/vsrb/vsrh/vsrw/vsrab/vsrah/
                // vsraw
                let bits = xo == 260 || xo == 516 || xo == 772
                    ? 8
                    : xo == 324 || xo == 580 || xo == 836
                        ? 16 : 32
                vecElemShift(em, bits: bits,
                             arithmetic: xo >= 772,
                             left: xo < 516,
                             vd: vd, va: va, vb: vb)
                return .ok
            case 452, 708, 1036, 1100:
                // vsl / vsr / vslo / vsro (whole vector)
                vecWholeShift(em, xo: xo, vd: vd, va: va, vb: vb)
                return .ok
            default:
                break
            }
            // VC compares (dotted bit10): FP + word, then
            // byte/half; vcmpbfp is the bounds compare.
            let vcXo = xo & ~0x400
            let dotted = xo & 0x400 != 0
            if vcXo == 966 {
                vecCmpBfp(em, vd: vd, va: va, vb: vb,
                          dotted: dotted)
                return .ok
            }
            let cmpBases: [Int: UInt32] = [
                198: 0x4E20_E400, // vcmpeqfp fcmeq.4s
                454: 0x6E20_E400, // vcmpgefp fcmge.4s
                710: 0x6EA0_E400, // vcmpgtfp fcmgt.4s
                134: 0x6EA0_8C00, // vcmpequw cmeq.4s
                646: 0x6EA0_3400, // vcmpgtuw cmhi.4s
                902: 0x4EA0_3400, // vcmpgtsw cmgt.4s
                6: 0x6E20_8C00, // vcmpequb cmeq.16b
                70: 0x6E60_8C00, // vcmpequh cmeq.8h
                518: 0x6E20_3400, // vcmpgtub cmhi.16b
                582: 0x6E60_3400, // vcmpgtuh cmhi.8h
                774: 0x4E20_3400, // vcmpgtsb cmgt.16b
                838: 0x4E60_3400, // vcmpgtsh cmgt.8h
            ]
            if let base = cmpBases[vcXo] {
                vecCmp(em, base: base, vd: vd, va: va, vb: vb,
                       dotted: dotted)
                return .ok
            }
            // VA form.
            if vaForm == 42 || vaForm == 43 || vaForm == 44
                || vaForm == 46 || vaForm == 47 {
                switch vaForm {
                case 46: // vmaddfp: va*vc + vb (fused)
                    em.loadV(0, vb)
                    em.loadV(1, va)
                    em.loadV(2, vc)
                    fzBegin(em)
                    em.rr(0x4E20_CC00, 0, 1, 2) // fmla.4s
                    fzEnd(em)
                    em.storeV(0, vd)
                case 47: // vnmsubfp: vb - va*vc (fused)
                    em.loadV(0, vb)
                    em.loadV(1, va)
                    em.loadV(2, vc)
                    fzBegin(em)
                    em.rr(0x4EA0_CC00, 0, 1, 2) // fmls.4s
                    fzEnd(em)
                    em.storeV(0, vd)
                case 42: // vsel: (va & ~vc) | (vb & vc)
                    em.loadV(1, va)
                    em.loadV(2, vb)
                    em.loadV(3, vc)
                    em.rr(0x4E60_1C00, 0, 1, 3) // bic
                    em.rr(0x4E20_1C00, 4, 2, 3) // and
                    em.rr(0x4EA0_1C00, 0, 0, 4) // orr
                    em.storeV(0, vd)
                case 43: // vperm
                    vecPerm(em, vd: vd, va: va, vb: vb, vc: vc)
                default: // vsldoi
                    vecSldoi(em, vd: vd, va: va, vb: vb,
                             shb: vc & 15)
                }
                return .ok
            }
            // Saturating integer arithmetic + max/min + avg.
            let satNames: [Int: String] = [
                512: "vaddubs", 576: "vadduhs", 640: "vadduws",
                768: "vaddsbs", 832: "vaddshs", 896: "vaddsws",
                1536: "vsububs", 1600: "vsubuhs",
                1664: "vsubuws", 1792: "vsubsbs",
                1856: "vsubshs", 1920: "vsubsws",
                2: "vmaxub", 66: "vmaxuh", 130: "vmaxuw",
                514: "vmaxsb", 578: "vmaxsh", 642: "vmaxsw",
                258: "vminub", 322: "vminuh", 386: "vminuw",
                770: "vminsb", 834: "vminsh", 898: "vminsw",
                1026: "vavgub", 1090: "vavguh", 1154: "vavguw",
                1282: "vavgsb", 1346: "vavgsh", 1410: "vavgsw",
            ]
            if let name = satNames[xo] {
                let bits = name.hasSuffix("b") ? 8
                    : name.hasSuffix("h") ? 16 : 32
                let signed = name.contains("sb")
                    || name.contains("sh") || name.contains("sw")
                let baseB: UInt32
                let saturating: Bool
                if name.hasPrefix("vadd") {
                    baseB = signed ? 0x4E00_0C00 : 0x6E00_0C00
                    saturating = true
                } else if name.hasPrefix("vsub") {
                    baseB = signed ? 0x4E00_2C00 : 0x6E00_2C00
                    saturating = true
                } else if name.hasPrefix("vmax") {
                    baseB = signed ? 0x4E00_6400 : 0x6E00_6400
                    saturating = false
                } else if name.hasPrefix("vmin") {
                    baseB = signed ? 0x4E00_6C00 : 0x6E00_6C00
                    saturating = false
                } else { // vavg: urhadd / srhadd
                    baseB = signed ? 0x4E00_1400 : 0x6E00_1400
                    saturating = false
                }
                vecSat(em, base: sizedBase(baseB, bits: bits),
                       vd: vd, va: va, vb: vb,
                       saturating: saturating)
                return .ok
            }
            let packNames = [14: "vpkuhum", 78: "vpkuwum",
                             142: "vpkuhus", 206: "vpkuwus",
                             270: "vpkshus", 334: "vpkswus",
                             398: "vpkshss", 462: "vpkswss"]
            if let name = packNames[xo] {
                vecPackNamed(em, name: name, vd: vd, va: va,
                             vb: vb)
                return .ok
            }
            return unsupported(em, "vmx-xo\(xo)")
        }

        /// Whole-vector shifts: vsl/vsr by bits (vb byte15
        /// & 7), vslo/vsro by octets (vb byte15 & 15),
        /// Translator semantics.
        func vecWholeShift(_ em: Emitter, xo: Int, vd: Int,
                           va: Int, vb: Int) {
            em.loadV(1, va)
            em.loadV(2, vb)
            em.e(0x0E00_3C00 | 31 << 16 | 2 << 5 | 8)
            // umov w8, v2.b[15]
            if xo == 1036 || xo == 1100 { // vslo / vsro
                em.movImm(9, 15)
                em.rr(0x8A00_0000, 8, 8, 9) // and sh
                dupW(em, dest: 4, wreg: 8, bits: 8)
                vecPattern(em, dest: 3)
                if xo == 1036 {
                    em.rr(0x4E20_8400, 3, 3, 4) // add.16b idx+sh
                } else {
                    em.rr(0x6E20_8400, 3, 3, 4) // sub.16b idx-sh
                }
                em.rr(0x4E00_0000, 0, 1, 3) // tbl v0, {v1}, v3
                em.storeV(0, vd)
                return
            }
            em.movImm(9, 7)
            em.rr(0x8A00_0000, 8, 8, 9) // and sh
            em.rr(0x6E20_1C00, 5, 5, 5) // eor v5 zero
            if xo == 452 { // vsl
                dupW(em, dest: 3, wreg: 8, bits: 8)
                em.rr(0x6E20_4400, 0, 1, 3) // ushl.16b va << sh
                em.e(0x6E00_0000 | 5 << 16 | 1 << 11
                    | 1 << 5 | 4) // ext v4, v1, v5, #1
                em.addImm(9, 8, -8) // sh - 8
                dupW(em, dest: 3, wreg: 9, bits: 8)
                em.rr(0x6E20_4400, 4, 4, 3) // neighbour >> 8-sh
                em.rr(0x4EA0_1C00, 0, 0, 4) // orr
            } else { // vsr
                em.rr(0xCB00_0000, 9, 31, 8) // sub x9, xzr, x8
                dupW(em, dest: 3, wreg: 9, bits: 8)
                em.rr(0x6E20_4400, 0, 1, 3) // ushl.16b va >> sh
                em.e(0x6E00_0000 | 1 << 16 | 15 << 11
                    | 5 << 5 | 4) // ext v4, v5, v1, #15
                em.movImm(9, 8)
                em.rr(0xCB00_0000, 9, 9, 8) // 8 - sh
                dupW(em, dest: 3, wreg: 9, bits: 8)
                em.rr(0x6E20_4400, 4, 4, 3) // neighbour << 8-sh
                em.rr(0x4EA0_1C00, 0, 0, 4) // orr
            }
            em.storeV(0, vd)
        }

        /// VMX128 load/store (op4, vd is the 7-bit dest/source).
        func vecLoadStore128(_ em: Emitter, name: String,
                             vd: Int, ra: Int, rb: Int) -> Outcome {
            eaIndexed(em, ra: ra, rb: rb) // x14 = EA
            switch name {
            case "lvx128", "lvxl128":
                em.movImm(16, UInt64(bitPattern: Int64(-16)))
                em.rr(0x8A00_0000, 14, 14, 16) // EA &= ~15
                em.e(0x3CE0_6800 | 14 << 16 | 20 << 5 | 0)
                // ldr q0, [x20, x14]
                em.e(0x6E20_0800 | 0 << 5 | 0) // rev32.16b
                em.storeV(0, vd)
            case "stvx128", "stvxl128":
                em.movImm(16, UInt64(bitPattern: Int64(-16)))
                em.rr(0x8A00_0000, 14, 14, 16)
                em.loadV(0, vd)
                em.e(0x6E20_0800 | 0 << 5 | 0) // rev32.16b
                em.e(0x3CA0_6800 | 14 << 16 | 20 << 5 | 0)
                // str q0, [x20, x14]
            case "lvsl128", "lvsr128":
                em.movImm(9, 15)
                em.rr(0x8A00_0000, 8, 14, 9) // EA & 15
                if name == "lvsr128" {
                    em.movImm(9, 16)
                    em.rr(0xCB00_0000, 8, 9, 8) // 16 - (EA & 15)
                }
                dupW(em, dest: 1, wreg: 8, bits: 8)
                vecPattern(em, dest: 0)
                em.rr(0x4E20_8400, 0, 0, 1) // add.16b pattern+sh
                em.storeV(0, vd)
            case "lvewx128", "stvewx128":
                // Word lane (EA>>2)&3 at EA & ~3, big-endian.
                em.movImm(16, UInt64(bitPattern: Int64(-4)))
                em.rr(0x8A00_0000, 13, 14, 16) // EA & ~3
                em.loadV(0, vd)
                if name == "lvewx128" {
                    em.e(0xB860_6800 | 13 << 16 | 20 << 5 | 8)
                    em.e(0x5AC0_0800 | 8 << 5 | 8) // rev w8
                }
                em.ubfx(9, 14, 2, 2) // lane
                let done = em.newLabel()
                var cases: [Int] = []
                for lane in 0..<4 {
                    let label = em.newLabel()
                    cases.append(label)
                    em.cmpImmX(9, lane)
                    em.branchCondToId(0, label) // b.eq
                }
                em.branchToId(done)
                for lane in 0..<4 {
                    em.place(cases[lane])
                    let imm5 = lane * 8 + 4
                    if name == "lvewx128" {
                        em.e(0x4E00_1C00 | UInt32(imm5) << 16
                            | 8 << 5 | 0) // ins v0.s[lane], w8
                    } else {
                        em.e(0x0E00_3C00 | UInt32(imm5) << 16
                            | 0 << 5 | 8) // umov w8, v0.s[lane]
                    }
                    em.branchToId(done)
                }
                em.place(done)
                if name == "lvewx128" {
                    em.storeV(0, vd)
                } else {
                    em.e(0x5AC0_0800 | 8 << 5 | 8) // rev w8
                    em.e(0xB820_6800 | 13 << 16 | 20 << 5 | 8)
                }
            default:
                // lvlx/lvrx/stvlx/stvrx (+LRU): partial vector,
                // Translator semantics, conditional per byte so
                // no out-of-block access. sh = EA & 15 in x15.
                let left = name.hasPrefix("lvlx")
                    || name.hasPrefix("stvlx")
                let isLoad = name.hasPrefix("lv")
                em.ubfx(15, 14, 0, 4) // sh
                em.movImm(16, UInt64(bitPattern: Int64(-16)))
                em.rr(0x8A00_0000, 13, 14, 16) // block base
                if isLoad {
                    em.rr(0x6E20_1C00, 0, 0, 0) // eor zero
                } else {
                    em.loadV(0, vd)
                }
                for i in 0..<16 {
                    let skip = em.newLabel()
                    em.cmpImmX(15, 16 - i)
                    // left: byte valid when sh < 16-i (skip cs);
                    // right: valid when sh >= 16-i (skip cc).
                    em.branchCondToId(left ? 2 : 3, skip)
                    if left {
                        em.addImm(9, 14, Int64(i))
                    } else {
                        em.rr(0x8B00_0000, 9, 13, 15) // add
                        em.addImm(9, 9, Int64(i - 16))
                    }
                    let imm5 = i * 2 + 1
                    if isLoad {
                        em.e(0x3860_6800 | 9 << 16 | 20 << 5 | 8)
                        // ldrb w8, [x20, x9]
                        em.e(0x4E00_1C00 | UInt32(imm5) << 16
                            | 8 << 5 | 0) // ins v0.b[i], w8
                    } else {
                        em.e(0x0E00_3C00 | UInt32(imm5) << 16
                            | 0 << 5 | 8) // umov w8, v0.b[i]
                        em.e(0x3820_6800 | 9 << 16 | 20 << 5 | 8)
                        // strb w8, [x20, x9]
                    }
                    em.place(skip)
                }
                if isLoad { em.storeV(0, vd) }
            }
            return .ok
        }

        /// VMX128 op5/op6 forms, mirroring lift.py
        /// _decode_vmx128 (vexptefp128/vlogefp128 via
        /// vecExpLog; vrlw128/vcmpbfp128/vrlimi128/
        /// vupkd3d128/vpkd3d128/vslo128/vsro128 from
        /// Translator; op6 shift code4 10/11 fallthrough is
        /// embedded data, padding-counted).
        func decodeVmx128(_ em: Emitter, word: UInt32, pc: UInt32, op: Int,
                          ra: Int, vd: Int, va: Int,
                          vb: Int) -> Outcome {
            let code4 = Int((word >> 6) & 0xF)
            let marker = Int((word >> 4) & 1)
            if op == 5 && marker == 1 {
                switch code4 {
                case 0, 1, 2: // vaddfp128/vsubfp128/vmulfp128
                    let base: UInt32 = code4 == 0 ? 0x4E20_D400
                        : code4 == 1 ? 0x4EA0_D400 : 0x6E20_DC00
                    vecBin(em, base: base, vd: vd, va: va,
                           vb: vb, fz: true)
                    return .ok
                case 3, 4, 5:
                    // vmaddfp128/vmaddcfp128/vnmsubfp128: dest
                    // doubles as addend (fmla / fmls).
                    em.loadV(0, vd)
                    em.loadV(1, va)
                    em.loadV(2, vb)
                    fzBegin(em)
                    em.rr(code4 == 5 ? 0x4EA0_CC00 : 0x4E20_CC00,
                          0, 1, 2)
                    fzEnd(em)
                    em.storeV(0, vd)
                    return .ok
                case 6, 7: // vmsum3fp128 / vmsum4fp128
                    let n = code4 == 6 ? 3 : 4
                    em.loadV(1, va)
                    em.loadV(2, vb)
                    fzBegin(em)
                    em.rr(0x6E20_DC00, 0, 1, 2) // fmul.4s
                    for i in 0..<n {
                        em.e(0x0E00_3C00
                            | UInt32(i * 8 + 4) << 16
                            | 0 << 5 | 8) // umov w8, v0.s[i]
                        em.e(0x1E27_0000 | 8 << 5
                            | UInt32(3 + i)) // fmov s, w8
                    }
                    em.rr(0x1E20_2800, 3, 3, 4) // fadd s3, s3, s4
                    if n > 2 {
                        em.rr(0x1E20_2800, 3, 3, 5)
                    }
                    if n > 3 {
                        em.rr(0x1E20_2800, 3, 3, 6)
                    }
                    em.e(0x4E00_0400 | 4 << 16 | 3 << 5 | 0)
                    // dup v0.4s, v3.s[0] (broadcast sum)
                    fzEnd(em)
                    em.storeV(0, vd)
                    return .ok
                case 8, 9, 10, 11, 12:
                    // vand128/vandc128/vnor128/vor128/vxor128
                    if code4 == 10 { // vnor128
                        em.loadV(1, va)
                        em.loadV(2, vb)
                        em.rr(0x4EA0_1C00, 0, 1, 2) // orr
                        em.e(0x6E20_5800 | 0 << 5 | 0) // mvn
                        em.storeV(0, vd)
                    } else {
                        let base: UInt32 = code4 == 8
                            ? 0x4E20_1C00
                            : code4 == 9 ? 0x4E60_1C00
                            : code4 == 11 ? 0x4EA0_1C00
                            : 0x6E20_1C00
                        vecBin(em, base: base, vd: vd, va: va,
                               vb: vb, fz: false)
                    }
                    return .ok
                case 13: // vsel128: dest doubles as mask
                    em.loadV(0, vd)
                    em.loadV(1, va)
                    em.loadV(2, vb)
                    // bit v0, v2, v1: (vb & mask) | (va & ~mask)
                    em.rr(0x6EA0_1C00, 0, 2, 1)
                    em.storeV(0, vd)
                    return .ok
                case 14: // vslo128: whole-vector shift left
                    vecWholeShift(em, xo: 1036, vd: vd, va: va,
                                  vb: vb)
                    return .ok
                default:
                    return unsupported(em, "vmx128")
                }
            }
            if op == 5 && marker == 0 {
                if (word >> 9) & 1 == 0 { // vperm128
                    vecPerm(em, vd: vd, va: va, vb: vb,
                            vc: Int((word >> 6) & 7))
                    return .ok
                }
                let pack = [8: "vpkshss128", 9: "vpkshus128",
                            10: "vpkswss128", 11: "vpkswus128",
                            12: "vpkuhum128", 13: "vpkuhus128",
                            14: "vpkuwum128", 15: "vpkuwus128"]
                guard let name = pack[code4] else {
                    return unsupported(em, "vmx128")
                }
                vecPackNamed(em, name: name, vd: vd, va: va,
                             vb: vb)
                return .ok
            }
            // op6
            let code7 = Int((word >> 4) & 0x7F)
            if ra == 0 {
                switch code7 {
                case 0x63, 0x67:
                    // vrefp128 / vrsqrtefp128 (exact)
                    em.loadV(1, vb)
                    fzBegin(em)
                    if code7 == 0x67 {
                        em.e(0x6EA1_F800 | 1 << 5 | 1)
                    }
                    em.e(0x4F03_F600 | 2) // fmov v2.4s, #1.0
                    em.rr(0x6E20_FC00, 0, 2, 1) // fdiv.4s
                    fzEnd(em)
                    em.storeV(0, vd)
                    return .ok
                case 0x33, 0x37, 0x3B, 0x3F:
                    // vrfim128/vrfin128/vrfip128/vrfiz128
                    let base: UInt32 = code7 == 0x33
                        ? 0x4E21_9800
                        : code7 == 0x37 ? 0x4E21_8800
                        : code7 == 0x3B ? 0x4EA1_8800
                        : 0x4EA1_9800
                    vecUnary(em, base: base, vd: vd, vb: vb,
                             fz: true)
                    return .ok
                case 0x38, 0x3C:
                    // vupkhsb128 / vupklsb128 (sxtl)
                    vecUnary(em,
                             base: code7 == 0x38 ? 0x0F08_A400
                                 : 0x4F08_A400,
                             vd: vd, vb: vb, fz: false)
                    return .ok
                case 0x6B, 0x6F: // vexptefp128 / vlogefp128
                    vecExpLog(em, isExp: code7 == 0x6B,
                              vd: vd, vb: vb)
                    return .ok
                default:
                    break
                }
            }
            switch code7 {
            case 0x23, 0x27, 0x2B, 0x2F:
                // vcfpsxws128/vcfpuxws128/vcsxwfp128/
                // vcuxwfp128, scale in ra
                if code7 == 0x23 {
                    vecConvert(em, plain: 0x4EA1_B800,
                               fixed: 0x4F00_FC00, vd: vd,
                               vb: vb, scale: ra) // fcvtzs
                } else if code7 == 0x27 {
                    vecConvert(em, plain: 0x6EA1_B800,
                               fixed: 0x6F00_FC00, vd: vd,
                               vb: vb, scale: ra) // fcvtzu
                } else if code7 == 0x2B {
                    vecConvert(em, plain: 0x4E21_D800,
                               fixed: 0x4F00_E400, vd: vd,
                               vb: vb, scale: ra) // scvtf
                } else {
                    vecConvert(em, plain: 0x6E21_D800,
                               fixed: 0x6F00_E400, vd: vd,
                               vb: vb, scale: ra) // ucvtf
                }
                return .ok
            case 0x77: // vspltisw128 (simm in ra)
                let simm = sign(UInt32(ra), 5)
                em.movImm(8, UInt64(bitPattern: Int64(simm)))
                dupW(em, dest: 0, wreg: 8, bits: 32)
                em.storeV(0, vd)
                return .ok
            case 0x73: // vspltw128 (index in ra)
                em.loadV(1, vb)
                em.e(0x4E00_0400
                    | UInt32((ra & 3) * 8 + 4) << 16
                    | 1 << 5 | 0) // dup v0.4s, v1.s[idx]
                em.storeV(0, vd)
                return .ok
            case 0x7F: // vupkd3d128, type in ra (0-6)
                if ra > 6 {
                    return unsupported(em, "vupkd3d128")
                }
                vecUnpackD3d(em, vd: vd, vb: vb, type: ra)
                return .ok
            case 114, 118, 122, 126:
                // vrlimi128: guard before the marker-0 compare
                // path, which would otherwise misdecode it as
                // vmrghw128 (Translator note). Rotate vb word
                // lanes left by ra&31; maskBit (code7 bit3)
                // selects full replace vs low-half merge into
                // vd_old (captured before the store).
                let rot = ra & 31
                let maskBit = (code7 >> 3) & 1
                em.loadV(0, vd)
                em.loadV(1, vb)
                if rot == 0 {
                    em.rr(0x4EA0_1C00, 2, 1, 1) // orr mov v2, v1
                } else {
                    em.e(0x4F00_5400 | UInt32(32 + rot) << 16
                        | 1 << 5 | 2) // shl v2.4s, v1.4s, #rot
                    em.e(0x6F00_0400 | UInt32(32 + rot) << 16
                        | 1 << 5 | 3)
                    // ushr v3.4s, v1.4s, #(32-rot)
                    em.rr(0x4EA0_1C00, 2, 2, 3) // orr rotate
                }
                if maskBit != 0 {
                    em.storeV(2, vd)
                } else {
                    em.movImm(8, 0xFFFF_0000)
                    dupW(em, dest: 3, wreg: 8, bits: 32)
                    em.rr(0x4E20_1C00, 0, 0, 3) // and vd_old hi
                    em.movImm(8, 0xFFFF)
                    dupW(em, dest: 3, wreg: 8, bits: 32)
                    em.rr(0x4E20_1C00, 2, 2, 3) // and rotated lo
                    em.rr(0x4EA0_1C00, 0, 0, 2) // orr merge
                    em.storeV(0, vd)
                }
                return .ok
            default:
                break
            }
            if marker == 0 {
                let cmpCode = Int((word >> 7) & 7)
                let dotted = (word >> 6) & 1 != 0
                switch cmpCode {
                case 0, 1, 2, 4:
                    // vcmpeqfp128/vcmpgefp128/vcmpgtfp128/
                    // vcmpequw128
                    let base: UInt32 = cmpCode == 0
                        ? 0x4E20_E400
                        : cmpCode == 1 ? 0x6E20_E400
                        : cmpCode == 2 ? 0x6EA0_E400
                        : 0x6EA0_8C00
                    vecCmp(em, base: base, vd: vd, va: va,
                           vb: vb, dotted: dotted)
                    return .ok
                case 3: // vcmpbfp128 bounds compare
                    vecCmpBfp(em, vd: vd, va: va, vb: vb,
                              dotted: dotted)
                    return .ok
                default:
                    break
                }
                switch code4 {
                case 10, 11: // vmaxfp128 / vminfp128
                    vecBin(em, base: code4 == 10 ? 0x4E20_F400
                               : 0x4EA0_F400,
                           vd: vd, va: va, vb: vb, fz: true)
                    return .ok
                case 12, 13: // vmrghw128 / vmrglw128
                    vecBin(em, base: code4 == 12 ? 0x4E80_3800
                               : 0x4E80_7800,
                           vd: vd, va: va, vb: vb, fz: false)
                    return .ok
                default:
                    return unsupported(em, "vmx128")
                }
            }
            // op6 marker=1: vpermwi128 / shifts / vrlw128
            if (word >> 10) & 1 == 0 && (word >> 9) & 1 != 0
                && (word >> 5) & 1 == 0 {
                let perm = (Int((word >> 6) & 7) << 5) | ra
                em.loadV(1, vb)
                for i in 0..<4 {
                    let lane = (perm >> (2 * (3 - i))) & 3
                    em.e(0x0E00_3C00
                        | UInt32(lane * 8 + 4) << 16
                        | 1 << 5 | 8) // umov w8, v1.s[lane]
                    em.e(0x4E00_1C00
                        | UInt32(i * 8 + 4) << 16
                        | 8 << 5 | 0) // ins v0.s[i], w8
                }
                em.storeV(0, vd)
                return .ok
            }
            switch code4 {
            case 3, 5, 7:
                // vslw128 / vsraw128 / vsrw128
                vecElemShift(em, bits: 32,
                             arithmetic: code4 == 5,
                             left: code4 == 3,
                             vd: vd, va: va, vb: vb)
                return .ok
            case 14: // vrlw128 (Translator)
                vecRotate(em, bits: 32, vd: vd, va: va, vb: vb)
                return .ok
            case 15: // vsro128: whole-vector shift right
                vecWholeShift(em, xo: 1100, vd: vd, va: va,
                              vb: vb)
                return .ok
            case 12, 13:
                // vpkd3d128 (bit5=0): type = ra>>2, mask =
                // ra&3, shift = code4&1 (Translator).
                if (word >> 5) & 1 != 0 {
                    return unsupported(em, "vmx128")
                }
                vecPackD3d(em, vd: vd, vb: vb, type: ra >> 2,
                           mask: ra & 3, shift: code4 & 1)
                return .ok
            case 10, 11:
                // No op6 shift form with code4 10/11 (those
                // are vmaxfp128/vminfp128 in marker=0):
                // embedded data word, padding-counted, BRK
                // if executed (Translator; Deadpool
                // shift10:1 + shift11:1, logged here under
                // the generic "vmx128" name before). Only
                // this fallthrough is data: code4 10/11 words
                // matching vcsxwfp128/vcuxwfp128, vexptefp128/
                // vlogefp128 (ra == 0) or vpermwi128 were
                // already decoded above, exactly as in
                // Translator's ordering.
                em.dataTrap(pc: pc, word: word)
                return .padding
            default:
                return unsupported(em, "vmx128")
            }
        }

        static func op31Name(_ xo: Int) -> String {
            // OE variants of supported ops keep their own name so
            // the top-unsupported log stays honest.
            let names: [Int: String] = [
                0: "cmp", 32: "cmpl",
                8: "subfc", 10: "addc", 136: "subfe", 138: "adde",
                200: "subfze", 202: "addze", 232: "subfme",
                234: "addme",
                58: "cntlzd",
                27: "sld", 539: "srd", 794: "srad", 826: "sradi",
                827: "sradi",
                73: "mulhd", 9: "mulhdu",
                144: "mtcrf",
                778: "addo", 552: "subfo", 616: "nego",
                747: "mullwo", 1003: "divwo", 971: "divwuo",
                745: "mulldo", 1001: "divdo", 969: "divduo",
                522: "addco", 650: "addeo", 520: "subfco",
                648: "subfeo", 714: "addzeo", 712: "subfzeo",
                746: "addmeo", 744: "subfmeo",
                585: "mulhdo", 521: "mulhduo",
                55: "lwzux", 119: "lbzux", 183: "stwux",
                247: "stbux", 311: "lhzux", 439: "sthux",
                375: "lhaux",
                21: "ldx", 53: "ldux", 149: "stdx", 181: "stdux",
                341: "lwax", 532: "ldbrx", 660: "stdbrx",
                535: "lfsx", 567: "lfsux", 599: "lfdx",
                631: "lfdux", 663: "stfsx", 695: "stfsux",
                727: "stfdx", 759: "stfdux", 983: "stfiwx",
                20: "lwarx", 150: "stwcx", 84: "ldarx",
                214: "stdcx", 52: "lbarx", 116: "lharx",
                228: "stbcx", 364: "sthcx",
                103: "lvx", 231: "stvx", 359: "lvxl",
                487: "stvxl", 7: "lvebx", 39: "lvehx",
                71: "lvewx", 135: "stvebx", 167: "stvehx",
                199: "stvewx", 6: "lvsl", 38: "lvsr",
                519: "lvlx", 551: "lvrx", 647: "stvlx",
                679: "stvrx", 83: "mfmsr", 146: "mtmsr",
                114: "mfsr", 178: "mtsr", 242: "mfsrin",
                210: "mtsrin", 4: "tw", 371: "mftb",
                597: "lswi", 725: "stswi",
                533: "lswx", 661: "stswx",
                339: "mfspr", 467: "mtspr",
            ]
            return names[xo] ?? "op31-xo\(xo)"
        }
    }

    // MARK: - Mach-O object + manifest

    // MARK: - gap leaf discovery

    /// Leaf functions have no `.pdata` entry (no unwind info),
    /// so compiling only `.pdata` functions leaves every direct
    /// call to a leaf as an external loud stub — Deadpool beta-90
    /// died on the entry point's first call that way
    /// (sub_82f892b0, in the gap after sub_82f89290). Translator
    /// already lifts these as entry points for the C path; this
    /// is the ARM64 equivalent, mirroring x360/pe.py
    /// `gap_entry_bodies`.
    ///
    /// Candidates: direct branch targets (op18/op16) scanned in
    /// `.pdata` bodies, plus aligned BE32 values in non-code
    /// sections pointing into code (vtables / function pointers;
    /// false positives just add a BRK-trapped tail body that is
    /// never called). Candidates interior to a `.pdata` function
    /// become extra interior entries (wrapper only). Candidates
    /// in gaps between `.pdata` ranges become leaf bodies: tail
    /// to the next `.pdata` start / code-section end, capped at
    /// 8,192 bytes, truncated after the first unconditional
    /// terminator (blr / bctr / b) since fallthrough past it is
    /// impossible and anything beyond is reached by a branch
    /// target that gets its own entry. Worklist: leaf tails are
    /// scanned for further targets. Overlapping tails cluster
    /// into one body (span cap 64 KB), entries inside a cluster
    /// get interior wrappers via extraEntries.
    private struct GapDiscovery {
        let bodies: [Lifter.Function]
        let entries: [UInt32]
    }

    private static func gapDiscovery(
        data: Data, info: PeInfo.Info,
        functions: [Lifter.Function]
    ) -> GapDiscovery {
        let imageBase = UInt64(
            UInt32(truncatingIfNeeded: info.imageBase))
        struct Range { let start: UInt64; let end: UInt64
                       let raw: Int }
        let codeRanges: [Range] = info.sections
            .filter { $0.isCode }.map {
                let start = imageBase
                    + UInt64($0.virtualAddress)
                return Range(start: start,
                             end: start + UInt64($0.rawSize),
                             raw: Int($0.rawPointer))
            }
        func be32(_ offset: Int) -> UInt32 {
            UInt32(data[offset]) << 24
                | UInt32(data[offset + 1]) << 16
                | UInt32(data[offset + 2]) << 8
                | UInt32(data[offset + 3])
        }
        func codeRange(of target: UInt32) -> Range? {
            codeRanges.first {
                UInt64(target) >= $0.start
                    && UInt64(target) < $0.end
            }
        }
        // First .pdata function ending after target (sorted,
        // non-overlapping): containing function or next start.
        func nextIndex(after target: UInt32) -> Int {
            var lo = 0
            var hi = functions.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if functions[mid].end <= UInt64(target) {
                    lo = mid + 1
                } else {
                    hi = mid
                }
            }
            return lo
        }
        let defined = Set(functions.map { $0.address })
        var entries: Set<UInt32> = []
        var seen: Set<UInt32> = []
        var queue: [UInt32] = []
        func addCandidate(_ target: UInt32) {
            guard target % 4 == 0, !defined.contains(target),
                  !seen.contains(target) else { return }
            let lo = nextIndex(after: target)
            if lo < functions.count,
               functions[lo].address < target,
               UInt64(target) < functions[lo].end {
                seen.insert(target)
                entries.insert(target) // interior wrapper
                return
            }
            guard codeRange(of: target) != nil else { return }
            seen.insert(target)
            entries.insert(target)
            queue.append(target) // gap leaf body
        }
        func scanBranches(address: UInt32, size: Int,
                          fileOffset: Int) {
            var j = 0
            while j + 4 <= size,
                  fileOffset + j + 4 <= data.count {
                let pc = address &+ UInt32(j)
                let word = be32(fileOffset + j)
                let op = word >> 26
                if op == 18 || op == 16 {
                    let aa = (word >> 1) & 1 != 0
                    let masked = op == 18
                        ? word & 0x03FF_FFFC : word & 0xFFFC
                    let bits: UInt32 = op == 18 ? 26 : 16
                    let shift = 32 - bits
                    let disp = Int32(
                        bitPattern: masked << shift)
                        >> Int32(shift)
                    addCandidate(aa
                        ? UInt32(bitPattern: disp)
                        : pc &+ UInt32(bitPattern: disp))
                }
                j += 4
            }
        }
        for fn in functions {
            scanBranches(address: fn.address, size: fn.size,
                         fileOffset: fn.fileOffset)
        }
        // Function pointers / vtables in data sections.
        // Metadata sections (.pdata/.reloc/.idata) hold address-
        // like records that are not function pointers — skip.
        for section in info.sections
        where !section.isCode
            && section.name != ".pdata"
            && section.name != ".reloc"
            && section.name != ".idata" {
            let start = Int(section.rawPointer)
            let end = min(start + Int(section.rawSize),
                          data.count)
            var offset = start
            while offset + 4 <= end {
                let value = be32(offset)
                if value % 4 == 0,
                   codeRange(of: value) != nil {
                    addCandidate(value)
                }
                offset += 4
            }
        }
        // Worklist: leaf tails, truncated at terminators.
        var tails: [UInt32: UInt64] = [:]
        var queueIndex = 0
        while queueIndex < queue.count,
              tails.count < 200_000 {
            let target = queue[queueIndex]
            queueIndex += 1
            guard let range = codeRange(of: target) else {
                continue
            }
            let lo = nextIndex(after: target)
            var limit = min(range.end,
                            UInt64(target) + 8192)
            if lo < functions.count {
                limit = min(limit,
                            UInt64(functions[lo].address))
            }
            let fileOffset = range.raw
                + Int(UInt64(target) - range.start)
            var tailEnd = limit
            var pc = UInt64(target)
            while pc + 4 <= limit {
                let offset = fileOffset
                    + Int(pc - UInt64(target))
                guard offset + 4 <= data.count else {
                    tailEnd = pc
                    break
                }
                let word = be32(offset)
                if word == 0x4E80_0020 // blr
                    || word == 0x4E80_0420 // bctr
                    || (word >> 26 == 18 && word & 1 == 0) {
                    tailEnd = pc + 4
                    break
                }
                pc += 4
            }
            guard tailEnd > UInt64(target) else { continue }
            tails[target] = tailEnd
            scanBranches(address: target,
                         size: Int(tailEnd - UInt64(target)),
                         fileOffset: fileOffset)
        }
        // Cluster overlapping tails into shared bodies.
        var bodies: [Lifter.Function] = []
        for target in tails.keys.sorted() {
            let tailEnd = tails[target]!
            guard let range = codeRange(of: target) else {
                continue
            }
            let fileOffset = range.raw
                + Int(UInt64(target) - range.start)
            if let last = bodies.last,
               UInt64(target) <= last.end,
               tailEnd - UInt64(last.address) <= 65_536,
               fileOffset == last.fileOffset
                   + Int(target - last.address) {
                let newEnd = max(last.end, tailEnd)
                bodies[bodies.count - 1] = Lifter.Function(
                    address: last.address,
                    size: Int(newEnd - UInt64(last.address)),
                    fileOffset: last.fileOffset)
            } else {
                bodies.append(Lifter.Function(
                    address: target,
                    size: Int(tailEnd - UInt64(target)),
                    fileOffset: fileOffset))
            }
        }
        return GapDiscovery(bodies: bodies,
                            entries: entries.sorted())
    }

    /// Compile all discovered functions to Documents/arm64.o +
    /// arm64-manifest.json. Call OFF the main thread (Deadpool:
    /// 55k functions, tens of MB of native code).
    static func compile(url: URL, info: PeInfo.Info,
                        translated: Translator.Result) -> Result? {
        _ = translated // discovery is the source of truth here
        guard let found = Lifter.discover(url: url, info: info),
              !found.functions.isEmpty else { return nil }
        guard let docs = FileManager.default.urls(
            for: .documentDirectory, in: .userDomainMask).first
        else { return nil }

        // Gap leaf bodies (no .pdata entry) compile alongside
        // the .pdata functions so direct calls to leaves resolve
        // instead of loud-stubbing (beta-90 entry crash).
        let gap = gapDiscovery(data: found.data, info: info,
                               functions: found.functions)
        let allFunctions = found.functions + gap.bodies
        let compiler = Compiler(data: found.data,
                                functions: allFunctions,
                                extraEntries: gap.entries)
        for (index, fn) in found.functions.enumerated() {
            compiler.compileFunction(
                fn, interior: compiler.interiorByFunction[index])
        }
        // .pdata counts are the headline coverage; gap-tail
        // unsupported is reported separately (see Result).
        let pdataSupported = compiler.supported
        let pdataUnsupported = compiler.unsupported
        let pdataPadding = compiler.padding
        let pdataByName = compiler.byName
        for (offset, fn) in gap.bodies.enumerated() {
            compiler.compileFunction(
                fn, interior: compiler.interiorByFunction[
                    found.functions.count + offset])
        }
        let gapUnsupported = compiler.unsupported
            - pdataUnsupported

        let object = machObject(compiler)
        // Link proof: resolve every BRANCH26 against the
        // defined set and measure the worst internal delta
        // vs the +/-128MiB BL/B range (docs/LINK.md).
        var definedOffsets: [String: Int] = [:]
        for symbol in compiler.defined
        where definedOffsets[symbol.name] == nil {
            definedOffsets[symbol.name] = symbol.offset
        }
        var resolvedRelocations = 0
        var runtimeHookRelocations = 0
        var externalSubs = Set<UInt32>()
        var maxBranchDelta = 0
        var outOfRangeRelocations = 0
        for reloc in compiler.relocs {
            switch reloc.target {
            case .helper, .trap:
                runtimeHookRelocations += 1
            case .sub(let address):
                if let target = definedOffsets[reloc.target.symbol] {
                    resolvedRelocations += 1
                    let delta = target - reloc.offset
                    maxBranchDelta = max(maxBranchDelta, abs(delta))
                    if delta < -(1 << 27) || delta > (1 << 27) - 4 {
                        outOfRangeRelocations += 1
                    }
                } else {
                    externalSubs.insert(address)
                }
            }
        }
        let instructions = pdataSupported + pdataUnsupported
        let top = pdataByName
            .sorted { $0.value != $1.value
                ? $0.value > $1.value : $0.key < $1.key }
            .prefix(12)
            .map { NameCount(name: $0.key, count: $0.value) }

        let manifest = """
        {
          "functions": \(found.functions.count),
          "gapFunctions": \(gap.bodies.count),
          "gapEntries": \(gap.entries.count),
          "gapUnsupported": \(gapUnsupported),
          "instructions": \(instructions),
          "supported": \(pdataSupported),
          "unsupported": \(pdataUnsupported),
          "padding": \(pdataPadding),
          "objectBytes": \(object.count),
          "topUnsupported": [\(top.map {
              "{\"name\": \"\($0.name)\", \"count\": \($0.count)}"
          }.joined(separator: ", "))],
          "linkProof": {"relocations": \(compiler.relocs.count), "resolvedInternal": \(resolvedRelocations), "runtimeHookRelocations": \(runtimeHookRelocations), "externalSubSymbols": \(externalSubs.count), "textBytes": \(compiler.code.count), "maxBranchDelta": \(maxBranchDelta), "branchRangeLimit": \(1 << 27), "outOfRangeRelocations": \(outOfRangeRelocations), "linked": false},
          "complete": false,
          "playable": false
        }
        """

        do {
            try object.write(
                to: docs.appendingPathComponent("arm64.o"),
                options: .atomic)
            try Data(manifest.utf8).write(
                to: docs.appendingPathComponent(
                    "arm64-manifest.json"),
                options: .atomic)
        } catch {
            return nil
        }

        return Result(functions: found.functions.count,
                      instructions: instructions,
                      supported: pdataSupported,
                      unsupported: pdataUnsupported,
                      padding: pdataPadding,
                      gapFunctions: gap.bodies.count,
                      gapEntries: gap.entries.count,
                      gapUnsupported: gapUnsupported,
                      objectBytes: object.count,
                      topUnsupported: top,
                      relocations: compiler.relocs.count,
                      resolvedRelocations: resolvedRelocations,
                      runtimeHookRelocations:
                          runtimeHookRelocations,
                      externalSubSymbols: externalSubs.count,
                      textBytes: compiler.code.count,
                      maxBranchDelta: maxBranchDelta,
                      outOfRangeRelocations:
                          outOfRangeRelocations)
    }

    /// MH_OBJECT arm64: one __TEXT,__text section, LC_BUILD_VERSION
    /// (iOS 17), LC_SYMTAB + LC_DYSYMTAB. Defined _sub_ symbols
    /// (extdef), undefined _ppc_call_indirect/_ppc_trap +
    /// external _sub_
    /// reloc targets with no definition. Every call/tail is an
    /// ARM64_RELOC_BRANCH26, pcrel, length 2, extern.
    private static func machObject(_ compiler: Compiler) -> Data {
        let definedNames = Set(compiler.defined.map { $0.name })
        var external = Set<UInt32>()
        for reloc in compiler.relocs {
            if case .sub(let address) = reloc.target,
               !definedNames.contains(reloc.target.symbol) {
                external.insert(address)
            }
        }
        let undefNames = ["_ppc_call_indirect", "_ppc_trap"]
            + external.sorted().map {
                "_sub_" + String(format: "%08x", $0)
            }
        let symbolCount = compiler.defined.count + undefNames.count
        var symbolIndex: [String: Int] = [:]
        for (i, symbol) in compiler.defined.enumerated() {
            symbolIndex[symbol.name] = i
        }
        for (i, name) in undefNames.enumerated() {
            symbolIndex[name] = compiler.defined.count + i
        }

        // String table: leading NUL, then each name + NUL.
        var strtab = Data([0])
        var strx: [String: Int] = [:]
        for name in compiler.defined.map({ $0.name }) + undefNames {
            strx[name] = strtab.count
            strtab.append(contentsOf: Array(name.utf8))
            strtab.append(0)
        }

        // Layout: header + cmds, __text, relocs, symtab, strtab.
        let sizeofcmds = 152 + 24 + 24 + 80
        let textOffset = (32 + sizeofcmds + 15) & ~15
        let textSize = compiler.code.count
        let relocOffset = (textOffset + textSize + 7) & ~7
        let symOffset = relocOffset + compiler.relocs.count * 8
        let strOffset = symOffset + symbolCount * 16

        var out = Data()
        out.reserveCapacity(strOffset + strtab.count)
        func u32(_ v: UInt32) {
            out.append(contentsOf: [
                UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF),
                UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF),
            ])
        }
        func u64(_ v: UInt64) {
            u32(UInt32(v & 0xFFFF_FFFF))
            u32(UInt32(v >> 32))
        }
        func name16(_ s: String) {
            var bytes = Array(s.utf8.prefix(16))
            while bytes.count < 16 { bytes.append(0) }
            out.append(contentsOf: bytes)
        }
        func pad(to offset: Int) {
            while out.count < offset { out.append(0) }
        }

        // mach_header_64
        u32(0xFEED_FACF) // MH_MAGIC_64
        u32(0x0100_000C) // CPU_TYPE_ARM64
        u32(0)           // CPU_SUBTYPE_ARM64_ALL
        u32(1)           // MH_OBJECT
        u32(4)           // ncmds
        u32(UInt32(sizeofcmds))
        u32(0)           // flags
        u32(0)           // reserved

        // LC_SEGMENT_64 (empty segname) + __TEXT,__text section
        u32(0x19); u32(152)
        name16("")
        u64(0)                    // vmaddr
        u64(UInt64(textSize))     // vmsize
        u64(UInt64(textOffset))   // fileoff
        u64(UInt64(textSize))     // filesize
        u32(7); u32(7)            // maxprot / initprot rwx
        u32(1)                    // nsects
        u32(0)                    // flags
        name16("__text")
        name16("__TEXT")
        u64(0)                    // addr
        u64(UInt64(textSize))     // size
        u32(UInt32(textOffset))   // offset
        u32(2)                    // align 2^2
        u32(UInt32(relocOffset))  // reloff
        u32(UInt32(compiler.relocs.count))
        u32(0x8000_0400)          // S_ATTR_PURE/SOME_INSTRUCTIONS
        u32(0); u32(0); u32(0)    // reserved1/2/3

        // LC_BUILD_VERSION: iOS 17
        u32(0x32); u32(24)
        u32(2)                    // PLATFORM_IOS
        u32(0x0011_0000)          // minos 17.0
        u32(0x0011_0000)          // sdk 17.0
        u32(0)                    // ntools

        // LC_SYMTAB
        u32(0x2); u32(24)
        u32(UInt32(symOffset)); u32(UInt32(symbolCount))
        u32(UInt32(strOffset)); u32(UInt32(strtab.count))

        // LC_DYSYMTAB: locals 0, extdef = defined, undef rest
        u32(0xB); u32(80)
        u32(0); u32(0) // ilocalsym, nlocalsym
        u32(0); u32(UInt32(compiler.defined.count))
        u32(UInt32(compiler.defined.count))
        u32(UInt32(undefNames.count))
        for _ in 0..<12 { u32(0) }

        pad(to: textOffset)
        out.append(compiler.code)
        pad(to: relocOffset)
        for reloc in compiler.relocs {
            u32(UInt32(reloc.offset)) // r_address
            // r_info: symbolnum | pcrel<<24 | length(2)<<25
            //         | extern<<27 | ARM64_RELOC_BRANCH26(2)<<28
            let index = symbolIndex[reloc.target.symbol] ?? 0
            u32(UInt32(index) | 1 << 24 | 2 << 25 | 1 << 27
                | 2 << 28)
        }
        // nlist_64 entries: defined first, then undefined.
        for symbol in compiler.defined {
            u32(UInt32(strx[symbol.name] ?? 0))
            out.append(contentsOf: [0x0F, 1, 0, 0]) // N_SECT|N_EXT
            u64(UInt64(symbol.offset))
        }
        for name in undefNames {
            u32(UInt32(strx[name] ?? 0))
            out.append(contentsOf: [0x01, 0, 0, 0]) // N_UNDF|N_EXT
            u64(0)
        }
        out.append(strtab)
        return out
    }
}
