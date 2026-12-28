import Foundation

/// On-device PPC -> AArch64 direct backend (integer core, v1).
///
/// Swift mirror of the Python ARM64 backend: literal
/// instruction-by-instruction translation of every `.pdata`
/// function (Lifter.discover) to AArch64 machine code, emitted as
/// a Mach-O relocatable object (Documents/arm64.o) plus
/// Documents/arm64-manifest.json. This is the Compile stage's
/// first real output — there is no clang on iOS, so the backend
/// encodes instructions itself.
///
/// Honest scope: integer core only (see decode). FPU, VMX128,
/// carry forms, rld, traps, privileged and everything else are
/// counted unsupported and emit BRK — loud if ever executed,
/// never a silent miscompile. Even at 0 unsupported the object
/// is NOT a playable build: runtime/HLE are not native-linked
/// against it yet, so Compile stays orange. complete/playable
/// are false in the manifest, always, for v1.
///
/// ABI (matches Translator.swift's PPCContext layout):
///   sub_XXXXXXXX(ctx x0, base x1)
///   x19 = ctx, x20 = base (callee-saved, saved in prologue)
///   x8-x17 scratch; guest registers are memory-resident:
///   r[i] at ctx+i*8, f at 256, vr at 512, lr 2560, ctr 2568,
///   cr 2576, xer 2580 (CR0 LT/GT/EQ = field bits 8/4/2 + SO;
///   XER CA = bit 29).
/// External calls set guest LR = pc+4, x0=ctx, x1=base and BL
/// through an ARM64_RELOC_BRANCH26 relocation to _sub_<target>;
/// tail branches restore the frame and B through the same
/// relocation. Indirect branches call _ppc_call_indirect
/// (ctx, base, uint32 target), mirroring the C translator.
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
        let objectBytes: Int
        let topUnsupported: [NameCount]
        var percent: Int {
            instructions > 0 ? supported * 100 / instructions : 0
        }
    }

    // PPCContext offsets (Translator.swift preamble layout).
    private static let lrOffset = 2560
    private static let ctrOffset = 2568
    private static let crOffset = 2576
    private static let xerOffset = 2580

    private enum RelocTarget {
        case helper
        case sub(UInt32)
        var symbol: String {
            switch self {
            case .helper: return "_ppc_call_indirect"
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

        func epilogue() {
            e(0xA941_53F3) // ldp x19, x20, [sp, #16]
            e(0xA8C2_7BFD) // ldp x29, x30, [sp], #32
            e(0xD65F_03C0) // ret
        }

        func setGuestLR(_ pc: UInt32) {
            movImm(8, UInt64(pc &+ 4))
            storeCtxX(8, Arm64Backend.lrOffset)
        }

        /// x0=ctx, x1=base, BL reloc (external call).
        func callReloc(_ target: RelocTarget) {
            rr(0xAA00_0000, 0, 31, 19) // mov x0, x19
            rr(0xAA00_0000, 1, 31, 20) // mov x1, x20
            relocs.append((words.count, target))
            e(0x9400_0000) // bl (relocated)
        }

        /// x0=ctx, x1=base, restore frame, B reloc (tail call).
        func tailReloc(_ target: RelocTarget) {
            rr(0xAA00_0000, 0, 31, 19)
            rr(0xAA00_0000, 1, 31, 20)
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
        var code = Data()
        var relocs: [Reloc] = []
        var defined: [(name: String, offset: Int)] = []
        var supported = 0
        var unsupported = 0
        var padding = 0
        var byName: [String: Int] = [:]

        init(data: Data, functions: [Lifter.Function]) {
            self.data = data
            self.entrySet = Set(functions.map { $0.address })
        }

        func be32(_ offset: Int) -> UInt32 {
            UInt32(data[offset]) << 24 | UInt32(data[offset + 1]) << 16
                | UInt32(data[offset + 2]) << 8
                | UInt32(data[offset + 3])
        }

        func compileFunction(_ fn: Lifter.Function) {
            let em = Emitter()
            let baseOffset = code.count
            em.e(0xA9BE_7BFD) // stp x29, x30, [sp, #-32]!
            em.e(0x9100_03FD) // add x29, sp, #0
            em.e(0xA901_53F3) // stp x19, x20, [sp, #16]
            em.rr(0xAA00_0000, 19, 31, 0) // mov x19, x0 (ctx)
            em.rr(0xAA00_0000, 20, 31, 1) // mov x20, x1 (base)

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
            em.epilogue() // fall off the end = return
            em.finish()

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
            defined.append(("_sub_"
                            + String(format: "%08x", fn.address),
                            baseOffset))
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
        /// Intra-function: jump label. External call: guest LR +
        /// BL reloc. External tail: frame restore + B reloc.
        /// Intra-function call to a non-entry target is
        /// unsupported in v1 (BRK) unless the target is a known
        /// function entry, which takes the external-call path.
        func branchAction(_ em: Emitter, target: UInt32, lk: Bool,
                          pc: UInt32, fn: Lifter.Function,
                          name: String) -> Outcome {
            let inside = UInt64(target) >= UInt64(fn.address)
                && UInt64(target) < fn.end
            if lk {
                if inside && !entrySet.contains(target) {
                    em.e(0xD420_0000) // brk
                    return .unsupported(name)
                }
                em.setGuestLR(pc)
                em.callReloc(.sub(target))
            } else if inside {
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
            em.e(0xD420_0000) // brk: loud, never silent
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
            if op == 0 {
                // Nonzero op0 is data embedded in .pdata ranges
                // (jump tables / constants), counted with padding
                // like Translator; BRK if ever executed.
                em.e(0xD420_0000)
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
            case 19: // bclr / blr / bcctr / bctr / bctrl
                let xo = Int((word >> 1) & 0x3FF)
                let bo = rt
                let bi = ra
                let lk = word & 1 != 0
                guard xo == 16 || xo == 528 else {
                    return unsupported(em, "op19-xo\(xo)")
                }
                if xo == 16 && bo == 20 && !lk {
                    em.epilogue() // blr: return to host caller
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
                return decodeOp31(em, word: word, rt: rt, ra: ra,
                                  rb: rb)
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

        func decodeOp31(_ em: Emitter, word: UInt32, rt: Int,
                        ra: Int, rb: Int) -> Outcome {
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
                case 75: // mulhw
                    em.e(0x9340_7C00 | 8 << 5 | 8) // sxtw
                    em.e(0x9340_7C00 | 9 << 5 | 9)
                    em.rr(0x9B40_7C00, 8, 8, 9) // smulh
                    em.ubfx(8, 8, 0, 32)
                case 11: // mulhwu
                    em.ubfx(8, 8, 0, 32)
                    em.ubfx(9, 9, 0, 32)
                    em.rr(0x9BC0_7C00, 8, 8, 9) // umulh
                    em.ubfx(8, 8, 0, 32)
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
            case 233, 489, 457: // mulld / divd / divdu
                em.loadG(8, ra)
                em.loadG(9, rb)
                if xo == 233 {
                    em.rr(0x9B00_7C00, 8, 8, 9) // mul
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
                 534, 790, 662, 918:
                // indexed lwzx/stwx/lbzx/stbx/lhzx/sthx/lhax +
                // byte-reversed lwbrx/lhbrx/stwbrx/sthbrx
                let size = (xo == 23 || xo == 151
                            || xo == 534 || xo == 662) ? 4
                    : (xo == 87 || xo == 215) ? 1 : 2
                let isLoad = [23, 87, 279, 343, 534, 790].contains(xo)
                let reverse = xo >= 534
                eaIndexed(em, ra: ra, rb: rb)
                if isLoad {
                    memLoad(em, size: size, sext: xo == 343,
                            reverse: reverse, rt: rt)
                } else {
                    memStore(em, size: size, reverse: reverse,
                             rt: rt)
                }
                return .ok
            case 339, 467: // mflr/mtlr/mfctr/mtctr only
                let spr = (rb << 5) | ra
                guard spr == 8 || spr == 9 else {
                    return unsupported(
                        em, xo == 339 ? "mfspr" : "mtspr")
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
            default:
                return unsupported(em, Self.op31Name(xo))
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
                73: "mulhd", 9: "mulhdu",
                144: "mtcrf",
                778: "addo", 552: "subfo", 616: "nego",
                747: "mullwo", 1003: "divwo", 971: "divwuo",
                745: "mulldo", 1001: "divdo", 969: "divduo",
                55: "lwzux", 119: "lbzux", 183: "stwux",
                247: "stbux", 311: "lhzux", 439: "sthux",
                375: "lhaux",
                21: "ldx", 53: "ldux", 149: "stdx", 181: "stdux",
                341: "lwax", 532: "ldbrx", 660: "stdbrx",
            ]
            return names[xo] ?? "op31-xo\(xo)"
        }
    }

    // MARK: - Mach-O object + manifest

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

        let compiler = Compiler(data: found.data,
                                functions: found.functions)
        for fn in found.functions {
            compiler.compileFunction(fn)
        }

        let object = machObject(compiler)
        let instructions = compiler.supported + compiler.unsupported
        let top = compiler.byName
            .sorted { $0.value != $1.value
                ? $0.value > $1.value : $0.key < $1.key }
            .prefix(12)
            .map { NameCount(name: $0.key, count: $0.value) }

        let manifest = """
        {
          "functions": \(found.functions.count),
          "instructions": \(instructions),
          "supported": \(compiler.supported),
          "unsupported": \(compiler.unsupported),
          "padding": \(compiler.padding),
          "objectBytes": \(object.count),
          "topUnsupported": [\(top.map {
              "{\"name\": \"\($0.name)\", \"count\": \($0.count)}"
          }.joined(separator: ", "))],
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
                      supported: compiler.supported,
                      unsupported: compiler.unsupported,
                      padding: compiler.padding,
                      objectBytes: object.count,
                      topUnsupported: top)
    }

    /// MH_OBJECT arm64: one __TEXT,__text section, LC_BUILD_VERSION
    /// (iOS 17), LC_SYMTAB + LC_DYSYMTAB. Defined _sub_ symbols
    /// (extdef), undefined _ppc_call_indirect + external _sub_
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
        let undefNames = ["_ppc_call_indirect"]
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
