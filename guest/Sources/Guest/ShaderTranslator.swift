import Foundation

/// Xenos shader microcode -> MSL translator skeleton (guest side).
///
/// Honest scope: real decoding of 48-bit control-flow pairs and
/// 96-bit ALU (vector+scalar) / fetch instructions (field layouts
/// per Xenia ucode.h), MSL emission for the common ALU surface.
/// Fetch results come from host helpers `xenos_vfetch` /
/// `xenos_tfetch` that the raster stage has NOT built yet; using
/// them is counted in `unsupported` and flips `ok` to false.
/// Unknown opcodes emit loud comments, never fake results.
/// Mirror of x360/shader.py (tested there with synthetic ucode).
enum ShaderTranslator {
    struct Result {
        var msl: String
        var cfCount: Int
        var execBlocks: Int
        var aluCount: Int
        var fetchCount: Int
        var unsupported: [String]
        var ok: Bool { unsupported.isEmpty }
    }

    private static let cfNames = ["nop", "exec", "exec_end", "cond_exec",
        "cond_exec_end", "cond_exec_pred", "cond_exec_pred_end",
        "loop_start", "loop_end", "cond_call", "return", "cond_jmp",
        "alloc", "cond_exec_pred_clean", "cond_exec_pred_clean_end",
        "mark_vs_fetch_done"]
    private static let vectorNames = ["add", "mul", "max", "min", "seq",
        "sgt", "sge", "sne", "frc", "trunc", "floor", "mad", "cndeq",
        "cndge", "cndgt", "dp4", "dp3", "dp2add", "cube", "max4",
        "setp_eq_push", "setp_ne_push", "setp_gt_push", "setp_ge_push",
        "kill_eq", "kill_gt", "kill_ge", "kill_ne", "dst", "maxa"]
    private static let scalarNames: [Int: String] = [
        0: "adds", 1: "adds_prev", 2: "muls", 3: "muls_prev",
        4: "muls_prev2", 5: "maxs", 6: "mins", 7: "seqs", 8: "sgts",
        9: "sges", 10: "snes", 11: "frcs", 12: "truncs", 13: "floors",
        14: "exp", 15: "logc", 16: "log", 17: "rcpc", 18: "rcpf",
        19: "rcp", 20: "rsqc", 21: "rsqf", 22: "rsq", 23: "maxas",
        24: "maxasf", 25: "subs", 26: "subs_prev", 27: "setp_eq",
        28: "setp_ne", 29: "setp_gt", 30: "setp_ge", 31: "setp_inv",
        32: "setp_pop", 33: "setp_clr", 34: "setp_rstr", 35: "kills_eq",
        36: "kills_gt", 37: "kills_ge", 38: "kills_ne", 39: "kills_one",
        40: "sqrt", 42: "mulsc", 43: "mulsc", 44: "addsc", 45: "addsc",
        46: "subsc", 47: "subsc", 48: "sin", 49: "cos", 50: "retain_prev"]

    private static func bits(_ v: UInt32, _ lo: Int, _ n: Int) -> Int {
        Int((v >> UInt32(lo)) & UInt32((1 << n) - 1))
    }

    private struct CF {
        var index: Int; var opcode: Int; var address = 0; var count = 0
        var sequence = 0; var boolAddress = 0; var condition = false
        var loopId = 0; var allocType = 0; var allocSize = 0
        var unconditional = false; var predicated = false
    }

    private static func unpackCF(_ d: [UInt32]) -> [CF] {
        var out: [CF] = []
        var base = 0
        while base + 2 < d.count {
            let halves: [(UInt32, UInt32)] = [
                (d[base], d[base + 1] & 0xFFFF),
                ((d[base + 1] >> 16) | ((d[base + 2] & 0xFFFF) << 16),
                 d[base + 2] >> 16)]
            for (w0, w1) in halves {
                let op = bits(w1, 12, 4)
                var cf = CF(index: out.count, opcode: op)
                if [1, 2, 3, 4, 5, 6, 13, 14].contains(op) {
                    cf.address = bits(w0, 0, 12)
                    cf.count = bits(w0, 12, 3) + 1
                    cf.sequence = bits(w0, 16, 12)
                    cf.boolAddress = bits(w1, 2, 8)
                    cf.condition = bits(w1, 10, 1) == 1
                } else if op == 7 || op == 8 {
                    cf.address = bits(w0, 0, 13)
                    cf.loopId = bits(w0, 16, 5)
                    cf.condition = bits(w1, 10, 1) == 1
                } else if op == 9 || op == 11 {
                    cf.address = bits(w0, 0, 13)
                    cf.unconditional = bits(w0, 13, 1) == 1
                    cf.predicated = bits(w0, 14, 1) == 1
                    cf.boolAddress = bits(w1, 2, 8)
                    cf.condition = bits(w1, 10, 1) == 1
                } else if op == 12 {
                    cf.allocSize = bits(w0, 0, 3)
                    cf.allocType = bits(w1, 9, 2)
                }
                out.append(cf)
            }
            base += 3
        }
        return out
    }

    /// CF and ALU/fetch share 3-dword slot numbering; walk reachable
    /// CF only, never misread ALU dwords as control flow.
    private static func reachableCF(_ d: [UInt32]) -> [CF] {
        let raw = unpackCF(d)
        var seen: [Int: CF] = [:]
        var queue = [0]
        while let i = queue.popLast() {
            if seen[i] != nil || i < 0 || i >= raw.count { continue }
            let cf = raw[i]
            seen[i] = cf
            if cf.opcode == 2 || cf.opcode == 10 { continue }
            queue.append(i + 1)
            if [7, 8, 9, 11].contains(cf.opcode) { queue.append(cf.address) }
        }
        return seen.keys.sorted().map { seen[$0]! }
    }

    static func translate(dwords: [UInt32], pixel: Bool) -> Result {
        var unsupported: [String] = []
        var execBlocks = 0, aluCount = 0, fetchCount = 0
        let cfs = reachableCF(dwords)
        var body: [String] = []
        let comp = Array("xyzw")

        func operand(_ w0: UInt32, _ w1: UInt32, _ w2: UInt32,
                     _ i: Int) -> String {
            let isTemp = bits(w2, 31 - i, 1) == 1
            let reg = bits(w2, 16 - 8 * i, 8)
            let swiz = bits(w1, 16 - 8 * i, 8)
            let negate = bits(w1, 26 - i, 1) == 1
            let base: String
            if isTemp {
                let idx = reg & 0x40 != 0
                    ? "r[(\(reg & 0x3F) + aL) & 63]" : "r[\(reg & 0x3F)]"
                base = reg & 0x80 != 0 ? "abs(\(idx))" : idx
            } else {
                let const0 = bits(w1, 31, 1) == 1
                let const1 = bits(w1, 30, 1) == 1
                let temps = (0..<3).map { bits(w2, 31 - $0, 1) == 1 }
                let addressed = i == 0 ? const0
                    : (i == 1 ? (temps[0] ? const0 : const1)
                       : ((temps[0] && temps[1]) ? const0 : const1))
                let rel = bits(w1, 29, 1) == 1 ? "a0" : "aL"
                let idx = addressed
                    ? "c[clamp(\(reg) + \(rel), 0, 255)]" : "c[\(reg)]"
                base = bits(w0, 7, 1) == 1 ? "abs(\(idx))" : idx
            }
            let parts = (0..<4).map { c in
                "\(base).\(comp[((swiz >> (2 * c)) + c) & 3])"
            }
            let expr = "float4(\(parts.joined(separator: ", ")))"
            return negate ? "(-\(expr))" : expr
        }

        func exportTarget(_ dest: Int) -> String? {
            if pixel {
                return dest < 4 ? "out_color[\(dest)]" : nil
            }
            if dest < 16 { return "out_interp[\(dest)]" }
            return dest == 62 ? "out_position" : nil
        }

        func store(_ dest: Int, _ rel: Bool, _ export: Bool, _ mask: Int,
                   _ value: String, _ clamp: Bool,
                   _ predicated: Bool, _ predCond: Bool,
                   into lines: inout [String]) {
            if mask == 0 { return }
            let target: String
            if export {
                guard let t = exportTarget(dest) else {
                    unsupported.append("export\(dest)")
                    lines.append("// UNSUPPORTED export \(dest)")
                    return
                }
                target = t
            } else {
                target = rel ? "r[(\(dest) + aL) & 63]" : "r[\(dest)]"
            }
            let comps = String((0..<4).filter { mask & (1 << $0) != 0 }
                .map { comp[$0] })
            let val = clamp ? "saturate(\(value))" : value
            var stmt = "\(target).\(comps) = \(val).\(comps);"
            if predicated {
                stmt = "if (\(predCond ? "p0" : "!p0")) { \(stmt) }"
            }
            lines.append(stmt)
        }

        func alu(_ w: [UInt32], _ addr: Int) -> [String] {
            aluCount += 1
            let (w0, w1, w2) = (w[0], w[1], w[2])
            let vop = bits(w2, 24, 5), sop = bits(w0, 26, 6)
            let vname = vop < vectorNames.count ? vectorNames[vop] : nil
            let sname = scalarNames[sop]
            var lines = ["// @\(addr) \(vname ?? "vec?") + \(sname ?? "scalar?")"]
            let s = (0..<3).map { operand(w0, w1, w2, $0) }
            let vexpr: String
            switch vname {
            case "add": vexpr = "(\(s[0]) + \(s[1]))"
            case "mul": vexpr = "(\(s[0]) * \(s[1]))"
            case "max", "maxa": vexpr = "max(\(s[0]), \(s[1]))"
            case "min": vexpr = "min(\(s[0]), \(s[1]))"
            case "seq": vexpr = "float4(\(s[0]) == \(s[1]))"
            case "sgt": vexpr = "float4(\(s[0]) > \(s[1]))"
            case "sge": vexpr = "float4(\(s[0]) >= \(s[1]))"
            case "sne": vexpr = "float4(\(s[0]) != \(s[1]))"
            case "frc": vexpr = "fract(\(s[0]))"
            case "trunc": vexpr = "trunc(\(s[0]))"
            case "floor": vexpr = "floor(\(s[0]))"
            case "mad": vexpr = "(\(s[0]) * \(s[1]) + \(s[2]))"
            case "cndeq": vexpr = "select(\(s[2]), \(s[1]), \(s[0]) == 0)"
            case "cndge": vexpr = "select(\(s[2]), \(s[1]), \(s[0]) >= 0)"
            case "cndgt": vexpr = "select(\(s[2]), \(s[1]), \(s[0]) > 0)"
            case "dp4": vexpr = "float4(dot(\(s[0]), \(s[1])))"
            case "dp3": vexpr = "float4(dot(\(s[0]).xyz, \(s[1]).xyz))"
            case "dp2add":
                vexpr = "float4(dot(\(s[0]).xy, \(s[1]).xy) + \(s[2]).x)"
            case "max4":
                vexpr = "float4(max(max(\(s[0]).x, \(s[0]).y), "
                    + "max(\(s[0]).z, \(s[0]).w)))"
            case "dst":
                vexpr = "float4(1, \(s[0]).y * \(s[1]).y, \(s[0]).z, \(s[1]).w)"
            default:
                unsupported.append(vname ?? "vector\(vop)")
                vexpr = "float4(0) /* UNSUPPORTED \(vname ?? "vec") */"
            }
            lines.append("float4 vt = \(vexpr);")
            // Scalar operand a/b from src3 W/X swizzled components.
            let swiz = bits(w1, 0, 8)
            let sa = "\(s[2]).\(comp[((swiz >> 6) + 3) & 3])"
            let sb = "\(s[2]).\(comp[swiz & 3])"
            switch sname {
            case "adds": lines.append("float st = (\(sa) + \(sb));")
            case "adds_prev": lines.append("float st = (\(sa) + ps);")
            case "muls": lines.append("float st = (\(sa) * \(sb));")
            case "muls_prev": lines.append("float st = (\(sa) * ps);")
            case "maxs", "maxas", "maxasf":
                lines.append("float st = max(\(sa), \(sb));")
                if sname == "maxas" {
                    lines.append("a0 = int(clamp(floor(\(sa) + 0.5), -256, 255));")
                } else if sname == "maxasf" {
                    lines.append("a0 = int(clamp(floor(\(sa)), -256, 255));")
                }
            case "mins": lines.append("float st = min(\(sa), \(sb));")
            case "seqs": lines.append("float st = float(\(sa) == 0);")
            case "sgts": lines.append("float st = float(\(sa) > 0);")
            case "sges": lines.append("float st = float(\(sa) >= 0);")
            case "snes": lines.append("float st = float(\(sa) != 0);")
            case "frcs": lines.append("float st = fract(\(sa));")
            case "truncs": lines.append("float st = trunc(\(sa));")
            case "floors": lines.append("float st = floor(\(sa));")
            case "exp": lines.append("float st = exp2(\(sa));")
            case "log", "logc": lines.append("float st = log2(\(sa));")
            case "rcp", "rcpc", "rcpf":
                lines.append("float st = (1.0 / \(sa));")
            case "rsq", "rsqc", "rsqf":
                lines.append("float st = rsqrt(\(sa));")
            case "subs": lines.append("float st = (\(sa) - \(sb));")
            case "subs_prev": lines.append("float st = (\(sa) - ps);")
            case "sqrt": lines.append("float st = sqrt(\(sa));")
            case "sin": lines.append("float st = sin(\(sa));")
            case "cos": lines.append("float st = cos(\(sa));")
            case "retain_prev": lines.append("float st = ps;")
            case "setp_eq", "setp_ne", "setp_gt", "setp_ge",
                 "setp_inv", "setp_pop", "setp_clr", "setp_rstr":
                let cond = ["setp_eq": "\(sa) == 0", "setp_ne": "\(sa) != 0",
                            "setp_gt": "\(sa) > 0", "setp_ge": "\(sa) >= 0",
                            "setp_inv": "\(sa) == 1",
                            "setp_pop": "\(sa) - 1 <= 0",
                            "setp_clr": "false",
                            "setp_rstr": "\(sa) == 0"][sname!]!
                lines.append("p0 = (\(cond));")
                lines.append("float st = select(1.0, 0.0, \(cond));")
            case "kills_eq", "kills_gt", "kills_ge", "kills_ne", "kills_one":
                let cond = ["kills_eq": "\(sa) == 0",
                            "kills_gt": "\(sa) > 0",
                            "kills_ge": "\(sa) >= 0",
                            "kills_ne": "\(sa) != 0",
                            "kills_one": "\(sa) == 1"][sname!]!
                lines.append("if (\(cond)) { killed = true; }")
                lines.append("float st = select(0.0, 1.0, \(cond));")
            default:
                unsupported.append(sname ?? "scalar\(sop)")
                lines.append("float st = 0; // UNSUPPORTED \(sname ?? "scalar")")
            }
            let vdest = bits(w0, 0, 6), sdest = bits(w0, 8, 6)
            let vmask = bits(w0, 16, 4), smask = bits(w0, 20, 4)
            let predicated = bits(w1, 28, 1) == 1
            let predCond = bits(w1, 27, 1) == 1
            if bits(w0, 15, 1) == 1 {  // export
                store(vdest, false, true, vmask & ~smask, "vt",
                      bits(w0, 24, 1) == 1, predicated, predCond, into: &lines)
                lines.append("float4 st4 = float4(st);")
                store(vdest, false, true, smask & ~vmask, "st4",
                      bits(w0, 25, 1) == 1, predicated, predCond, into: &lines)
                if vmask & smask != 0 {
                    lines.append("float4 one4 = float4(1);")
                    store(vdest, false, true, vmask & smask, "one4",
                          false, predicated, predCond, into: &lines)
                }
                let neither = (~(vmask | smask)) & 0xF
                if neither != 0 && bits(w0, 14, 1) == 1 {
                    lines.append("float4 zero4 = float4(0);")
                    store(vdest, false, true, neither, "zero4",
                          false, predicated, predCond, into: &lines)
                }
            } else {
                store(vdest, bits(w0, 6, 1) == 1, false, vmask, "vt",
                      bits(w0, 24, 1) == 1, predicated, predCond, into: &lines)
                lines.append("float4 st4 = float4(st);")
                store(sdest, bits(w0, 14, 1) == 1, false, smask, "st4",
                      bits(w0, 25, 1) == 1, predicated, predCond, into: &lines)
            }
            if sname != "retain_prev" { lines.append("ps = st;") }
            return lines
        }

        func fetch(_ w: [UInt32], _ addr: Int) -> [String] {
            fetchCount += 1
            let op = bits(w[0], 0, 5)
            let src = bits(w[0], 5, 6), dest = bits(w[0], 12, 6)
            var lines = ["// @\(addr) fetch\(op)"]
            let expr: String
            if op == 0 {
                unsupported.append("vfetch-host")
                let slot = bits(w[0], 20, 5) * 3 + bits(w[0], 25, 2)
                var off = bits(w[2], 8, 23)
                if off & (1 << 22) != 0 { off -= 1 << 23 }
                expr = "xenos_vfetch(\(slot), r[\(src)], "
                    + "\(bits(w[1], 16, 6)), \(bits(w[2], 0, 8)), \(off), "
                    + "\(bits(w[1], 30, 1) == 1))"
            } else if op == 1 {
                unsupported.append("tfetch-host")
                expr = "xenos_tfetch(\(bits(w[0], 20, 5)), r[\(src)], "
                    + "\(bits(w[2], 16, 2)))"
            } else if op == 24 {
                return ["lod = r[\(src)].x;"]
            } else {
                unsupported.append("fetch\(op)")
                expr = "float4(0)"
            }
            lines.append("float4 ft = \(expr);")
            let dstSwiz = bits(w[1], 0, 12)
            for c in 0..<4 {
                let sel = (dstSwiz >> (3 * c)) & 7
                if sel == 7 { continue }
                let val = sel == 4 ? "0" : sel == 5 ? "1" : "ft.\(comp[sel])"
                var stmt = "r[\(dest)].\(comp[c]) = \(val);"
                if bits(w[1], 31, 1) == 1 {
                    stmt = "if (\(bits(w[2], 31, 1) == 1 ? "p0" : "!p0")) { \(stmt) }"
                }
                lines.append(stmt)
            }
            return lines
        }

        for cf in cfs {
            var lines: [String] = []
            let nxt = cf.index + 1
            if [1, 2, 3, 4, 5, 6, 13, 14].contains(cf.opcode) {
                execBlocks += 1
                var guardExpr: String? = nil
                if [3, 4, 13, 14].contains(cf.opcode) {
                    guardExpr = cf.condition
                        ? "bool_const(\(cf.boolAddress))"
                        : "!bool_const(\(cf.boolAddress))"
                } else if cf.opcode == 5 || cf.opcode == 6 {
                    guardExpr = cf.condition ? "p0" : "!p0"
                }
                var inner: [String] = []
                for k in 0..<cf.count {
                    let addr = cf.address + k
                    let seq = (cf.sequence >> (2 * k)) & 3
                    let base = addr * 3
                    if base + 2 >= dwords.count {
                        unsupported.append("exec-oob@\(addr)")
                        inner.append("// UNSUPPORTED exec oob @\(addr)")
                        continue
                    }
                    let w = Array(dwords[base..<(base + 3)])
                    inner.append(contentsOf: seq & 1 == 1
                        ? fetch(w, addr) : alu(w, addr))
                }
                if let g = guardExpr {
                    lines.append("if (\(g)) {")
                    lines.append(contentsOf: inner.map { "    " + $0 })
                    lines.append("}")
                } else {
                    lines.append(contentsOf: inner)
                }
                if [2, 4, 6, 14].contains(cf.opcode) {
                    lines.append(guardExpr == nil
                        ? "pc = -1;"
                        : "pc = (\(guardExpr!)) ? -1 : \(nxt);")
                } else {
                    lines.append("pc = \(nxt);")
                }
            } else if cf.opcode == 0 || cf.opcode == 15 {
                lines.append("pc = \(nxt); // \(cfNames[cf.opcode])")
            } else if cf.opcode == 12 {
                lines.append("pc = \(nxt); // alloc type=\(cf.allocType) size=\(cf.allocSize)")
            } else if cf.opcode == 7 {
                lines.append("loop_push(\(cf.loopId)); pc = \(nxt);")
            } else if cf.opcode == 8 {
                lines.append("pc = loop_next(\(cf.loopId)) ? \(cf.address) : \(nxt);")
            } else if cf.opcode == 9 || cf.opcode == 11 {
                var cond = cf.unconditional ? "true"
                    : cf.predicated ? "p0" : "bool_const(\(cf.boolAddress))"
                if !cf.unconditional && !cf.condition { cond = "!(\(cond))" }
                if cf.opcode == 9 {
                    lines.append("if (\(cond)) { call_push(\(nxt)); pc = \(cf.address); } else { pc = \(nxt); }")
                } else {
                    lines.append("pc = (\(cond)) ? \(cf.address) : \(nxt);")
                }
            } else if cf.opcode == 10 {
                lines.append("pc = call_pop();")
            } else {
                unsupported.append(cfNames[cf.opcode])
                lines.append("pc = -1; // UNSUPPORTED \(cfNames[cf.opcode])")
            }
            body.append("        case \(cf.index): { // \(cfNames[cf.opcode])")
            body.append(contentsOf: lines.map { "            " + $0 })
            body.append("            break; }")
        }

        let kind = pixel ? "fragment" : "vertex"
        let name = pixel ? "xenos_ps" : "xenos_vs"
        var msl = """
        // Generated by AppleX360 Xenos shader translator skeleton.
        // HONEST: fetch helpers + raster/EDRAM not built.
        #include <metal_stdlib>
        using namespace metal;
        struct XenosUniforms { float4 c[256]; uint4 bools[2]; uint4 loops[8]; };
        float4 xenos_vfetch(int slot, float4 index, int format, int stride, int offset, bool mini);
        float4 xenos_tfetch(int slot, float4 coord, int dimension);
        \(kind) float4 \(name)(
        """
        if pixel {
            msl += """
                float4 interp [[stage_in]],
                constant XenosUniforms &u [[buffer(0)]]) {
                float4 out_color[4] = {float4(0), float4(0), float4(0), float4(0)};
            """
        } else {
            msl += """
                uint vid [[vertex_id]],
                constant XenosUniforms &u [[buffer(0)]]) {
                float4 out_interp[16];
                for (int i = 0; i < 16; i++) out_interp[i] = float4(0);
                float4 out_position = float4(0, 0, 0, 1);
            """
        }
        msl += """

            float4 r[64];
            for (int i = 0; i < 64; i++) r[i] = float4(0);
            float4 c[256];
            for (int i = 0; i < 256; i++) c[i] = u.c[i];
            bool p0 = false; float ps = 0; int a0 = 0; int aL = 0;
            float lod = 0; bool killed = false;
            int call_stack[4] = {-1, -1, -1, -1}; int call_depth = 0;
            int loop_iter[4] = {0, 0, 0, 0}; int loop_depth = 0;
        #define bool_const(n) ((u.bools[(n) >> 7][((n) >> 5) & 3] >> ((n) & 31)) & 1u)
        #define call_push(x) do { if (call_depth < 4) call_stack[call_depth++] = (x); } while (0)
        #define call_pop() (call_depth > 0 ? call_stack[--call_depth] : -1)
        #define loop_push(id) do { if (loop_depth < 4) loop_iter[loop_depth++] = 0; aL = int(u.loops[(id) >> 2][(id) & 3] >> 8) & 0xff; } while (0)
        #define loop_next(id) (++loop_iter[loop_depth - 1] < int(u.loops[(id) >> 2][(id) & 3] & 0xff))
        """
        msl += pixel ? "\n    r[0] = interp;\n" : "\n    r[0].x = float(vid);\n"
        msl += "    int pc = 0;\n"
        msl += "    for (int guard = 0; guard < 100000 && pc >= 0; guard++) {\n"
        msl += "        switch (pc) {\n"
        msl += body.joined(separator: "\n") + "\n"
        msl += "        default: pc = -1; break;\n        }\n    }\n"
        msl += pixel
            ? "    if (killed) discard_fragment();\n    return out_color[0];\n}\n"
            : "    return out_position;\n}\n"
        return Result(msl: msl, cfCount: cfs.count, execBlocks: execBlocks,
                      aluCount: aluCount, fetchCount: fetchCount,
                      unsupported: unsupported)
    }
}
