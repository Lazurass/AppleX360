"""Xenos shader microcode decoder + MSL translator skeleton.

Honest scope: decodes the real encoding (48-bit control-flow pairs,
96-bit ALU vector+scalar pairs, 96-bit fetch instructions; field
layouts per Xenia's ucode.h, BSD) and emits Metal Shading Language
for the common ALU/fetch surface. Fetch results come from host
helpers (`xenos_vfetch` / `xenos_tfetch`) that the raster stage has
NOT built yet — they are declared, counted as unsupported, and the
translation reports ok=False while any are used. Unknown opcodes
emit a loud comment and also flip ok=False. Nothing here renders.

Microcode dwords are host-order uint32 (guest big-endian already
swapped by the loader). A program is CF pairs first; exec blocks
reference ALU/fetch instructions by index (instruction N = dwords
3N..3N+2), with 2 sequence bits per instruction (bit0: fetch).
"""

from dataclasses import dataclass, field

CF_NAMES = ["nop", "exec", "exec_end", "cond_exec", "cond_exec_end",
            "cond_exec_pred", "cond_exec_pred_end", "loop_start",
            "loop_end", "cond_call", "return", "cond_jmp", "alloc",
            "cond_exec_pred_clean", "cond_exec_pred_clean_end",
            "mark_vs_fetch_done"]
EXEC_OPS = {1, 2, 3, 4, 5, 6, 13, 14}
END_OPS = {2, 4, 6, 14}
FETCH_NAMES = {0: "vfetch", 1: "tfetch", 16: "get_border_color_frac",
               17: "get_computed_lod", 18: "get_gradients",
               19: "get_weights", 24: "set_lod", 25: "set_gradients_h",
               26: "set_gradients_v"}
VECTOR_NAMES = ["add", "mul", "max", "min", "seq", "sgt", "sge", "sne",
                "frc", "trunc", "floor", "mad", "cndeq", "cndge",
                "cndgt", "dp4", "dp3", "dp2add", "cube", "max4",
                "setp_eq_push", "setp_ne_push", "setp_gt_push",
                "setp_ge_push", "kill_eq", "kill_gt", "kill_ge",
                "kill_ne", "dst", "maxa"]
SCALAR_NAMES = {0: "adds", 1: "adds_prev", 2: "muls", 3: "muls_prev",
                4: "muls_prev2", 5: "maxs", 6: "mins", 7: "seqs",
                8: "sgts", 9: "sges", 10: "snes", 11: "frcs",
                12: "truncs", 13: "floors", 14: "exp", 15: "logc",
                16: "log", 17: "rcpc", 18: "rcpf", 19: "rcp",
                20: "rsqc", 21: "rsqf", 22: "rsq", 23: "maxas",
                24: "maxasf", 25: "subs", 26: "subs_prev",
                27: "setp_eq", 28: "setp_ne", 29: "setp_gt",
                30: "setp_ge", 31: "setp_inv", 32: "setp_pop",
                33: "setp_clr", 34: "setp_rstr", 35: "kills_eq",
                36: "kills_gt", 37: "kills_ge", 38: "kills_ne",
                39: "kills_one", 40: "sqrt", 42: "mulsc", 43: "mulsc",
                44: "addsc", 45: "addsc", 46: "subsc", 47: "subsc",
                48: "sin", 49: "cos", 50: "retain_prev"}


def _bits(v, lo, n):
    return (v >> lo) & ((1 << n) - 1)


@dataclass
class ControlFlow:
    index: int
    opcode: int
    address: int = 0
    count: int = 0
    sequence: int = 0
    bool_address: int = 0
    condition: bool = False
    loop_id: int = 0
    alloc_type: int = 0
    alloc_size: int = 0
    unconditional: bool = False
    predicated: bool = False
    address_mode: int = 0  # 0 = aL-relative, 1 = a0-absolute

    @property
    def name(self):
        return CF_NAMES[self.opcode] if self.opcode < 16 else "cf?"


def unpack_cf(dwords):
    """Yield ControlFlow from packed 48-bit pairs (3 dwords = 2 CF)."""
    out = []
    for base in range(0, len(dwords) - 2, 3):
        d0, d1, d2 = dwords[base:base + 3]
        halves = [(d0, d1 & 0xFFFF),
                  ((d1 >> 16) | ((d2 & 0xFFFF) << 16), d2 >> 16)]
        for w0, w1 in halves:
            op = _bits(w1, 12, 4)
            cf = ControlFlow(index=len(out), opcode=op,
                             address_mode=_bits(w1, 11, 1))
            if op in EXEC_OPS:
                cf.address = _bits(w0, 0, 12)
                cf.count = _bits(w0, 12, 3) + 1
                cf.sequence = _bits(w0, 16, 12)
                if op in (3, 4, 13, 14):
                    cf.bool_address = _bits(w1, 2, 8)
                    cf.condition = bool(_bits(w1, 10, 1))
                elif op in (5, 6):
                    cf.condition = bool(_bits(w1, 10, 1))
            elif op in (7, 8):  # loop start/end
                cf.address = _bits(w0, 0, 13)
                cf.loop_id = _bits(w0, 16, 5)
                cf.condition = bool(_bits(w1, 10, 1))
            elif op in (9, 11):  # cond call/jmp
                cf.address = _bits(w0, 0, 13)
                cf.unconditional = bool(_bits(w0, 13, 1))
                cf.predicated = bool(_bits(w0, 14, 1))
                cf.bool_address = _bits(w1, 2, 8)
                cf.condition = bool(_bits(w1, 10, 1))
            elif op == 12:  # alloc
                cf.alloc_size = _bits(w0, 0, 3)
                cf.alloc_type = _bits(w1, 9, 2)
            out.append(cf)
    return out


@dataclass
class Alu:
    vector_opcode: int
    scalar_opcode: int
    vector_dest: int
    scalar_dest: int
    vector_mask: int
    scalar_mask: int
    export: bool
    predicated: bool
    pred_condition: bool
    vector_clamp: bool
    scalar_clamp: bool
    vector_dest_rel: bool
    scalar_dest_rel: bool
    abs_constants: bool
    src_reg: list
    src_is_temp: list
    src_swizzle: list
    src_negate: list
    const_addressed: list  # per operand, only meaningful for consts
    const_a0: bool         # addressed via a0 (else aL)


def decode_alu(w0, w1, w2):
    src_is_temp = [bool(_bits(w2, 31 - i, 1)) for i in range(3)]
    const0 = bool(_bits(w1, 31, 1))
    const1 = bool(_bits(w1, 30, 1))
    addressed = [const0,
                 const0 if src_is_temp[0] else const1,
                 const0 if (src_is_temp[0] and src_is_temp[1]) else const1]
    return Alu(
        vector_opcode=_bits(w2, 24, 5), scalar_opcode=_bits(w0, 26, 6),
        vector_dest=_bits(w0, 0, 6), scalar_dest=_bits(w0, 8, 6),
        # w0: vdest6 vrel1 abs1 sdest6 srel1 export1 vmask4
        #     smask4 vclamp1 sclamp1 scalar_opc6
        vector_mask=_bits(w0, 16, 4), scalar_mask=_bits(w0, 20, 4),
        export=bool(_bits(w0, 15, 1)),
        predicated=bool(_bits(w1, 28, 1)),
        pred_condition=bool(_bits(w1, 27, 1)),
        vector_clamp=bool(_bits(w0, 24, 1)),
        scalar_clamp=bool(_bits(w0, 25, 1)),
        vector_dest_rel=bool(_bits(w0, 6, 1)),
        scalar_dest_rel=bool(_bits(w0, 14, 1)),
        abs_constants=bool(_bits(w0, 7, 1)),
        src_reg=[_bits(w2, 16, 8), _bits(w2, 8, 8), _bits(w2, 0, 8)],
        src_is_temp=src_is_temp,
        src_swizzle=[_bits(w1, 16, 8), _bits(w1, 8, 8), _bits(w1, 0, 8)],
        src_negate=[bool(_bits(w1, 26 - i, 1)) for i in range(3)],
        const_addressed=addressed, const_a0=bool(_bits(w1, 29, 1)))




@dataclass
class Fetch:
    opcode: int
    src: int
    dest: int
    dest_swizzle: int
    src_swizzle: int
    const_index: int
    predicated: bool
    pred_condition: bool
    dest_rel: bool
    src_rel: bool
    is_mini: bool = False
    format: int = 0
    stride: int = 0
    offset: int = 0
    dimension: int = 0

    @property
    def name(self):
        return FETCH_NAMES.get(self.opcode, f"fetch{self.opcode}")


def decode_fetch(w0, w1, w2):
    op = _bits(w0, 0, 5)
    f = Fetch(opcode=op, src=_bits(w0, 5, 6), dest=_bits(w0, 12, 6),
              dest_swizzle=_bits(w1, 0, 12), src_swizzle=_bits(w0, 26, 6),
              const_index=_bits(w0, 20, 5),
              predicated=bool(_bits(w1, 31, 1)),
              pred_condition=bool(_bits(w2, 31, 1)),
              dest_rel=bool(_bits(w0, 18, 1)),
              src_rel=bool(_bits(w0, 11, 1)))
    if op == 0:  # vfetch
        # const_index:5 at 20, const_index_sel:2 at 25; vfetch
        # src_swiz is 2 bits at 30 (tfetch: 6 bits at 26).
        f.const_index = _bits(w0, 20, 5) * 3 + _bits(w0, 25, 2)
        f.src_swizzle = _bits(w0, 30, 2)
        f.format = _bits(w1, 16, 6)
        f.is_mini = bool(_bits(w1, 30, 1))
        f.stride = _bits(w2, 0, 8)
        off = _bits(w2, 8, 23)
        f.offset = off - (1 << 23) if off & (1 << 22) else off
    elif op == 1:
        f.dimension = _bits(w2, 16, 2)
    return f


@dataclass
class Stats:
    cf: int = 0
    exec_blocks: int = 0
    alu: int = 0
    fetch: int = 0
    unsupported: list = field(default_factory=list)

    @property
    def ok(self):
        return not self.unsupported


COMP = "xyzw"


def _swizzled(swiz, comp):
    return ((swiz >> (2 * comp)) + comp) & 3


class _Emitter:
    def __init__(self, pixel):
        self.pixel = pixel
        self.stats = Stats()
        self.lines = []

    def operand(self, a, i):
        """MSL float4 expression for ALU source i (0-based)."""
        swiz = a.src_swizzle[i]
        if a.src_is_temp[i]:
            reg = a.src_reg[i] & 0x3F
            idx = f"r[({reg} + aL) & 63]" if a.src_reg[i] & 0x40 \
                else f"r[{reg}]"
            base = f"abs({idx})" if a.src_reg[i] & 0x80 else idx
        else:
            reg = a.src_reg[i]
            if a.const_addressed[i]:
                rel = "a0" if a.const_a0 else "aL"
                idx = f"c[clamp({reg} + {rel}, 0, 255)]"
            else:
                idx = f"c[{reg}]"
            base = f"abs({idx})" if a.abs_constants else idx
        comps = [f"{base}.{COMP[_swizzled(swiz, c)]}" for c in range(4)]
        expr = f"float4({', '.join(comps)})"
        return f"(-{expr})" if a.src_negate[i] else expr

    def store(self, dest, dest_rel, export, mask, value, clamp,
              predicated, pred_condition, scalar=False):
        """Emit masked store of float4 `value` (temp var name)."""
        if mask == 0:
            return
        if export:
            target = self.export_target(dest)
            if target is None:
                self.stats.unsupported.append(f"export{dest}")
                self.lines.append(f"// UNSUPPORTED export {dest}")
                return
        elif dest_rel:
            target = f"r[({dest} + aL) & 63]"
        else:
            target = f"r[{dest}]"
        val = f"saturate({value})" if clamp else value
        comps = "".join(COMP[c] for c in range(4) if mask & (1 << c))
        stmt = f"{target}.{comps} = {val}.{comps};"
        if predicated:
            cond = "p0" if pred_condition else "!p0"
            stmt = f"if ({cond}) {{ {stmt} }}"
        self.lines.append(stmt)

    def export_target(self, dest):
        if self.pixel:
            if dest < 4:
                return f"out_color[{dest}]"
            if dest == 61:
                return None  # depth export not built
            return None
        if dest < 16:
            return f"out_interp[{dest}]"
        if dest == 62:
            return "out_position"
        return None

    def alu(self, a, addr):
        self.stats.alu += 1
        src = [self.operand(a, i) for i in range(3)]
        vname = VECTOR_NAMES[a.vector_opcode] \
            if a.vector_opcode < len(VECTOR_NAMES) else None
        sname = SCALAR_NAMES.get(a.scalar_opcode)
        self.lines.append(
            f"// @{addr} {vname or 'vec?'} + {sname or 'scalar?'}")
        # Vector result into vt, scalar into st (float, replicated).
        if vname is None:
            self.stats.unsupported.append(f"vector{a.vector_opcode}")
            self.lines.append("float4 vt = float4(0); // UNSUPPORTED")
        else:
            self.lines.append(f"float4 vt = {self.vector_expr(vname, src)};")
        if sname is None:
            self.stats.unsupported.append(f"scalar{a.scalar_opcode}")
            self.lines.append("float st = 0; // UNSUPPORTED")
        else:
            self.lines.append(self.scalar_stmt(sname, a, src))
        # Stores with export mask semantics.
        if a.export:
            vmask = a.vector_mask & ~a.scalar_mask
            smask = a.scalar_mask & ~a.vector_mask
            both = a.vector_mask & a.scalar_mask
            neither = (~(a.vector_mask | a.scalar_mask)) & 0xF
            self.store(a.vector_dest, False, True, vmask, "vt",
                       a.vector_clamp, a.predicated, a.pred_condition)
            self.lines.append("float4 st4 = float4(st);")
            self.store(a.vector_dest, False, True, smask, "st4",
                       a.scalar_clamp, a.predicated, a.pred_condition)
            if both:
                self.lines.append("float4 one4 = float4(1);")
                self.store(a.vector_dest, False, True, both, "one4",
                           False, a.predicated, a.pred_condition)
            if neither and a.scalar_dest_rel:
                self.lines.append("float4 zero4 = float4(0);")
                self.store(a.vector_dest, False, True, neither, "zero4",
                           False, a.predicated, a.pred_condition)
        else:
            self.store(a.vector_dest, a.vector_dest_rel, False,
                       a.vector_mask, "vt", a.vector_clamp,
                       a.predicated, a.pred_condition)
            self.lines.append("float4 st4 = float4(st);")
            self.store(a.scalar_dest, a.scalar_dest_rel, False,
                       a.scalar_mask, "st4", a.scalar_clamp,
                       a.predicated, a.pred_condition)
        if sname != "retain_prev":
            self.lines.append("ps = st;")

    def vector_expr(self, name, s):
        a, b, c = s
        table = {
            "add": f"({a} + {b})", "mul": f"({a} * {b})",
            "max": f"max({a}, {b})", "min": f"min({a}, {b})",
            "seq": f"float4({a} == {b})", "sgt": f"float4({a} > {b})",
            "sge": f"float4({a} >= {b})", "sne": f"float4({a} != {b})",
            "frc": f"fract({a})", "trunc": f"trunc({a})",
            "floor": f"floor({a})", "mad": f"({a} * {b} + {c})",
            "cndeq": f"select({c}, {b}, {a} == 0)",
            "cndge": f"select({c}, {b}, {a} >= 0)",
            "cndgt": f"select({c}, {b}, {a} > 0)",
            "dp4": f"float4(dot({a}, {b}))",
            "dp3": f"float4(dot({a}.xyz, {b}.xyz))",
            "dp2add": f"float4(dot({a}.xy, {b}.xy) + {c}.x)",
            "max4": f"float4(max(max({a}.x, {a}.y), max({a}.z, {a}.w)))",
            "dst": f"float4(1, {a}.y * {b}.y, {a}.z, {b}.w)",
        }
        if name in table:
            return table[name]
        if name == "cube":
            self.stats.unsupported.append("cube")
            return "float4(0) /* UNSUPPORTED cube */"
        if name.startswith("setp_") or name.startswith("kill_") \
                or name == "maxa":
            # Predicate/kill/a0 side effects emitted by caller order:
            # approximated here, flagged in stats by name.
            self.stats.unsupported.append(name + "-side-effects")
            if name == "maxa":
                return f"max({a}, {b})"
            return "float4(0)"
        self.stats.unsupported.append(name)
        return "float4(0)"

    def scalar_stmt(self, name, a, src):
        # Scalar operand: a = src3 component W-swizzled, b = X-swizzled.
        swiz = a.src_swizzle[2]
        base = src[2]
        sa = f"{base}.{COMP[_swizzled(swiz, 3)]}"
        sb = f"{base}.{COMP[_swizzled(swiz, 0)]}"
        simple = {
            "adds": f"({sa} + {sb})", "adds_prev": f"({sa} + ps)",
            "muls": f"({sa} * {sb})", "muls_prev": f"({sa} * ps)",
            "maxs": f"max({sa}, {sb})", "mins": f"min({sa}, {sb})",
            "seqs": f"float({sa} == 0)", "sgts": f"float({sa} > 0)",
            "sges": f"float({sa} >= 0)", "snes": f"float({sa} != 0)",
            "frcs": f"fract({sa})", "truncs": f"trunc({sa})",
            "floors": f"floor({sa})", "exp": f"exp2({sa})",
            "log": f"log2({sa})", "logc": f"max(log2({sa}), -3.4028235e38)",
            "rcp": f"(1.0 / {sa})",
            "rcpc": f"clamp(1.0 / {sa}, -3.4028235e38, 3.4028235e38)",
            "rcpf": f"select(1.0 / {sa}, 0.0, {sa} == 0)",
            "rsq": f"rsqrt({sa})",
            "rsqc": f"clamp(rsqrt({sa}), -3.4028235e38, 3.4028235e38)",
            "rsqf": f"select(rsqrt({sa}), 0.0, {sa} == 0)",
            "subs": f"({sa} - {sb})", "subs_prev": f"({sa} - ps)",
            "sqrt": f"sqrt({sa})", "sin": f"sin({sa})", "cos": f"cos({sa})",
            "retain_prev": "ps",
            "maxas": f"max({sa}, {sb})", "maxasf": f"max({sa}, {sb})",
        }
        if name in simple:
            extra = ""
            if name == "maxas":
                extra = f" a0 = int(clamp(floor({sa} + 0.5), -256, 255));"
            if name == "maxasf":
                extra = f" a0 = int(clamp(floor({sa}), -256, 255));"
            return f"float st = {simple[name]};{extra}"
        if name.startswith("setp_"):
            cond = {"setp_eq": f"{sa} == 0", "setp_ne": f"{sa} != 0",
                    "setp_gt": f"{sa} > 0", "setp_ge": f"{sa} >= 0",
                    "setp_inv": f"{sa} == 1", "setp_pop": f"{sa} - 1 <= 0",
                    "setp_clr": "false", "setp_rstr": f"{sa} == 0"}[name]
            val = {"setp_clr": "3.4028235e38", "setp_pop": f"max({sa} - 1, 0)",
                   "setp_rstr": sa, "setp_inv": sa}.get(
                       name, f"select(1.0, 0.0, {cond})")
            return f"p0 = ({cond}); float st = {val};"
        if name.startswith("kills_"):
            cond = {"kills_eq": f"{sa} == 0", "kills_gt": f"{sa} > 0",
                    "kills_ge": f"{sa} >= 0", "kills_ne": f"{sa} != 0",
                    "kills_one": f"{sa} == 1"}[name]
            return (f"if ({cond}) {{ killed = true; }} "
                    f"float st = select(0.0, 1.0, {cond});")
        if name in ("mulsc", "addsc", "subsc", "muls_prev2"):
            self.stats.unsupported.append(name)
            return f"float st = 0; // UNSUPPORTED {name}"
        self.stats.unsupported.append(name)
        return "float st = 0; // UNSUPPORTED"

    def fetch(self, f, addr):
        self.stats.fetch += 1
        self.lines.append(f"// @{addr} {f.name} const={f.const_index}")
        if f.opcode == 0:
            self.stats.unsupported.append("vfetch-host")
            expr = (f"xenos_vfetch({f.const_index}, r[{f.src}], "
                    f"{f.format}, {f.stride}, {f.offset}, "
                    f"{'true' if f.is_mini else 'false'})")
        elif f.opcode == 1:
            self.stats.unsupported.append("tfetch-host")
            expr = (f"xenos_tfetch({f.const_index}, r[{f.src}], "
                    f"{f.dimension})")
        elif f.opcode == 24:
            self.lines.append(f"lod = r[{f.src}].x;")
            return
        else:
            self.stats.unsupported.append(f.name)
            expr = "float4(0)"
        self.lines.append(f"float4 ft = {expr};")
        # Destination swizzle: 3-bit fields, 4=0, 5=1, 7=keep.
        for comp in range(4):
            sel = (f.dest_swizzle >> (3 * comp)) & 7
            if sel == 7:
                continue
            val = {4: "0", 5: "1"}.get(sel, f"ft.{COMP[sel]}")
            stmt = f"r[{f.dest}].{COMP[comp]} = {val};"
            if f.predicated:
                cond = "p0" if f.pred_condition else "!p0"
                stmt = f"if ({cond}) {{ {stmt} }}"
            self.lines.append(stmt)


def reachable_cf(dwords):
    """CF slots reachable from pc 0. CF and ALU/fetch instructions
    share 3-dword slot numbering, so raw unpacking the whole program
    would misread ALU dwords as CF; walk successors instead."""
    raw = unpack_cf(dwords)
    seen, queue = {}, [0]
    while queue:
        i = queue.pop()
        if i in seen or i < 0 or i >= len(raw):
            continue
        cf = raw[i]
        seen[i] = cf
        if cf.opcode == 2:  # exec_end: no fallthrough
            continue
        if cf.opcode == 10:  # return
            continue
        queue.append(i + 1)
        if cf.opcode in (7, 8, 9, 11):
            queue.append(cf.address)
    return [seen[k] for k in sorted(seen)]


def translate(dwords, pixel):
    """Return (msl_source, Stats). dwords: host-order uint32 list."""
    cfs = reachable_cf(dwords)
    em = _Emitter(pixel)
    em.stats.cf = len(cfs)
    body = []
    for cf in cfs:
        em.lines = []
        nxt = cf.index + 1
        if cf.opcode in EXEC_OPS:
            em.stats.exec_blocks += 1
            guard = None
            if cf.opcode in (3, 4, 13, 14):
                guard = f"bool_const({cf.bool_address})"
                if not cf.condition:
                    guard = f"!{guard}"
            elif cf.opcode in (5, 6):
                guard = "p0" if cf.condition else "!p0"
            inner = []
            for k in range(cf.count):
                addr = cf.address + k
                seq = (cf.sequence >> (2 * k)) & 3
                base = addr * 3
                if base + 2 >= len(dwords):
                    em.stats.unsupported.append(f"exec-oob@{addr}")
                    inner.append(f"// UNSUPPORTED exec oob @{addr}")
                    continue
                w = dwords[base:base + 3]
                saved = em.lines
                em.lines = []
                if seq & 1:
                    em.fetch(decode_fetch(*w), addr)
                else:
                    em.alu(decode_alu(*w), addr)
                inner.extend(em.lines)
                em.lines = saved
            if guard:
                em.lines.append(f"if ({guard}) {{")
                em.lines.extend("    " + ln for ln in inner)
                em.lines.append("}")
            else:
                em.lines.extend(inner)
            if cf.opcode in END_OPS:
                em.lines.append(
                    "pc = -1;" if guard is None else
                    f"pc = ({guard}) ? -1 : {nxt};")
            else:
                em.lines.append(f"pc = {nxt};")
        elif cf.opcode == 0 or cf.opcode == 15:
            em.lines.append(f"pc = {nxt}; // {cf.name}")
        elif cf.opcode == 12:
            em.lines.append(
                f"pc = {nxt}; // alloc type={cf.alloc_type} "
                f"size={cf.alloc_size}")
        elif cf.opcode == 7:  # loop_start
            em.lines.append(
                f"loop_push({cf.loop_id}); pc = {nxt};")
        elif cf.opcode == 8:  # loop_end
            em.lines.append(
                f"pc = loop_next({cf.loop_id}) ? {cf.address} : {nxt};")
        elif cf.opcode == 9:  # cond_call
            cond = "true" if cf.unconditional else (
                "p0" if cf.predicated else
                f"bool_const({cf.bool_address})")
            if not cf.unconditional and not cf.condition:
                cond = f"!({cond})"
            em.lines.append(
                f"if ({cond}) {{ call_push({nxt}); pc = {cf.address}; }}"
                f" else {{ pc = {nxt}; }}")
        elif cf.opcode == 10:  # return
            em.lines.append("pc = call_pop();")
        elif cf.opcode == 11:  # cond_jmp
            cond = "true" if cf.unconditional else (
                "p0" if cf.predicated else
                f"bool_const({cf.bool_address})")
            if not cf.unconditional and not cf.condition:
                cond = f"!({cond})"
            em.lines.append(
                f"pc = ({cond}) ? {cf.address} : {nxt};")
        else:
            em.stats.unsupported.append(cf.name)
            em.lines.append(f"pc = -1; // UNSUPPORTED {cf.name}")
        body.append(f"        case {cf.index}: {{ // {cf.name}")
        body.extend("            " + ln for ln in em.lines)
        body.append("            break; }")
        if cf.opcode in (2,) :
            # exec_end terminates; later CF is subroutine territory,
            # still emitted for cond_call targets.
            pass
    kind = "fragment" if pixel else "vertex"
    name = "xenos_ps" if pixel else "xenos_vs"
    header = f"""// Generated by AppleX360 Xenos shader translator skeleton.
// HONEST: fetch helpers + raster/EDRAM not built; see Stats.
#include <metal_stdlib>
using namespace metal;
struct XenosUniforms {{
    float4 c[256];
    uint4 bools[2];
    uint4 loops[8];
}};
float4 xenos_vfetch(int slot, float4 index, int format, int stride,
                    int offset, bool mini);
float4 xenos_tfetch(int slot, float4 coord, int dimension);
"""
    if pixel:
        sig = (f"{kind} float4 {name}(\n"
               "    float4 interp [[stage_in]],\n"
               "    constant XenosUniforms &u [[buffer(0)]]) {\n"
               "    float4 out_color[4] = {float4(0), float4(0),"
               " float4(0), float4(0)};")
    else:
        sig = (f"{kind} float4 {name}(\n"
               "    uint vid [[vertex_id]],\n"
               "    constant XenosUniforms &u [[buffer(0)]]) {\n"
               "    float4 out_interp[16];\n"
               "    for (int i = 0; i < 16; i++) out_interp[i] = float4(0);\n"
               "    float4 out_position = float4(0, 0, 0, 1);")
    prologue = """
    float4 r[64];
    for (int i = 0; i < 64; i++) r[i] = float4(0);
    float4 c[256];
    for (int i = 0; i < 256; i++) c[i] = u.c[i];
    bool p0 = false;
    float ps = 0;
    int a0 = 0;
    int aL = 0;
    float lod = 0;
    bool killed = false;
    int call_stack[4] = {-1, -1, -1, -1};
    int call_depth = 0;
    int loop_iter[4] = {0, 0, 0, 0};
    int loop_depth = 0;
    // Helpers as lambdas would need captures; bool/loop/call state
    // is inlined by the emitter in the full translator. Skeleton
    // declares them via macros below.
#define bool_const(n) ((u.bools[(n) >> 7][((n) >> 5) & 3] >> ((n) & 31)) & 1u)
#define call_push(x) do { if (call_depth < 4) call_stack[call_depth++] = (x); } while (0)
#define call_pop() (call_depth > 0 ? call_stack[--call_depth] : -1)
#define loop_push(id) do { if (loop_depth < 4) loop_iter[loop_depth++] = 0; aL = int(u.loops[(id) >> 2][(id) & 3] >> 8) & 0xff; } while (0)
#define loop_next(id) (++loop_iter[loop_depth - 1] < int(u.loops[(id) >> 2][(id) & 3] & 0xff))
"""
    if not pixel:
        prologue += "    r[0].x = float(vid);\n"
    else:
        prologue += "    r[0] = interp;\n"
    loop = ["    int pc = 0;",
            "    for (int guard = 0; guard < 100000 && pc >= 0; guard++) {",
            "        switch (pc) {"]
    loop.extend(body)
    loop.append("        default: pc = -1; break;")
    loop.append("        }")
    loop.append("    }")
    if pixel:
        tail = ("    if (killed) discard_fragment();\n"
                "    return out_color[0];\n}")
    else:
        tail = "    return out_position;\n}"
    msl = "\n".join([header, sig, prologue] + loop + [tail]) + "\n"
    return msl, em.stats
