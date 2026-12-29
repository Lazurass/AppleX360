"""On-device GuestCode.dylib linker — Python mirror (docs/LINK.md Build B).

Links the ARM64 backend's ``arm64.o`` (one ``__TEXT,__text`` section,
only ``ARM64_RELOC_BRANCH26`` extern relocations) into a hand-written
``MH_DYLIB`` with **zero undefined symbols**: no ``LC_SYMTAB``, no
``LC_DYLD_INFO``/bind opcodes, no chained fixups.  Every BRANCH26 is
patched in place (internal targets directly; ``_ppc_call_indirect`` /
``_ppc_trap`` to hook veneers; external ``_sub_*`` to per-symbol stubs
that tail-branch to the external hook veneer).  The guest ``dlopen``s
``Frameworks/GuestCode.dylib`` and fills three hook slots via
``applex360_set_runtime_hooks`` — no template-executable editing.

Fixed contract (guest runtime uses the same; docs/LINK.md):
  native sub ABI ``void sub(ctx x0, base x1, uint32 target x2)``;
  exports ``_applex360_title_info`` / ``_applex360_dispatch_table``
  (in ``__DATA``) and ``_applex360_set_runtime_hooks`` (in ``__text``)
  via an ``LC_DYLD_EXPORTS_TRIE``; hook order call_indirect, trap,
  external.  Linked is NOT boot-proven and never playable by itself.

Swift mirror: ``ios/Sources/AppleX360/GuestLinker.swift`` — same
layout, same bytes for the same object.
"""

import bisect
import struct

PAGE = 16384            # iOS arm64 page size; segments page-aligned
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_OBJECT = 1
MH_DYLIB = 6
LC_SEGMENT_64 = 0x19
LC_ID_DYLIB = 0x0D
LC_BUILD_VERSION = 0x32
LC_SYMTAB = 0x2
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
PLATFORM_IOS = 2
ARM64_RELOC_BRANCH26 = 2
N_TYPE = 0x0E
N_UNDF = 0x00
N_SECT = 0x0E
BRANCH_RANGE = 1 << 27  # BL/B delta: -128MiB .. +128MiB-4

TITLE_MAGIC = 0x41583336        # 'AX36'
# Dispatch format version. v1: dispatch entry's second word was
# reserved/0. v2 (beta-99 range dispatch): that word is
# endGuestAddr (body end, 0 = wrapper). Mirrors AX360RT_TITLE_VERSION
# in ax360rt.h / GuestLinker.titleVersion; the guest runtime rejects
# any mismatch, so old/new runtime+dylib mixes fail loudly at boot
# instead of silently losing range dispatch.
TITLE_VERSION = 2
IMPORTS_MAGIC = b"AXIM"        # guest runtime format
IMPORTS_VERSION = 1

HOOKS = ("call_indirect", "trap", "external")   # slot order, fixed
_HOOK_SYMBOL = {"_ppc_call_indirect": 0, "_ppc_trap": 1}

# __DATA layout: 3 hook slots (u64 each), title_info (6 x u32),
# then dispatch entries {u32 guestAddr, u32 endGuestAddr (body end
# for range dispatch, 0 for wrappers), u64 textOffset}.
HOOK_SLOTS_OFF = 0
TITLE_INFO_OFF = 24
DISPATCH_OFF = 48
DISPATCH_ENTRY = 16

EXPORTS = ("_applex360_title_info", "_applex360_dispatch_table",
           "_applex360_set_runtime_hooks")


class LinkError(Exception):
    """Loud link failure — never a partial/fake dylib."""


def _align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def _pad16(name):
    raw = name.encode()[:16]
    return raw + b"\x00" * (16 - len(raw))


def _uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _read_uleb(data, pos):
    result = shift = 0
    while True:
        if pos >= len(data):
            raise LinkError("export trie: truncated uleb128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise LinkError("export trie: uleb128 too long")


# ---------------------------------------------------------------- object

def _parse_object(obj):
    """Parse + validate arm64.o.  Returns dict with text bytes,
    defined {name: text_offset}, undefined [names], relocs
    [(text_offset, symbol_name)].  Raises LinkError on anything the
    backend never emits — a bad object must fail loudly, not link."""
    if len(obj) < 32:
        raise LinkError("arm64.o too small (%d bytes)" % len(obj))
    (magic, cputype, _subtype, filetype, ncmds, sizeofcmds,
     _flags, _reserved) = struct.unpack_from("<IIIIIIII", obj, 0)
    if magic != MH_MAGIC_64:
        raise LinkError("arm64.o bad magic 0x%08x" % magic)
    if cputype != CPU_TYPE_ARM64:
        raise LinkError("arm64.o cputype 0x%08x is not arm64" % cputype)
    if filetype != MH_OBJECT:
        raise LinkError("arm64.o filetype %d is not MH_OBJECT" % filetype)
    if 32 + sizeofcmds > len(obj):
        raise LinkError("arm64.o load commands overrun file")

    text = None           # (addr, size, offset, reloff, nreloc, sect_index)
    symtab = None         # (symoff, nsyms, stroff, strsize)
    pos = 32
    sect_index = 0
    for _ in range(ncmds):
        if pos + 8 > 32 + sizeofcmds:
            raise LinkError("arm64.o truncated load command")
        cmd, cmdsize = struct.unpack_from("<II", obj, pos)
        if cmdsize < 8 or pos + cmdsize > 32 + sizeofcmds:
            raise LinkError("arm64.o bad load command size %d" % cmdsize)
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise LinkError("arm64.o short LC_SEGMENT_64")
            nsects = struct.unpack_from("<I", obj, pos + 64)[0]
            if cmdsize < 72 + 80 * nsects:
                raise LinkError("arm64.o segment sections overrun command")
            for i in range(nsects):
                sect_index += 1
                at = pos + 72 + 80 * i
                sectname = obj[at:at + 16].split(b"\x00")[0]
                segname = obj[at + 16:at + 32].split(b"\x00")[0]
                addr, size = struct.unpack_from("<QQ", obj, at + 32)
                offset, _align2, reloff, nreloc = struct.unpack_from(
                    "<IIII", obj, at + 48)
                if sectname == b"__text" and segname == b"__TEXT":
                    if text is not None:
                        raise LinkError("arm64.o has two __TEXT,__text")
                    text = (addr, size, offset, reloff, nreloc, sect_index)
                elif size:
                    raise LinkError(
                        "arm64.o unexpected section %s,%s (%d bytes); "
                        "backend emits __text only"
                        % (segname.decode(errors="replace"),
                           sectname.decode(errors="replace"), size))
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise LinkError("arm64.o short LC_SYMTAB")
            symtab = struct.unpack_from("<IIII", obj, pos + 8)
        pos += cmdsize
    if text is None:
        raise LinkError("arm64.o has no __TEXT,__text section")
    if symtab is None:
        raise LinkError("arm64.o has no LC_SYMTAB")
    text_addr, text_size, text_off, reloff, nreloc, text_sect = text
    if text_size == 0 or text_size % 4:
        raise LinkError("arm64.o __text size %d not a nonzero multiple "
                        "of 4" % text_size)
    if text_off + text_size > len(obj):
        raise LinkError("arm64.o __text overruns file")
    if nreloc and reloff + 8 * nreloc > len(obj):
        raise LinkError("arm64.o relocations overrun file")
    symoff, nsyms, stroff, strsize = symtab
    if symoff + 16 * nsyms > len(obj) or stroff + strsize > len(obj):
        raise LinkError("arm64.o symtab/strtab overrun file")

    names = []
    defined = {}
    undefined = []
    for i in range(nsyms):
        strx, n_type, n_sect, _desc, n_value = struct.unpack_from(
            "<IBBHQ", obj, symoff + 16 * i)
        if strx >= strsize:
            raise LinkError("arm64.o symbol %d strx out of range" % i)
        end = obj.find(b"\x00", stroff + strx, stroff + strsize)
        if end < 0:
            raise LinkError("arm64.o symbol %d name unterminated" % i)
        name = obj[stroff + strx:end].decode(errors="strict")
        names.append(name)
        kind = n_type & N_TYPE
        if kind == N_SECT:
            if n_sect != text_sect:
                raise LinkError("defined symbol %s not in __text" % name)
            offset = n_value - text_addr
            if offset < 0 or offset >= text_size or offset % 4:
                raise LinkError("defined symbol %s offset %d outside "
                                "__text" % (name, offset))
            if name in defined and defined[name] != offset:
                raise LinkError("duplicate defined symbol %s at two "
                                "offsets" % name)
            defined[name] = offset
        elif kind == N_UNDF:
            if name not in undefined:
                undefined.append(name)
        else:
            raise LinkError("symbol %s has unsupported n_type 0x%02x"
                            % (name, n_type))
    if not defined:
        raise LinkError("arm64.o defines no symbols")

    relocs = []
    seen_offsets = set()
    for i in range(nreloc):
        r_address, r_info = struct.unpack_from("<iI", obj, reloff + 8 * i)
        symbolnum = r_info & 0xFFFFFF
        pcrel = (r_info >> 24) & 1
        length = (r_info >> 25) & 3
        extern = (r_info >> 27) & 1
        r_type = (r_info >> 28) & 0xF
        if (r_type != ARM64_RELOC_BRANCH26 or not extern or not pcrel
                or length != 2):
            raise LinkError(
                "reloc %d is not extern BRANCH26 (type=%d extern=%d "
                "pcrel=%d length=%d)" % (i, r_type, extern, pcrel, length))
        if symbolnum >= nsyms:
            raise LinkError("reloc %d symbol index out of range" % i)
        if r_address < 0 or r_address + 4 > text_size or r_address % 4:
            raise LinkError("reloc %d address %d outside __text"
                            % (i, r_address))
        if r_address in seen_offsets:
            raise LinkError("duplicate reloc at __text+%d" % r_address)
        seen_offsets.add(r_address)
        relocs.append((r_address, names[symbolnum]))

    return {"text": bytes(obj[text_off:text_off + text_size]),
            "defined": defined, "undefined": undefined,
            "relocs": relocs}


def _sub_guest_addr(name):
    """'_sub_82d7c338' -> 0x82d7c338, else None."""
    if len(name) != 13 or not name.startswith("_sub_"):
        return None
    try:
        return int(name[5:], 16)
    except ValueError:
        return None


# ---------------------------------------------------------------- encodings

def _adrp(rd, pc, target):
    delta = (target & ~0xFFF) - (pc & ~0xFFF)
    if delta % 4096:
        raise LinkError("adrp delta not page aligned")
    imm = delta // 4096
    if not -(1 << 20) <= imm < (1 << 20):
        raise LinkError("adrp target out of range")
    imm &= (1 << 21) - 1
    return 0x90000000 | (imm & 3) << 29 | ((imm >> 2) & 0x7FFFF) << 5 | rd


def _ldr_imm(rt, rn, offset):
    if offset % 8 or not 0 <= offset < 32768:
        raise LinkError("ldr offset %d unencodable" % offset)
    return 0xF9400000 | (offset // 8) << 10 | rn << 5 | rt


def _str_imm(rt, rn, offset):
    if offset % 8 or not 0 <= offset < 32768:
        raise LinkError("str offset %d unencodable" % offset)
    return 0xF9000000 | (offset // 8) << 10 | rn << 5 | rt


def _add_imm(rd, rn, imm):
    if not 0 <= imm < 4096:
        raise LinkError("add immediate %d unencodable" % imm)
    return 0x91000000 | imm << 10 | rn << 5 | rd


def _cbz(rt, delta):
    if delta % 4 or not -(1 << 20) <= delta < (1 << 20):
        raise LinkError("cbz delta %d unencodable" % delta)
    return 0xB4000000 | ((delta // 4) & 0x7FFFF) << 5 | rt


def _branch(delta, link):
    if delta % 4 or not -BRANCH_RANGE <= delta <= BRANCH_RANGE - 4:
        raise LinkError(
            "branch delta %d out of BL/B range +/-%d — veneer islands "
            "would be needed; refusing to link" % (delta, BRANCH_RANGE))
    return (0x94000000 if link else 0x14000000) | ((delta // 4) & 0x3FFFFFF)


BRK_HOOK = 0xD4200000 | 0x360 << 5     # brk #0x360: hook slot still null
RET = 0xD65F03C0


def _veneer(pc, slot_addr):
    """Load hook slot -> x16, brk #0x360 if null, br x16.
    Preserves x0-x3 and x30 (tail branch; caller's LR untouched)."""
    return struct.pack("<IIIII",
                       _adrp(16, pc, slot_addr),
                       _ldr_imm(16, 16, slot_addr & 0xFFF),
                       _cbz(16, 8),            # null -> brk below
                       0xD61F0200,             # br x16
                       BRK_HOOK)


def _trampoline(pc, target):
    """Long-branch island entry: adrp/add x16, br x16.

    Preserves x0-x3 and x30 (BL callers keep their return address;
    x16 is the AAPCS intra-procedure-call scratch register, already
    used the same way by the hook veneers).  ADRP reach is +/-4GiB,
    far beyond any guest text.  The trailing brk is unreachable
    padding keeping every entry 16 bytes."""
    return struct.pack("<IIII",
                       _adrp(16, pc, target),
                       _add_imm(16, 16, target & 0xFFF),
                       0xD61F0200,              # br x16
                       0xD4200000 | 0x361 << 5)  # brk #0x361


def _setter(pc, slots_addr):
    """applex360_set_runtime_hooks(const void *hooks[3]): copy the 3
    pointers into __DATA slots.  Null hooks pointer traps loudly."""
    words = [
        _cbz(0, 9 * 4),                        # null -> brk at end
        _adrp(16, pc + 4, slots_addr),
        _add_imm(16, 16, slots_addr & 0xFFF),
        0xA9400801,                            # ldp x1, x2, [x0]
        _str_imm(1, 16, 0),
        _str_imm(2, 16, 8),
        _ldr_imm(1, 0, 16),
        _str_imm(1, 16, 16),
        RET,
        BRK_HOOK,
    ]
    return struct.pack("<%dI" % len(words), *words)


# ---------------------------------------------------------------- trie

def _export_trie(exports):
    """Hand-written dyld export trie for {name: vmaddr_offset}.
    Terminal: flags uleb 0 (regular), address uleb."""
    root = {"terminal": None, "children": {}}
    for name, address in exports.items():
        node = root
        for ch in name:
            node = node["children"].setdefault(
                ch, {"terminal": None, "children": {}})
        node["terminal"] = address
    # Collapse single-child chains into edge labels.
    def collapse(node):
        children = {}
        for ch, child in node["children"].items():
            label = ch
            while child["terminal"] is None and len(child["children"]) == 1:
                (next_ch, child), = child["children"].items()
                label += next_ch
            children[label] = collapse(child)
        return {"terminal": node["terminal"], "children": children}
    root = collapse(root)

    order = []
    def collect(node):
        order.append(node)
        for label in sorted(node["children"]):
            collect(node["children"][label])
    collect(root)

    offsets = {id(node): 0 for node in order}
    for _ in range(16):                # fixpoint: offset uleb sizes
        pos = 0
        new_offsets = {}
        for node in order:
            new_offsets[id(node)] = pos
            pos += len(_node_bytes(node, offsets))
        if new_offsets == offsets:
            break
        offsets = new_offsets
    else:
        raise LinkError("export trie layout did not converge")
    return b"".join(_node_bytes(node, offsets) for node in order)


def _node_bytes(node, offsets):
    out = bytearray()
    if node["terminal"] is None:
        out += _uleb(0)
    else:
        terminal = _uleb(0) + _uleb(node["terminal"])   # flags, address
        out += _uleb(len(terminal)) + terminal
    children = sorted(node["children"].items())
    if len(children) > 255:
        raise LinkError("export trie node has too many children")
    out.append(len(children))
    for label, child in children:
        out += label.encode() + b"\x00"
        out += _uleb(offsets[id(child)])
    return bytes(out)


def _trie_lookup(trie, name):
    """Resolve one symbol in an export trie; None if absent."""
    pos = 0
    remaining = name
    while True:
        terminal_size, pos = _read_uleb(trie, pos)
        terminal_at = pos
        pos += terminal_size
        if pos >= len(trie):
            raise LinkError("export trie truncated")
        children = trie[pos]
        pos += 1
        if not remaining:
            if terminal_size == 0:
                return None
            _flags, p = _read_uleb(trie, terminal_at)
            address, _p = _read_uleb(trie, p)
            return address
        found = None
        for _ in range(children):
            end = trie.find(b"\x00", pos)
            if end < 0:
                raise LinkError("export trie label unterminated")
            label = trie[pos:end].decode()
            child_off, pos = _read_uleb(trie, end + 1)
            if remaining.startswith(label):
                found = (label, child_off)
        if found is None:
            return None
        remaining = remaining[len(found[0]):]
        pos = found[1]


# ---------------------------------------------------------------- link

def link_object(obj, entry, image_base):
    """Link arm64.o bytes -> (GuestCode.dylib bytes, stats dict).

    Raises LinkError loudly on a bad object, an unknown undefined
    symbol, or a branch no trampoline island can reach.  Stats carry
    dylib_bytes / dispatch_count / external_stubs / relocs_patched /
    max_branch_delta.  ``linked`` here means patched + parse-back
    verified only — not boot-proven, never playable."""
    parsed = _parse_object(obj)
    text = bytearray(parsed["text"])
    defined = parsed["defined"]

    dispatch = {}                       # guest addr -> text offset
    body_ends = {}                      # guest addr -> body end VA
    for name, offset in defined.items():
        if name.startswith("_subend_") and len(name) == 25:
            try:
                start = int(name[8:16], 16)
                end = int(name[17:25], 16)
            except ValueError:
                continue
            if end > start:
                body_ends[start] = max(end, body_ends.get(start, 0))
            continue
        guest = _sub_guest_addr(name)
        if guest is None:
            continue                    # non-sub defined: reloc-only
        if guest in dispatch and dispatch[guest] != offset:
            raise LinkError("dispatch guest 0x%08x defined twice" % guest)
        dispatch[guest] = offset
    if not dispatch:
        raise LinkError("arm64.o defines no _sub_ dispatch entries")

    external = []                       # distinct external _sub_ addrs
    for name in parsed["undefined"]:
        if name in _HOOK_SYMBOL:
            continue
        guest = _sub_guest_addr(name)
        if guest is None:
            raise LinkError("unknown undefined symbol %s — linker only "
                            "provides _ppc_call_indirect, _ppc_trap and "
                            "external _sub_* stubs" % name)
        if guest not in external:
            external.append(guest)
    external.sort()

    # Long-branch trampoline islands (beta-100 regression): the
    # per-body interior jump tables pushed Deadpool __text past
    # the +/-128MiB BL/B reach, so far relocs can no longer patch
    # direct -- the old linker refused and packaging silently fell
    # back to export-only (no GuestCode.dylib).  Islands are
    # inserted at defined-symbol boundaries only (body/wrapper
    # starts): whole bodies shift uniformly, so intra-body local
    # branches and jump-table s32 offsets stay valid, and dispatch
    # offsets are remapped below.  A far reloc branches to the
    # nearest island's trampoline for its target (adrp/add/br x16,
    # LR preserved); in-range relocs still patch direct, so small
    # objects link byte-identically to before.
    stub_index = {guest: i for i, guest in enumerate(external)}
    text_off = _align(32 + _align(24 + len(b"@rpath/GuestCode.dylib\x00"), 8)
                      + 152 + 152 + 72 + 24 + 24 + 16, 16)
    # text_off recomputed exactly in the layout below; the island
    # iteration only needs relative distances, which the constant
    # header shift does not change for internal targets and shifts
    # uniformly for appended targets.
    boundaries = sorted(set(defined.values()) | {len(text)})
    islands = {}                        # boundary -> [target keys]
    assignment = {}                     # reloc index -> (boundary, key)

    def target_key(symbol):
        if symbol in defined:
            return ("def", symbol)
        if symbol in _HOOK_SYMBOL:
            return ("hook", symbol)
        guest = _sub_guest_addr(symbol)
        if guest is None or guest not in stub_index:
            raise LinkError("reloc to unresolvable symbol %s" % symbol)
        return ("ext", symbol)

    def layout():
        sizes = {b: 16 * len(keys) for b, keys in islands.items()}
        prefix = []
        total = 0
        for b in boundaries:
            prefix.append(total)        # island bytes before b
            total += sizes.get(b, 0)
        return sizes, prefix, total

    def mapped(offset, prefix):
        # Original text offset -> offset in island-inserted text.
        # An island at exactly `offset` sits before the symbol/site
        # there, so it counts in the shift.
        i = bisect.bisect_right(boundaries, offset)
        if i == 0:
            return offset
        b = boundaries[i - 1]
        return offset + prefix[i - 1] + 16 * len(islands.get(b, ()))

    def island_start(boundary, prefix):
        i = bisect.bisect_left(boundaries, boundary)
        return text_off + boundary + prefix[i]

    def trampoline_vm(boundary, key, prefix):
        return (island_start(boundary, prefix)
                + 16 * islands[boundary].index(key))

    for _round in range(64):
        sizes, prefix, total_islands = layout()
        veneer_off = text_off + len(text) + total_islands
        stub_off = veneer_off + 100

        def target_vm(key):
            kind, symbol = key
            if kind == "def":
                return text_off + mapped(defined[symbol], prefix)
            if kind == "hook":
                return veneer_off + 20 * _HOOK_SYMBOL[symbol]
            return stub_off + 4 * stub_index[_sub_guest_addr(symbol)]

        changed = False
        for i, (r_address, symbol) in enumerate(parsed["relocs"]):
            key = target_key(symbol)
            site = text_off + mapped(r_address, prefix)
            delta = target_vm(key) - site
            if -BRANCH_RANGE <= delta <= BRANCH_RANGE - 4:
                continue
            current = assignment.get(i)
            if current is not None:
                t_delta = trampoline_vm(current[0], current[1],
                                        prefix) - site
                if -BRANCH_RANGE <= t_delta <= BRANCH_RANGE - 4:
                    continue
            # Nearest defined-symbol boundary to the site.
            j = bisect.bisect_left(boundaries, r_address)
            candidates = [boundaries[k] for k in (j - 1, j)
                          if 0 <= k < len(boundaries)]
            boundary = min(candidates,
                           key=lambda b: (abs(b - r_address), b))
            keys = islands.setdefault(boundary, [])
            if key not in keys:
                keys.append(key)
                changed = True
            if assignment.get(i) != (boundary, key):
                assignment[i] = (boundary, key)
                changed = True
        if not changed:
            break
    else:
        raise LinkError("trampoline island layout did not converge")
    sizes, prefix, total_islands = layout()
    trampoline_count = sum(len(keys) for keys in islands.values())

    # Layout.  Header+cmds, then __text (object text + islands +
    # veneers + setter + external stubs), page-aligned __DATA,
    # __LINKEDIT trie.
    id_name = b"@rpath/GuestCode.dylib\x00"
    id_cmdsize = _align(24 + len(id_name), 8)
    sizeofcmds = 152 + 152 + 72 + id_cmdsize + 24 + 24 + 16
    text_off = _align(32 + sizeofcmds, 16)
    veneer_off = text_off + len(text) + total_islands
    setter_off = veneer_off + 3 * 20
    stub_off = setter_off + 40
    text_end = stub_off + 4 * len(external)
    text_vmsize = _align(text_end, PAGE)
    data_vmaddr = text_vmsize
    data_size = DISPATCH_OFF + DISPATCH_ENTRY * len(dispatch)
    data_vmsize = _align(data_size, PAGE)
    linkedit_vmaddr = data_vmaddr + data_vmsize
    trie = _export_trie({
        "_applex360_title_info": data_vmaddr + TITLE_INFO_OFF,
        "_applex360_dispatch_table": data_vmaddr + DISPATCH_OFF,
        "_applex360_set_runtime_hooks": setter_off,
    })
    linkedit_off = data_vmaddr + data_vmsize    # fileoff == vmaddr here
    dylib_size = linkedit_off + len(trie)

    def final_target_vm(key):
        kind, symbol = key
        if kind == "def":
            return text_off + mapped(defined[symbol], prefix)
        if kind == "hook":
            return veneer_off + 20 * _HOOK_SYMBOL[symbol]
        return stub_off + 4 * stub_index[_sub_guest_addr(symbol)]

    # Build island-inserted text, then patch every BRANCH26 at its
    # mapped offset (direct when in range, else via its assigned
    # trampoline).  Targets are vm offsets (vmaddr base 0).
    linked_text = bytearray()
    previous = 0
    for boundary in boundaries:
        linked_text += text[previous:boundary]
        for index, key in enumerate(islands.get(boundary, ())):
            pc = island_start(boundary, prefix) + 16 * index
            linked_text += _trampoline(pc, final_target_vm(key))
        previous = boundary
    linked_text += text[previous:]
    assert len(linked_text) == len(text) + total_islands
    max_delta = 0
    patched = 0
    for i, (r_address, symbol) in enumerate(parsed["relocs"]):
        key = target_key(symbol)
        site_off = mapped(r_address, prefix)
        pc = text_off + site_off
        target = final_target_vm(key)
        if not -BRANCH_RANGE <= target - pc <= BRANCH_RANGE - 4:
            current = assignment.get(i)
            if current is None:
                raise LinkError(
                    "reloc at __text+%d to %s: delta %d out of BL/B "
                    "range +/-%d and no trampoline island assigned "
                    "-- refusing to link"
                    % (r_address, symbol, target - pc, BRANCH_RANGE))
            target = trampoline_vm(current[0], current[1], prefix)
        word = struct.unpack_from("<I", linked_text, site_off)[0]
        if word >> 26 not in (0b000101, 0b100101):   # B / BL only
            raise LinkError(
                "reloc at __text+%d patches non-branch word 0x%08x"
                % (r_address, word))
        delta = target - pc
        try:
            new_word = _branch(delta, link=bool(word >> 31))
        except LinkError:
            raise LinkError(
                "reloc at __text+%d to %s: delta %d out of BL/B range "
                "+/-%d even via trampoline island -- refusing to link"
                % (r_address, symbol, delta, BRANCH_RANGE))
        struct.pack_into("<I", linked_text, site_off, new_word)
        max_delta = max(max_delta, abs(delta))
        patched += 1
    if patched != len(parsed["relocs"]):
        raise LinkError("patched %d of %d relocs"
                        % (patched, len(parsed["relocs"])))
    text = linked_text

    # Appended __text: hook veneers, setter, external stubs (tail B
    # to the external veneer; x2 already holds the guest address
    # from the call site, x0/x1/x30 untouched).
    appended = bytearray()
    for i in range(3):
        appended += _veneer(veneer_off + 20 * i,
                            data_vmaddr + HOOK_SLOTS_OFF + 8 * i)
    appended += _setter(setter_off, data_vmaddr + HOOK_SLOTS_OFF)
    external_veneer = veneer_off + 40
    for i in range(len(external)):
        appended += struct.pack(
            "<I", _branch(external_veneer - (stub_off + 4 * i), link=False))

    # __DATA: hook slots (null until guest fills them), title_info,
    # sorted dispatch table.
    data = bytearray(data_vmsize)
    struct.pack_into("<IIIIII", data, TITLE_INFO_OFF,
                     TITLE_MAGIC, TITLE_VERSION, entry & 0xFFFFFFFF,
                     image_base & 0xFFFFFFFF, len(dispatch), len(external))
    for i, guest in enumerate(sorted(dispatch)):
        struct.pack_into("<IIQ", data, DISPATCH_OFF + DISPATCH_ENTRY * i,
                         guest, body_ends.get(guest, 0),
                         text_off + mapped(dispatch[guest], prefix))

    out = bytearray()
    # mach_header_64: MH_DYLIB, NOUNDEFS|DYLDLINK|TWOLEVEL.
    out += struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0,
                       MH_DYLIB, 7, sizeofcmds, 0x85, 0)
    # __TEXT (r-x): header + cmds + __text.
    out += struct.pack("<II", LC_SEGMENT_64, 152)
    out += _pad16("__TEXT")
    out += struct.pack("<QQQQIIII", 0, text_vmsize, 0, text_vmsize,
                       5, 5, 1, 0)
    out += _pad16("__text") + _pad16("__TEXT")
    out += struct.pack("<QQIIIIIIII", text_off, text_end - text_off,
                       text_off, 2, 0, 0, 0x80000400, 0, 0, 0)
    # __DATA (rw): hook slots + title_info + dispatch.
    out += struct.pack("<II", LC_SEGMENT_64, 152)
    out += _pad16("__DATA")
    out += struct.pack("<QQQQIIII", data_vmaddr, data_vmsize,
                       data_vmaddr, data_vmsize, 3, 3, 1, 0)
    out += _pad16("__data") + _pad16("__DATA")
    out += struct.pack("<QQIIIIIIII", data_vmaddr, data_size,
                       data_vmaddr, 3, 0, 0, 0, 0, 0, 0)
    # __LINKEDIT (r): export trie only.
    out += struct.pack("<II", LC_SEGMENT_64, 72)
    out += _pad16("__LINKEDIT")
    out += struct.pack("<QQQQIIII", linkedit_vmaddr, PAGE,
                       linkedit_off, len(trie), 1, 1, 0, 0)
    # LC_ID_DYLIB
    out += struct.pack("<IIIIII", LC_ID_DYLIB, id_cmdsize, 24, 2,
                       0x10000, 0x10000)
    out += id_name + b"\x00" * (id_cmdsize - 24 - len(id_name))
    # LC_BUILD_VERSION iOS 17.
    out += struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_IOS,
                       17 << 16, 17 << 16, 0)
    # LC_UUID: deterministic per title (magic/entry/base/dispatch).
    out += struct.pack("<II", 0x1B, 24)
    out += struct.pack("<IIII", TITLE_MAGIC, entry & 0xFFFFFFFF,
                       image_base & 0xFFFFFFFF,
                       len(dispatch) ^ len(external) << 16)
    # LC_DYLD_EXPORTS_TRIE (no LC_DYLD_INFO, no chained fixups).
    out += struct.pack("<IIII", LC_DYLD_EXPORTS_TRIE, 16,
                       linkedit_off, len(trie))
    assert len(out) == 32 + sizeofcmds
    out += b"\x00" * (text_off - len(out))
    out += text
    out += appended
    out += b"\x00" * (text_vmsize - len(out))
    out += data
    assert len(out) == linkedit_off
    out += trie
    assert len(out) == dylib_size

    stats = {
        "dylib_bytes": len(out),
        "dispatch_count": len(dispatch),
        "range_bodies": sum(1 for guest in dispatch
                            if body_ends.get(guest, 0) > guest),
        "external_stubs": len(external),
        "relocs_patched": patched,
        "max_branch_delta": max_delta,
        "trampolines": trampoline_count,
        "trampoline_islands": len(islands),
        "text_bytes": len(text),
        "entry": entry & 0xFFFFFFFF,
        "image_base": image_base & 0xFFFFFFFF,
        "linked": True,
        "playable": False,
    }
    verify_dylib(bytes(out), stats)     # parse-back or loud failure
    return bytes(out), stats


# ---------------------------------------------------------------- verify

def parse_dylib(data):
    """Parse a GuestCode.dylib back: header, segments, commands,
    exports resolved through the trie, title_info, dispatch entries.
    Raises LinkError on any contract violation (incl. any undefined
    symbol machinery: LC_SYMTAB / LC_DYLD_INFO / chained fixups)."""
    if len(data) < 32:
        raise LinkError("dylib too small")
    (magic, cputype, _subtype, filetype, ncmds, sizeofcmds,
     flags, _reserved) = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_ARM64:
        raise LinkError("dylib bad magic/cputype")
    if filetype != MH_DYLIB:
        raise LinkError("dylib filetype %d is not MH_DYLIB" % filetype)
    if 32 + sizeofcmds > len(data):
        raise LinkError("dylib load commands overrun file")

    segments = {}
    commands = []
    trie_range = None
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > 32 + sizeofcmds:
            raise LinkError("dylib bad load command size")
        commands.append(cmd)
        if cmd in (LC_SYMTAB, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
                   LC_DYLD_CHAINED_FIXUPS):
            raise LinkError(
                "dylib carries undefined-symbol machinery cmd 0x%x; "
                "contract is zero undefined symbols" % cmd)
        if cmd == LC_SEGMENT_64:
            segname = data[pos + 8:pos + 24].split(b"\x00")[0].decode()
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, \
                nsects, _sflags = struct.unpack_from(
                    "<QQQQIIII", data, pos + 24)
            if vmaddr % PAGE or vmsize % PAGE or fileoff % PAGE:
                raise LinkError("segment %s not 16K page aligned" % segname)
            if fileoff + filesize > len(data):
                raise LinkError("segment %s overruns file" % segname)
            sections = []
            for i in range(nsects):
                at = pos + 72 + 80 * i
                sections.append({
                    "sectname": data[at:at + 16].split(b"\x00")[0].decode(),
                    "segname": data[at + 16:at + 32].split(b"\x00")[0]
                        .decode(),
                    "addr": struct.unpack_from("<Q", data, at + 32)[0],
                    "size": struct.unpack_from("<Q", data, at + 40)[0],
                    "offset": struct.unpack_from("<I", data, at + 48)[0],
                })
            segments[segname] = {
                "vmaddr": vmaddr, "vmsize": vmsize, "fileoff": fileoff,
                "filesize": filesize, "maxprot": maxprot,
                "initprot": initprot, "sections": sections,
            }
        elif cmd == LC_DYLD_EXPORTS_TRIE:
            trie_range = struct.unpack_from("<II", data, pos + 8)
        pos += cmdsize

    for needed in ("__TEXT", "__DATA", "__LINKEDIT"):
        if needed not in segments:
            raise LinkError("dylib missing %s segment" % needed)
    if segments["__TEXT"]["vmaddr"] != 0:
        raise LinkError("__TEXT vmaddr is not 0")
    if segments["__TEXT"]["initprot"] != 5:
        raise LinkError("__TEXT initprot is not r-x")
    if segments["__DATA"]["initprot"] != 3:
        raise LinkError("__DATA initprot is not rw")
    if trie_range is None:
        raise LinkError("dylib has no LC_DYLD_EXPORTS_TRIE")
    trie_off, trie_size = trie_range
    if trie_off + trie_size > len(data):
        raise LinkError("export trie overruns file")
    trie = data[trie_off:trie_off + trie_size]
    exports = {name: _trie_lookup(trie, name) for name in EXPORTS}
    for name, address in exports.items():
        if address is None:
            raise LinkError("export %s missing from trie" % name)

    data_seg = segments["__DATA"]
    def data_at(vmaddr, size):
        off = data_seg["fileoff"] + (vmaddr - data_seg["vmaddr"])
        if off < 0 or off + size > len(data):
            raise LinkError("data read at 0x%x overruns file" % vmaddr)
        return data[off:off + size]

    title = struct.unpack("<IIIIII", data_at(
        exports["_applex360_title_info"], 24))
    if title[0] != TITLE_MAGIC or title[1] != TITLE_VERSION:
        raise LinkError("title_info magic/version wrong: %r" % (title,))
    dispatch = []
    table = exports["_applex360_dispatch_table"]
    for i in range(title[4]):
        guest, end, text_offset = struct.unpack(
            "<IIQ", data_at(table + DISPATCH_ENTRY * i, DISPATCH_ENTRY))
        dispatch.append((guest, end, text_offset))
    guests = [guest for guest, _e, _t in dispatch]
    if guests != sorted(guests) or len(set(guests)) != len(guests):
        raise LinkError("dispatch table not strictly sorted")
    text_seg = segments["__TEXT"]
    range_bodies = 0
    for guest, end, text_offset in dispatch:
        # Format v2 endGuestAddr: 0 = wrapper, else the 4-aligned
        # body end past guestAddr (range dispatch). Anything else
        # is a corrupt/skewed table, never silently tolerated.
        if end != 0 and (end <= guest or end % 4):
            raise LinkError(
                "dispatch 0x%08x bad endGuestAddr 0x%08x (must be 0 "
                "or 4-aligned past guestAddr)" % (guest, end))
        if end > guest:
            range_bodies += 1
        if not text_seg["vmaddr"] <= text_offset < \
                text_seg["vmaddr"] + text_seg["vmsize"]:
            raise LinkError("dispatch 0x%08x textOffset outside __TEXT"
                            % guest)
    hooks = struct.unpack("<QQQ", data_at(data_seg["vmaddr"], 24))
    return {
        "flags": flags, "commands": commands, "segments": segments,
        "exports": exports,
        "title_info": {"magic": title[0], "version": title[1],
                       "entry": title[2], "image_base": title[3],
                       "dispatch_count": title[4],
                       "external_count": title[5]},
        "dispatch": dispatch, "hook_slots": hooks,
        "range_bodies": range_bodies,
    }


def verify_dylib(data, stats=None):
    """Parse-back gate run by the linker itself before the dylib is
    presented as linked.  Returns the parse dict."""
    parsed = parse_dylib(data)
    if any(parsed["hook_slots"]):
        raise LinkError("hook slots not null in fresh dylib")
    if stats is not None:
        title = parsed["title_info"]
        if title["dispatch_count"] != stats["dispatch_count"]:
            raise LinkError("title_info dispatchCount mismatch")
        if title["external_count"] != stats["external_stubs"]:
            raise LinkError("title_info externalCount mismatch")
        if title["entry"] != stats["entry"] or \
                title["image_base"] != stats["image_base"]:
            raise LinkError("title_info entry/imageBase mismatch")
        if "range_bodies" in stats and \
                parsed["range_bodies"] != stats["range_bodies"]:
            raise LinkError("range_bodies mismatch: parse-back %d "
                            "!= linked %d"
                            % (parsed["range_bodies"],
                               stats["range_bodies"]))
    return parsed


# ---------------------------------------------------------------- imports

def write_imports_bin(imports):
    """imports.bin bytes in the guest runtime format
    (guest/README.md; parser ax360rt_runtime.c; writer mirror
    tools/sync_guest_runtime.py: build_imports_bin).  ``imports``
    is an iterable of dicts {thunk, ordinal, name, library,
    is_function}.  32-byte header {magic "AXIM", version=1, count,
    entrySize=32, stringTableOffset, stringTableSize, reserved,
    reserved}; 32-byte entries {thunk, ordinal, flags(bit0=
    isFunction), libraryOffset, libraryLength, nameOffset,
    nameLength, valueAddress} sorted strictly by thunk (duplicates
    deduped, function/non-empty-name wins); NUL-terminated string
    table, offsets relative to table start.  Invalid input raises
    LinkError — never write a file the runtime would reject."""
    by_thunk = {}
    for record in imports:
        thunk = record["thunk"] & 0xFFFFFFFF
        library = record.get("library") or ""
        name = record.get("name") or ""
        if thunk == 0 or not library:
            raise LinkError("imports.bin bad thunk/library")
        for text in (library, name):
            if any(not 0x20 <= ord(c) <= 0x7E for c in text):
                raise LinkError("imports.bin non-printable string")
        row = {"thunk": thunk,
               "ordinal": record["ordinal"] & 0xFFFFFFFF,
               "name": name, "library": library,
               "is_function": bool(record["is_function"]),
               "value": record.get("value", 0) & 0xFFFFFFFF}
        existing = by_thunk.get(thunk)
        if existing is None or (
                (row["is_function"] and not existing["is_function"])
                or (row["is_function"] == existing["is_function"]
                    and not existing["name"] and row["name"])):
            by_thunk[thunk] = row
    records = [by_thunk[k] for k in sorted(by_thunk)]
    if len(records) > 65536:
        raise LinkError("imports.bin too many imports")
    strings = bytearray()
    offsets = {}

    def intern(text):
        if text not in offsets:
            offsets[text] = len(strings)
            strings.extend(text.encode("ascii") + b"\x00")
        return offsets[text]

    entries = bytearray()
    for record in records:
        lib_off = intern(record["library"])
        name_off = intern(record["name"])
        entries += struct.pack(
            "<8I", record["thunk"], record["ordinal"],
            1 if record["is_function"] else 0,
            lib_off, len(record["library"]),
            name_off, len(record["name"]), record["value"])
    header = struct.pack("<4s7I", IMPORTS_MAGIC, IMPORTS_VERSION,
                         len(records), 32, 32 + len(entries),
                         len(strings), 0, 0)
    return header + bytes(entries) + bytes(strings)


def parse_imports_bin(data):
    """Parse imports.bin back to a list of dicts (test/verify aid),
    validating like the guest runtime parser."""
    if len(data) < 32:
        raise LinkError("imports.bin too small")
    magic, version, count, entry_size, str_off, str_size, _, _ = \
        struct.unpack_from("<4s7I", data, 0)
    if magic != IMPORTS_MAGIC or version != IMPORTS_VERSION:
        raise LinkError("imports.bin bad magic/version")
    if entry_size != 32 or count > 65536:
        raise LinkError("imports.bin bad count/entrySize")
    if 32 + 32 * count > len(data):
        raise LinkError("imports.bin entries overrun file")
    if str_off < 32 + 32 * count or str_off + str_size > len(data):
        raise LinkError("imports.bin string table overrun file")
    table = data[str_off:str_off + str_size]

    def string_at(offset, length):
        if offset + length >= len(table) \
                or table[offset + length] != 0:
            raise LinkError("imports.bin string out of bounds")
        return table[offset:offset + length].decode("ascii")

    records = []
    previous = 0
    for i in range(count):
        thunk, ordinal, flags, lib_off, lib_len, name_off, \
            name_len, value = struct.unpack_from("<8I", data, 32 + 32 * i)
        if flags & ~1 or thunk <= previous:
            raise LinkError("imports.bin bad flags/order")
        previous = thunk
        records.append({"thunk": thunk, "ordinal": ordinal,
                        "name": string_at(name_off, name_len),
                        "library": string_at(lib_off, lib_len),
                        "is_function": bool(flags & 1), "value": value})
    return records


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 5:
        sys.exit("usage: python3 -m x360.link arm64.o GuestCode.dylib "
                 "entry_hex image_base_hex")
    with open(sys.argv[1], "rb") as fh:
        obj = fh.read()
    try:
        dylib, stats = link_object(obj, int(sys.argv[3], 16),
                                   int(sys.argv[4], 16))
    except LinkError as exc:
        sys.exit("[link] FAILED: %s" % exc)
    with open(sys.argv[2], "wb") as fh:
        fh.write(dylib)
    print("[link] GuestCode.dylib %d bytes, dispatch %d "
          "(range_bodies=%d), external "
          "stubs %d, relocs patched %d, max branch delta %d — linked, "
          "not boot-proven, playable:false"
          % (stats["dylib_bytes"], stats["dispatch_count"],
             stats["range_bodies"],
             stats["external_stubs"], stats["relocs_patched"],
             stats["max_branch_delta"]))
