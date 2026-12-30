from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes, ida_name

to_dump = set()

globals_of_interest = [
    ('g_DebugEnabled', 0x13c3f78),
    ('g_IsRestrictedDebugMenu', 0x13c3d53),
    ('debugSettingsManager', 0x13c3c88),
]

for label, ga in globals_of_interest:
    refs = list(idautils.XrefsTo(ga))
    w('=== %s (%s): %d xrefs ===' % (label, hex(ga), len(refs)))
    for x in refs:
        f = ida_funcs.get_func(x.frm)
        if f:
            w('   code xref %s (type %s) in %s (%s)' % (hex(x.frm), x.type, hex(f.start_ea), idc.get_func_name(f.start_ea)))
            to_dump.add(f.start_ea)
        else:
            w('   data xref %s' % hex(x.frm))

# QADEBUG.txt global std::string addresses from the 12 init stubs
stub_addrs = [0x1216060,0x12166c0,0x1216af0,0x1216fe0,0x1217410,0x1217840,0x1217c90,0x12180c0,0x1218500,0x1218930,0x1218d60,0x1219190]
qaglobals = []
for sa in stub_addrs:
    cur = sa
    for _ in range(6):
        if idc.print_insn_mnem(cur) == 'mov' and idc.get_operand_type(cur, 0) == 1:
            v = idc.get_operand_value(cur, 1)
            if v:
                qaglobals.append((hex(sa), v))
        cur = idc.next_head(cur, sa + 0x40)

w('=== QADEBUG global std::string addresses ===')
for s_hex, ga in qaglobals:
    w('%s -> global %s' % (s_hex, hex(ga)))
    # search binary for little-endian dword of ga across whole IDB
    pat = '%02X %02X %02X %02X' % (ga & 0xff, (ga >> 8) & 0xff, (ga >> 16) & 0xff, (ga >> 24) & 0xff)
    ea = 0
    cnt = 0
    while True:
        found_ea = ida_bytes.find_bytes(bytes([ga & 0xff, (ga >> 8) & 0xff, (ga >> 16) & 0xff, (ga >> 24) & 0xff]), ea) if hasattr(ida_bytes, 'find_bytes') else None
        break
    # simpler: xrefs to the global address itself (IDA tracks operand refs for mov reg, offset global)
    for x in idautils.XrefsTo(ga):
        f = ida_funcs.get_func(x.frm)
        w('   xref from %s (type %s) in %s' % (hex(x.frm), x.type, hex(f.start_ea) if f else '?'))
        if f and f.start_ea not in stub_addrs:
            to_dump.add(f.start_ea)
        elif not f:
            # pointer in a table -> find xrefs to that table slot
            for x2 in idautils.XrefsTo(x.frm):
                f2 = ida_funcs.get_func(x2.frm)
                w('       table slot %s referenced from %s in %s' % (hex(x.frm), hex(x2.frm), hex(f2.start_ea) if f2 else '?'))
                if f2:
                    to_dump.add(f2.start_ea)

# Specific named functions to dump
named_targets = [
    0xa0c720,  # LoadDebugSettings
    0xa0c9b0,  # SaveDebugSettings
    0xa7fa30,  # DebugMenu::Init
    0x9fb250,  # factory calling GS_DebugScreen ctor
    0xa7fcc0,  # SaveDebugSettings_0
    0xa807d0,  # BuildDebugMenuEntries caller
    0xe0d140,  # XTEA_EncryptBlocks
    0xe0cfe0,  # XTEA_EncryptBlock
    0xe25810,  # EncryptedStream string ref func
]
for fea in named_targets:
    to_dump.add(fea)

# Callers of XTEA_EncryptBlocks / XTEA_EncryptBlock to see encryption toggle
for fea in (0xe0d140, 0xe0cfe0, 0xe0d1f0, 0xe0d060):
    w('=== XTEA func %s callers ===' % hex(fea))
    for x in idautils.XrefsTo(fea):
        f = ida_funcs.get_func(x.frm)
        w('   xref from %s in %s (%s)' % (hex(x.frm), hex(f.start_ea) if f else '?', idc.get_func_name(f.start_ea) if f else ''))
        if f:
            to_dump.add(f.start_ea)

w('=== TOTAL TO DUMP: %d ===' % len(to_dump))
for fea in sorted(to_dump):
    try:
        sz = ida_funcs.get_func(fea).end_ea - fea
        w('DUMPING %s size=0x%x' % (hex(fea), sz))
        dump_func(fea)
    except Exception as e:
        w('err dump %s: %s' % (hex(fea), e))
"""

spec = {"py": py_code}
out = run(spec)
open("q_debug_menu3.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
