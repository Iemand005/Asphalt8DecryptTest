from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes, ida_name

w('=== Named functions containing Debug / Encrypt / DebugSettings ===')
for ea, name in idautils.Names():
    s = str(name)
    if any(k in s for k in ('Debug', 'debugSettings', 'EncryptedStream', 'Encrypt', 'encrypt')):
        if not s.startswith('??_') and 'typeid' not in s and 'sp_counted' not in s:
            f = ida_funcs.get_func(ea)
            w('  %s @ %s (func=%s)' % (s, hex(ea), hex(f.start_ea) if f else 'no'))

# Xrefs to functions of interest (code AND data/vtable refs)
func_targets = [
    ('DebugSettings_Load', 0xa4c480),
    ('SettingsManager_SaveDebugSettings', 0xa4c560),
    ('DebugMenu::Initialize', 0xa80da0),
    ('GS_DebugScreen::ctor', 0xa7f800),
    ('BuildDebugMenuEntries', 0xa000f0),
    ('EncryptedStream::ctor?', 0xe25810),
]

to_dump = set()

for label, fea in func_targets:
    w('=== XREFS to %s (%s) ===' % (label, hex(fea)))
    for x in idautils.XrefsTo(fea):
        f = ida_funcs.get_func(x.frm)
        w('   xref from %s (type %s) in func %s' % (hex(x.frm), x.type, hex(f.start_ea) if f else '?'))
        if f:
            to_dump.add(f.start_ea)
            # 2nd level callers of DebugSettings_Load and DebugMenu::Initialize
            if fea in (0xa4c480, 0xa80da0, 0xa7f800, 0xe25810):
                for x2 in idautils.XrefsTo(f.start_ea):
                    f2 = ida_funcs.get_func(x2.frm)
                    w('       2nd-level xref from %s in %s' % (hex(x2.frm), hex(f2.start_ea) if f2 else '?'))
                    if f2 and x2.type != 3:
                        to_dump.add(f2.start_ea)
        else:
            # data ref (e.g. vtable slot or function pointer table)
            w('   data ref at %s, following xrefs to %s' % (hex(x.frm), hex(x.frm)))
            for x2 in idautils.XrefsTo(x.frm):
                f2 = ida_funcs.get_func(x2.frm)
                w('       ref to slot from %s in %s' % (hex(x2.frm), hex(f2.start_ea) if f2 else '?'))

# Also vtables for GS_DebugScreen (0x138BC74) and EncryptedStream (find from 0xe25810 decompile)
for vt in (0x138bc74, 0x138bbec, 0x138bb8c):
    w('=== Vtable refs at %s ===' % hex(vt))
    for off in (0, 4, 0xfffffffffffffffc):
        pass
    for x in idautils.XrefsTo(vt):
        f = ida_funcs.get_func(x.frm)
        w('   vtable ref from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
        if f:
            to_dump.add(f.start_ea)

# QADEBUG.txt globals: from sub_1216060 disasm get the global address
for stub in (0x1216060, 0x1218D60):
    w('=== stub %s disasm ===' % hex(stub))
    cur = stub
    while cur and cur < stub + 0x30:
        w('   %s: %s' % (hex(cur), idc.generate_disasm_line(cur, 0)))
        for i in range(3):
            v = idc.get_operand_value(cur, i)
            if v and idc.is_loaded(v) and v != stub:
                if ida_funcs.get_func(v) and ida_funcs.get_func(v).start_ea == v:
                    pass
                else:
                    for xx in idautils.XrefsTo(v):
                        ff = ida_funcs.get_func(xx.frm)
                        if ff and ff.start_ea not in (0x1216060, 0x1218D60):
                            w('       global %s xref from %s in %s' % (hex(v), hex(xx.frm), hex(ff.start_ea)))
                            to_dump.add(ff.start_ea)
        nxt = idc.next_head(cur, stub + 0x40)
        if nxt == idc.BADADDR or nxt <= cur:
            break
        cur = nxt

w('=== TOTAL TO DUMP: %d ===' % len(to_dump))
for fea in sorted(to_dump):
    try:
        if ida_funcs.get_func(fea).end_ea - fea < 60000:
            dump_func(fea)
    except Exception as e:
        w('err dump %s: %s' % (hex(fea), e))
"""

spec = {"py": py_code}
out = run(spec)
open("q_debug_menu2.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
