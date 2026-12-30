from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes, ida_name

to_dump = set()
to_disasm = set()

# 1. Disasm of ProfileDocument_SaveToStream to map exact struct offsets
w('=== ProfileDocument_SaveToStream disasm ===')
cur = 0xd97ca0
while cur < 0xd98024:
    line = idc.generate_disasm_line(cur, 0)
    if any(k in line for k in ('+9Ch', '+98h', '+9Ch]', '+A0h', '+A4h', 'XTEA', 'sub_DD8B', 'mov', 'call')):
        w('%s: %s' % (hex(cur), line))
    nxt = idc.next_head(cur, 0xd98024)
    if nxt == idc.BADADDR or nxt <= cur:
        break
    cur = nxt

# Xrefs to ProfileDocument_SaveToStream
w('=== Xrefs to ProfileDocument_SaveToStream (0xd97ca0) ===')
for x in idautils.XrefsTo(0xd97ca0):
    f = ida_funcs.get_func(x.frm)
    w('  xref %s in %s (%s)' % (hex(x.frm), hex(f.start_ea) if f else '?', idc.get_func_name(f.start_ea) if f else ''))

# Find SetSerializationMode and PlayerProfile ctor via names/xrefs to settings string or RedundantStream ctor
for ea, name in idautils.Names():
    s = str(name)
    if 'SerializationMode' in s or 'PlayerProfile' in s or 'ProfileDocument' in s:
        w('NAME %s @ %s' % (s, hex(ea)))

# 2. Callers of LoadDebugSettings, sub_A0C680, sub_115F250, sub_115F320
for label, fea in [('LoadDebugSettings', 0xa0c720), ('sub_A0C680', 0xa0c680), ('QaDebugCheck sub_115F250', 0x115f250), ('QaFileCheck sub_115F320', 0x115f320), ('sub_A8DEA0', 0xa8dea0), ('sub_D51E90', 0xd51e90), ('Game::UpdateFrame', 0xa29260)]:
    w('=== Xrefs to %s (%s) ===' % (label, hex(fea)))
    for x in idautils.XrefsTo(fea):
        f = ida_funcs.get_func(x.frm)
        w('  xref from %s (type %s) in %s (%s)' % (hex(x.frm), x.type, hex(f.start_ea) if f else '?', idc.get_func_name(f.start_ea) if f else ''))
        if f and label in ('LoadDebugSettings', 'sub_A0C680', 'QaDebugCheck sub_115F250', 'sub_A8DEA0'):
            to_dump.add(f.start_ea)

to_dump.update([0xa0c680, 0x115f250, 0x115f320, 0xa29260, 0xa000f0, 0x9fb250, 0x9fb6e0, 0xa8dea0, 0xa7fa30, 0xa7fcc0, 0xa7fd70, 0xa80da0])

# Find who writes g_IsRestrictedDebugMenu (0x13c3d53) indirectly via init tables or offsets: check its initial byte value in IDB
w('g_IsRestrictedDebugMenu initial byte: %s' % hex(ida_bytes.get_byte(0x13c3d53)))
w('g_DebugEnabled initial byte: %s' % hex(ida_bytes.get_byte(0x13c3f78)))
# Find nearby named globals around 0x13c3f78 and 0x13c3d53
for ea in range(0x13c3d00, 0x13c4000, 4):
    nm = idc.get_name(ea)
    if nm:
        w('  near global %s @ %s (byte=%s)' % (nm, hex(ea), hex(ida_bytes.get_byte(ea))))

# Also check key/input related named functions that read g_DebugEnabled or open GS_DebugScreen
# Search strings for key names or debug gestures
for s in idautils.Strings():
    v = str(s)
    if v in ('VK_F1', 'VK_F2', 'VK_F12', 'F1', 'F12', 'BACKQUOTE', '~', '`') or 'options_screen_about' in v:
        pass

w('=== TOTAL TO DUMP: %d ===' % len(to_dump))
for fea in sorted(to_dump):
    try:
        dump_func(fea)
    except Exception as e:
        w('err dump %s: %s' % (hex(fea), e))
"""

spec = {"py": py_code}
out = run(spec)
open("q_debug_menu4.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
