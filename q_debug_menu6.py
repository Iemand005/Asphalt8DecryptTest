from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes

to_dump = set()

def prev_heads(ea, n=12):
    res = []
    cur = ea
    for _ in range(n):
        cur = idc.prev_head(cur, ea - 0x80)
        if cur == idc.BADADDR or cur >= ea:
            break
        res.append(cur)
    return list(reversed(res))

for label, fea in (('sub_B507A0', 0xb507a0), ('sub_B505B0', 0xb505b0)):
    refs = list(idautils.XrefsTo(fea))
    w('=== %s (%s): %d xrefs ===' % (label, hex(fea), len(refs)))
    for x in refs:
        f = ida_funcs.get_func(x.frm)
        if not f:
            continue
        # check preceding instructions for push 0Ah or mov [esp+...], 0Ah
        is10 = False
        for ph in prev_heads(x.frm, 10):
            dis = idc.generate_disasm_line(ph, 0)
            if ('push' in dis and '0Ah' in dis) or ('10' in dis and ('esp+' in dis or 'ebp-' in dis) and ', 0Ah' in dis):
                is10 = True
        if is10:
            w('  CALL %s with 10 at %s in %s (size 0x%x)' % (label, hex(x.frm), hex(f.start_ea), f.end_ea - f.start_ea))
            for ph in prev_heads(x.frm, 8):
                w('     %s: %s' % (hex(ph), idc.generate_disasm_line(ph, 0)))
            to_dump.add(f.start_ea)
            for x2 in idautils.XrefsTo(f.start_ea):
                f2 = ida_funcs.get_func(x2.frm)
                if f2 and x2.type == 17 and (f2.end_ea - f2.start_ea) < 40000:
                    w('     caller of that: %s' % hex(f2.start_ea))
                    to_dump.add(f2.start_ea)

# Xrefs to DebugMenu::Init, GS_DebugScreen ctor, vtable 0x138bc74, sub_A7FD70
for label, fea in (('DebugMenu::Init', 0xa7fa30), ('GS_DebugScreen ctor', 0xa7f800), ('vtable 138bc74', 0x138bc74), ('sub_A7FD70', 0xa7fd70), ('sub_A80DA0 DebugMenu::Initialize', 0xa80da0)):
    w('=== Xrefs to %s (%s) ===' % (label, hex(fea)))
    for x in idautils.XrefsTo(fea):
        f = ida_funcs.get_func(x.frm)
        w('  xref from %s (type %s) in %s' % (hex(x.frm), x.type, hex(f.start_ea) if f else '?'))
        if f:
            to_dump.add(f.start_ea)
            if label in ('DebugMenu::Init', 'GS_DebugScreen ctor'):
                for x2 in idautils.XrefsTo(f.start_ea):
                    f2 = ida_funcs.get_func(x2.frm)
                    w('     2nd xref from %s (type %s) in %s' % (hex(x2.frm), x2.type, hex(f2.start_ea) if f2 else '?'))
                    if f2:
                        to_dump.add(f2.start_ea)
        elif x.type != 1 or True:
            for x2 in idautils.XrefsTo(x.frm):
                f2 = ida_funcs.get_func(x2.frm)
                w('     data %s ref from %s in %s' % (hex(x.frm), hex(x2.frm), hex(f2.start_ea) if f2 else '?'))
                if f2:
                    to_dump.add(f2.start_ea)

# Keyboard APIs in imports
for ea, name in idautils.Names():
    s = str(name)
    if any(k in s for k in ('GetAsyncKeyState', 'GetKeyState', 'GetKeyboardState', 'RegisterHotKey', 'KeyDown', 'OnKeyDown', 'KeyPressed', 'IsKeyPressed')):
        w('KEYNAME %s @ %s' % (s, hex(ea)))
        for x in idautils.XrefsTo(ea):
            f = ida_funcs.get_func(x.frm)
            if f:
                w('   key xref from %s in %s (size 0x%x)' % (hex(x.frm), hex(f.start_ea), f.end_ea - f.start_ea))
                if (f.end_ea - f.start_ea) < 12000:
                    to_dump.add(f.start_ea)

# Also dump sub_D97050 (PlayerProfile stack wrapper ctor), Settings_Load, sub_B8A630, SaveLocalProfile, sub_D97710, sub_D97B40, sub_D96980, sub_D96B00
for fea in (0xd97050, 0xa4c2c0, 0xb8a630, 0xb8a7e0, 0xd97710, 0xd97b40, 0xd96980, 0xd96b00, 0x9fb4f0, 0x9f8550, 0x9f86d0, 0xa2a630):
    to_dump.add(fea)

w('=== TOTAL TO DUMP: %d ===' % len(to_dump))
for fea in sorted(to_dump):
    try:
        f = ida_funcs.get_func(fea)
        if not f:
            continue
        sz = f.end_ea - f.start_ea
        if sz > 60000:
            w('SKIP HUGE %s size=0x%x' % (hex(fea), sz))
            continue
        dump_func(fea)
    except Exception as e:
        w('err dump %s: %s' % (hex(fea), e))
"""

spec = {"py": py_code}
out = run(spec)
open("q_debug_menu6.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
