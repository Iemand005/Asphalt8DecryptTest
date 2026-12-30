from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes

# decompile sub_114281C briefly
dump_func(0x114281c)

# find xrefs to WindowsCreateString and sub_114281C
targets = set()
for name, ea in [('sub_114281C', 0x114281c)]:
    for x in idautils.XrefsTo(ea):
        f = ida_funcs.get_func(x.frm)
        if f:
            targets.add(f.start_ea)
        else:
            targets.add(x.frm)

w('=== callers of sub_114281C (%d) ===' % len(targets))

# find import or thunk for WindowsCreateString
for ea, name in idautils.Names():
    if name and ('WindowsCreateString' in str(name) or 'RoActivateInstance' in str(name) or 'RoGetActivationFactory' in str(name)):
        w('name %s at %s' % (name, hex(ea)))
        for x in idautils.XrefsTo(ea):
            f = ida_funcs.get_func(x.frm)
            w('   xref from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
            if f and f.start_ea not in targets:
                # collect string operands in function
                targets.add(('wcs', f.start_ea))

# For each direct function caller of sub_114281C, collect all string refs in function
cls_names = {}
for item in sorted(targets, key=lambda z: str(z)):
    if isinstance(item, tuple):
        fea = item[1]
    else:
        fea = item
    f = ida_funcs.get_func(fea)
    if not f:
        continue
    strs = []
    cur = f.start_ea
    while cur < f.end_ea:
        for i in range(3):
            v = idc.get_operand_value(cur, i)
            if v and idc.is_loaded(v) and ida_bytes.is_string(ida_bytes.get_full_flags(v)) if hasattr(ida_bytes, 'is_string') else False:
                pass
            if v and idc.is_loaded(v):
                s = ida_bytes.get_strlit_contents(v, -1, idc.STRTYPE_C)
                if s and len(s) > 3 and all(32 <= c < 127 for c in s):
                    strs.append(s.decode('latin1'))
        cur = idc.next_head(cur, f.end_ea)
    for s in set(strs):
        cls_names.setdefault(s, []).append(fea)

w('=== all strings in callers ===')
for s in sorted(cls_names):
    if s.startswith('Windows.') or 'Vault' in s or 'Credential' in s or 'Pass' in s or 'Gaia' in s:
        w('%r -> %s' % (s, [hex(x) for x in cls_names[s]][:8]))
"""

spec = {"py": py_code}
out = run(spec)
open("q_winrt_classes.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
