from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_name

for ea in [0xb89db0, 0xd96610, 0xb89750, 0xd99420]:
    dump_func(ea)

# xrefs to dword_13CC174 (cached token)
w('=== xrefs to dword_13CC174 (0x13CC174) ===')
fns = set()
for x in idautils.XrefsTo(0x13CC174):
    f = ida_funcs.get_func(x.frm)
    w('  from %s (func %s): %s' % (hex(x.frm), hex(f.start_ea) if f else '?', idc.generate_disasm_line(x.frm, 0)))
    if f and x.type == 2:  # write
        fns.add(f.start_ea)
for fea in sorted(fns)[:4]:
    dump_func(fea)

# Find "ERROR: corrupted file %s" exact string
w('=== searching string "ERROR: corrupted file %s" ===')
target_eas = []
for s in idautils.Strings():
    if str(s) == 'ERROR: corrupted file %s':
        w('found at %s' % hex(s.ea))
        target_eas.append(s.ea)
seen = set()
for tea in target_eas:
    for x in idautils.XrefsTo(tea):
        f = ida_funcs.get_func(x.frm)
        w('  xref from %s in func %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
        if f and f.start_ea not in seen and f.end_ea - f.start_ea < 0x3000:
            seen.add(f.start_ea)
for fea in sorted(seen)[:6]:
    dump_func(fea)
"""

spec = {"py": py_code}
out = run(spec)
open("q_token_check.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
