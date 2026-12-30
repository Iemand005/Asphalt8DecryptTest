from run_q import run

py_code = r"""
import idc, idautils, ida_funcs

for ea in [0xd99530, 0xd99670, 0xd98bd0, 0xa4c3a0]:
    dump_func(ea)

# xrefs to sub_D990B0
w('=== xrefs to sub_D990B0 ===')
for x in idautils.XrefsTo(0xd990b0):
    f = ida_funcs.get_func(x.frm)
    w('  from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))

# Find CloudSave string literal(s)
w('=== CloudSave string xrefs ===')
cfuncs = set()
for s in idautils.Strings():
    v = str(s)
    if v in ('CloudSave', 'seshatSaveKey', 'SeshatFileKey', 'seshatKeyValue') or ('CloudSave' in v and len(v) < 60):
        w('str %r at %s' % (v, hex(s.ea)))
        for x in idautils.XrefsTo(s.ea):
            f = ida_funcs.get_func(x.frm)
            w('  xref from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
            if f and f.end_ea - f.start_ea < 0x8000 and f.start_ea < 0x1200000:
                cfuncs.add(f.start_ea)

for fea in sorted(cfuncs)[:10]:
    dump_func(fea)

# Check ProfileDocument_Save and ProfileDocument_SaveToStream callers and sub_B8A3A0 callers
w('=== callers of sub_B8A3A0 / ProfileDocument_LoadAndValidate / ProfileDocument_Save ===')
for fn in [0xb8a3a0, 0xa4c120]:
    for x in idautils.XrefsTo(fn):
        f = ida_funcs.get_func(x.frm)
        w('  caller of %s: %s (in %s)' % (hex(fn), hex(x.frm), hex(f.start_ea) if f else '?'))
"""

spec = {"py": py_code}
out = run(spec)
open("q_cloud_check.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
