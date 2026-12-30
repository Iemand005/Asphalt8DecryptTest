from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes

terms = ['gluid', 'gaia', 'seshat', 'passwordvault', 'webcredential', 'credential', 'vault', 'oauth']
hits = {}
for s in idautils.Strings():
    txt = str(s)
    low = txt.lower()
    for t in terms:
        if t in low and len(txt) < 160:
            hits.setdefault(t, []).append((hex(s.ea), txt))

for t in terms:
    lst = hits.get(t, [])
    w('=== TERM %s: %d hits ===' % (t, len(lst)))
    for ea, txt in lst[:40]:
        w('  %s %r' % (ea, txt))

# Decompile functions containing xrefs to GLUID 0x12a3830 and SeshatFileKey 0x12a3838
seen_funcs = set()
for target in [0x12a3830, 0x12a3838, 0x12a38a4]:
    for x in idautils.XrefsTo(target):
        f = ida_funcs.get_func(x.frm)
        if f and f.start_ea not in seen_funcs:
            seen_funcs.add(f.start_ea)
            w('--- xref to %s from func %s ---' % (hex(target), hex(f.start_ea)))
for fea in sorted(seen_funcs)[:6]:
    dump_func(fea)
"""

spec = {"py": py_code}
out = run(spec)
open("q_vault_check.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
