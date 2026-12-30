from run_q import run

py_code = r"""
import idc, ida_funcs
for ea in [0xe0c400, 0xe0c450, 0xe0c1c0, 0xe0c140, 0xe0c170]:
    f = ida_funcs.get_func(ea)
    w('=== FUNC %s %s..%s ===' % (idc.get_func_name(ea), hex(f.start_ea), hex(f.end_ea)))
    cur = f.start_ea
    while cur < f.end_ea:
        w('%s: %s' % (hex(cur), idc.generate_disasm_line(cur, 0)))
        cur = idc.next_head(cur, f.end_ea)
# Also find all calls inside sub_E0C400 to sub_* and decompile them
import idautils, ida_xref
f = ida_funcs.get_func(0xe0c400)
callees = set()
for h in idautils.FuncItems(f.start_ea):
    for x in idautils.CodeRefsFrom(h, 0):
        ff = ida_funcs.get_func(x)
        if ff and ff.start_ea == x and ff.start_ea != 0xe0c400:
            nm = idc.get_func_name(x)
            if not nm.startswith('__') and 'security' not in nm.lower() and nm not in ('sub_1142CAE',):
                callees.add(x)
for c in sorted(callees):
    dump_func(c)
"""

spec = {
    "py": py_code,
}
out = run(spec)
open("q_out9.txt", "w", encoding="utf-8").write(out)
print("wrote q_out9.txt, len", len(out))
