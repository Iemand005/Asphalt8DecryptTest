from run_q import run

py_code = r"""
import idc, ida_bytes, struct, ida_name, idautils, ida_funcs
for ea in [0xe0c6e0, 0xe0c800, 0xe30770, 0xe0cb90]:
    dump_func(ea)

# Find vtable set by sub_E30770
ea = idc.get_name_ea_simple('sub_E30770')
f = ida_funcs.get_func(ea)
w('--- sub_E30770 disasm ---')
cur = f.start_ea
while cur < f.end_ea:
    line = idc.generate_disasm_line(cur, 0)
    w('%s: %s' % (hex(cur), line))
    if 'offset' in line:
        op = idc.get_operand_value(cur, 1 if idc.print_operand(cur, 0).startswith('dword') or True else 0)
    cur = idc.next_head(cur, f.end_ea)
    # check if instruction is mov [..], offset X
for x in idautils.XrefsFrom(f.start_ea):
    pass
# simpler: scan instructions for offset operand pointing into .rdata vtable
cur = f.start_ea
while cur < f.end_ea:
    for i in range(3):
        opval = idc.get_operand_value(cur, i)
        if 0x1200000 < opval < 0x1400000:
            w('  ref from %s op%d -> %s (%s)' % (hex(cur), i, hex(opval), ida_name.get_name(opval)))
    cur = idc.next_head(cur, f.end_ea)
"""

spec = {
    "py": py_code,
}
out = run(spec)
open("q_out10.txt", "w", encoding="utf-8").write(out)
print(out)
