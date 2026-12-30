from run_q import run

py_code = r"""
import idc, idautils, ida_funcs

# Find "___was_deleted" literal(s)
eas = []
for s in idautils.Strings():
    if str(s) == '___was_deleted':
        w('string ___was_deleted at %s' % hex(s.ea))
        eas.append(s.ea)

# Also globals initialized to "___was_deleted" (GameString ctors via xrefs)
funcs = set()
for ea in eas:
    for x in idautils.XrefsTo(ea):
        f = ida_funcs.get_func(x.frm)
        w('  direct xref from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
        if f and f.start_ea == 0x1200000:  # init thunk
            continue
        # find GameString global for this string: check disasm line
        line = idc.generate_disasm_line(x.frm, 0)
        w('     disasm: %s' % line)
        if f:
            funcs.add(f.start_ea)

# Find globals holding "___was_deleted": scan for String_AssignCString with "___was_deleted"
for ea in eas:
    for x in idautils.XrefsTo(ea):
        f = ida_funcs.get_func(x.frm)
        if f and f.end_ea - f.start_ea < 0x100:
            # likely static initializer: mov ecx, offset GLOBAL before call
            cur = f.start_ea
            while cur < f.end_ea:
                val = idc.get_operand_value(cur, 1)
                if idc.print_operand(cur, 0) == 'ecx':
                    pass
                cur = idc.next_head(cur, f.end_ea)
            dump_func(f.start_ea)

# Find GameString global address for ___was_deleted by checking operand of lea/mov ecx near xrefs
g_globals = set()
for ea in eas:
    for x in idautils.XrefsTo(ea):
        f = ida_funcs.get_func(x.frm)
        if f and f.end_ea - f.start_ea < 0x100:
            cur = f.start_ea
            while cur < f.end_ea:
                for i in range(2):
                    v = idc.get_operand_value(cur, i)
                    if 0x13c0000 < v < 0x13d0000:
                        g_globals.add(v)
                cur = idc.next_head(cur, f.end_ea)
w('GameString globals for ___was_deleted: %s' % [hex(g) for g in g_globals])

all_funcs = set(funcs)
for g in g_globals:
    for x in idautils.XrefsTo(g):
        f = ida_funcs.get_func(x.frm)
        if f:
            all_funcs.add(f.start_ea)

w('Total functions referencing ___was_deleted: %d' % len(all_funcs))
for fea in sorted(all_funcs):
    if 0x1200000 <= fea < 0x1240000:
        continue  # skip static ctors/dtors
    dump_func(fea)
"""

spec = {"py": py_code}
out = run(spec)
open("q_was_deleted.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
