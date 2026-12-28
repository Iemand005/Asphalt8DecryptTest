"""Find functions that assign the GameString at struct offset +0xA0."""
import ida_funcs, ida_name, idautils, idc, ida_hexrays

HERE = r"C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest"
TARGETS = [0xdaa730, 0x9e6080]  # String_AssignCString, GameString::DoAThing
callers = set()
for t in TARGETS:
    for x in idautils.XrefsTo(t):
        f = ida_funcs.get_func(x.frm)
        if f:
            callers.add(f.start_ea)

lines = ["callers=%d" % len(callers)]
hits = []
for ea in sorted(callers):
    try:
        cf = ida_hexrays.decompile(ea)
    except Exception:
        continue
    if not cf:
        continue
    s = str(cf)
    for i, ln in enumerate(s.splitlines()):
        if "0xA0" in ln or "0xA0h" in ln:
            # print surrounding context
            ls = s.splitlines()
            ctx = "\n".join("    " + x for x in ls[max(0, i - 3):i + 4])
            hits.append((hex(ea), ida_name.get_name(ea), hex(ida_funcs.get_func(ea).end_ea), ctx))
            break

lines.append("HITS=%d" % len(hits))
for h in hits:
    lines.append("=" * 80)
    lines.append("FUNC %s %s..%s" % (h[1], h[0], h[2]))
    lines.append(h[3])
with open(HERE + r"\key_write_out.txt", "w", encoding="utf-8") as fp:
    fp.write("\n".join(lines))
print("DONE", len(callers), len(hits))
idc.qexit(0)
