import ida_funcs
import ida_name
import ida_bytes
import ida_kernwin
import ida_nalt
import idc
import json

out = r"C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest\labels.json"
names = []
for i in range(ida_funcs.get_func_qty()):
    f = ida_funcs.getn_func(i)
    ea = f.start_ea
    n = ida_name.get_name(ea)
    if n and not n.startswith(("sub_", "j_", "nullsub_", "unknown_", "loc_")):
        names.append({"ea": hex(ea), "name": n, "end": hex(f.end_ea),
                      "cmt": idc.get_func_cmt(ea, 0) or ""})
with open(out, "w", encoding="utf-8") as fp:
    json.dump(names, fp, indent=2)
print("LABELS", len(names))
idc.qexit(0)
