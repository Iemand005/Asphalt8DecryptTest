"""Scan all .text instructions for 0A0h (disp or immediate); write scan_a0_all.json."""
import json
import idautils
import ida_funcs
import idc

hits = []
for f in idautils.Functions(0x9e1000, 0x1236000):
    ea = f
    while ea < ida_funcs.get_func(f).end_ea:
        line = idc.generate_disasm_line(ea, 0) or ""
        if "0A0h" in line:
            hits.append([hex(f), idc.get_func_name(f), hex(ea), line])
        ea = idc.next_head(ea, ida_funcs.get_func(f).end_ea)

with open(r"C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest\scan_a0_all.json", "w") as fp:
    json.dump(hits, fp, indent=1)
print("HITS", len(hits))
idc.qexit(0)
