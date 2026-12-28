#!/usr/bin/env python
"""IDA Python script to query fresh analysis"""
import idc, idautils, idc

# Dump all functions with disassembly to output
def dump_func(ea):
    name = idc.get_func_name(ea)
    disasm = []
    while ea < idc.get_wordex(ea, 0) and len(disasm) < 50:
        line = idc.generate_disasm_line(ea, 0)
        if line:
            disasm.append(line)
        ea = idc.next_head(ea, idc.get_max_ea())
    return disasm

# Search for key functions and their cross-references
targets = [
    "PlayerProfile::LoadFromStream",
    "ProfileDocument_SaveToStream", 
    "XTEA_DeriveKey_XorFold16",
    "PlayerProfile+0xA0",
    "sub_DD8B70",
]

for name in targets:
    ea = idc.get_name_ea_simple(name)
    if ea != idc.BADADDR:
        print(f"\n=== {name} at 0x{ea:08X} ===")
        func_ea = idc.get_start_address(ea)
        # Get function name
        fname = idc.get_func_name(func_ea) if func_ea != idc.BADADDR else "unknown"
        print(f"Function: {fname} at 0x{fname:08X}" if fname != "unknown" else f"EA: 0x{ea:08X}")
        
        # Get code references to this function
        xrefs = list(idautils.CodeRefsTo(ea, False))
        print(f"Code refs from: {len(xrefs)}")
        for xref in xrefs[:5]:  # Show first 5
            print(f"  0x{xref:08x} -> {idc.get_func_name(idc.get_func(xref))}")
    else:
        print(f"\n=== {name}: NOT FOUND in IDB ===")

# Also dump all function names and addresses
print("\n\n=== ALL FUNCTIONS (first 50) ===")
count = 0
for ea in idautils.Functions():
    if count >= 50:
        break
    name = idc.get_func_name(ea)
    print(f"  0x{ea:08X}: {name}")
    count += 1
PYEOF