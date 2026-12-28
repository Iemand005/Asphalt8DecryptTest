import idc, idautils

# Detailed exploration of Seshat strings and their xrefs
# These are likely the key derivation sources for the cloud vault

print("=== SeshatFileKey (0x12a3838) xrefs ===")
for xref_ea in [0x10d6322, 0x10d6b9a, 0x10d7bdb, 0x10d7c0b, 0x10d7c87, 0x10d7c9f]:
    func = idc.get_func_name(xref_ea)
    disasm = idc.generate_disasm_line(xref_ea, 0)
    # Get name of function
    if func:
        print("EA %08x: %s %s" % (xref_ea, func, disasm))
    else:
        print("EA %08x: %s" % (xref_ea, disasm))

print("\n=== seshatKeyValue (0x12a38a4) xrefs ===")
for xref_ea in [0x10d7450, 0x10d7465, 0x10d7479]:
    func = idc.get_func_name(xref_ea)
    disasm = idc.generate_disasm_line(xref_ea, 0)
    if func:
        print("EA %08x: %s %s" % (xref_ea, func, disasm))
    else:
        print("EA %08x: %s" % (xref_ea, disasm))

print("\n=== seshatSaveKey (0x127c3dc) xrefs ===")
for xref_ea in [0x10d95c4, 0x10d95db, 0x10d95f9]:
    func = idc.get_func_name(xref_ea)
    disasm = idc.generate_disasm_line(xref_ea, 0)
    if func:
        print("EA %08x: %s %s" % (xref_ea, func, disasm))
    else:
        print("EA %08x: %s" % (xref_ea, disasm))

# Also check what's at the string data references
print("\n=== String data at SeshatFileKey ===")
# The string constant at 0x12a3838
str_ea = 0x12a3838
str_name = idc.get_str_type(str_ea)
str_len = idc.get_strlit_contents(str_ea, idc.MAXSTR, '')
print("String at %08x: %s" % (str_ea, str_len))

print("\n=== String data at seshatKeyValue ===")
str_ea2 = 0x12a38a4
str_len2 = idc.get_strlit_contents(str_ea2, idc.MAXSTR, '')
print("String at %08x: %s" % (str_ea2, str_len2))

print("\n=== String data at seshatSaveKey ===")
str_ea3 = 0x127c3dc
str_len3 = idc.get_strlit_contents(str_ea3, idc.MAXSTR, '')
print("String at %08x: %s" % (str_ea3, str_len3))
