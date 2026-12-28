import idc, idautils

# Explore the SeshatFileKey string references
# 0x12a3838 'SeshatFileKey' has xrefs: 0x10d6322, 0x10d6b9a, 0x10d7bdb, 0x10d7c0b, 0x10d7c87, 0x10d7c9f
# These are data xrefs (type 1), so they point to where the string is used

# Let's look at the code around each xref
for xref_ea in [0x10d6322, 0x10d6b9a, 0x10d7bdb, 0x10d7c0b, 0x10d7c87, 0x10d7c9f]:
    # Get the function containing this EA
    func_ea = idc.get_func_name(xref_ea)
    if func_ea != '':
        print('\nFunction: %s' % func_ea)
        # Get function boundaries
        func_start = idc.get_name_ea(func_ea)
        func_end = idc.get_wordex(func_ea, 0)  # not sure about this
        # Disassemble around the xref
        disasm = idc.generate_disasm_line(xref_ea, 0)
        print('  Xref EA %08x: %s' % (xref_ea, disasm))
    else:
        print('\nEA %08x: not in a function' % xref_ea)
        disasm = idc.generate_disasm_line(xref_ea, 0)
        print('  Disasm: %s' % disasm)

# Also check 0x12a38a4 'seshatKeyValue'
print('\n\n--- seshatKeyValue xrefs ---')
for xref_ea in [0x10d7450, 0x10d7465, 0x10d7479]:
    func_ea = idc.get_func_name(xref_ea)
    if func_ea != '':
        print('\nFunction: %s' % func_ea)
        disasm = idc.generate_disasm_line(xref_ea, 0)
        print('  Xref EA %08x: %s' % (xref_ea, disasm))
    else:
        print('\nEA %08x: not in a function' % xref_ea)
        disasm = idc.generate_disasm_line(xref_ea, 0)
        print('  Disasm: %s' % disasm)

# And 0x127c3dc 'seshatSaveKey'
print('\n\n--- seshatSaveKey xrefs ---')
for xref_ea in [0x10d95c4, 0x10d95db, 0x10d95f9]:
    func_ea = idc.get_func_name(xref_ea)
    if func_ea != '':
        print('\nFunction: %s' % func_ea)
        disasm = idc.generate_disasm_line(xref_ea, 0)
        print('  Xref EA %08x: %s' % (xref_ea, disasm))
    else:
        print('\nEA %08x: not in a function' % xref_ea)
        disasm = idc.generate_disasm_line(xref_ea, 0)
        print('  Disasm: %s' % disasm)
