import idc, idautils

count = 0
for f in idautils.Functions(0x9e1000, 0x1236000):
    ea = f
    func_end = idautils.get_func(f).end_ea
    while ea < func_end:
        disasm = idc.generate_disasm_line(ea, 0)
        if disasm and '[' in disasm and 'A0' in disasm:
            if count < 30:
                print('EA: %s %s' % (hex(ea), disasm))
                count += 1
        ea = idc.next_head(ea, func_end)

print('\nTotal matches:', count)
