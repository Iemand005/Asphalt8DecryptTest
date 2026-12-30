from run_q import run

py_code = r"""
import idc, ida_bytes, idautils, struct, ida_name
for ins in [0x11fed82, 0x120abe2]:
    op = idc.get_operand_value(ins, 0)
    s = ida_bytes.get_strlit_contents(op, -1, 0)
    w('STR at ins %s op %s len=%d: %r' % (hex(ins), hex(op), len(s), s))
for nm in ['XTEA_DecryptBlock', 'XTEA_EncryptBlock']:
    ea = idc.get_name_ea_simple(nm)
    w(nm + ' = ' + hex(ea))
    if ea != idc.BADADDR:
        dump_func(ea)
for ea, nm in idautils.Names():
    if nm.startswith('??_7RedundantStream'):
        w('VT %s %s' % (hex(ea), nm))
        raw = ida_bytes.get_bytes(ea, 120)
        for i in range(0, 120, 4):
            val = struct.unpack('<I', raw[i:i+4])[0]
            w('  vt+%d (%s): %08x %s' % (i, hex(ea+i), val, ida_name.get_name(val)))
"""

spec = {
    "names_like": ["RedundantStream"],
    "decompile": ["0xe0c260"],
    "py": py_code,
}
out = run(spec)
open("q_out7.txt", "w", encoding="utf-8").write(out)
print(out)
