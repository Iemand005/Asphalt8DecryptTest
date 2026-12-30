from run_q import run

py_code = r"""
import idc, ida_funcs, idautils, ida_bytes

def dump_func_disasm(ea):
    f = ida_funcs.get_func(ea)
    w('=== FUNC %s %s..%s ===' % (idc.get_func_name(ea), hex(ea), hex(f.end_ea) if f else 0))
    if not f:
        return
    cur = f.start_ea
    while cur < f.end_ea:
        line = idc.generate_disasm_line(cur, 0)
        extra = ''
        for i in range(3):
            v = idc.get_operand_value(cur, i)
            if v and idc.is_loaded(v):
                s8 = ida_bytes.get_strlit_contents(v, -1, 0)
                s16 = ida_bytes.get_strlit_contents(v, -1, idc.STRTYPE_C_16)
                if s16 and len(s16) > 1 and all(32 <= c < 127 for c in s16):
                    extra += ' ; U=%r' % s16[:80]
                elif s8 and len(s8) > 2 and all(32 <= c < 127 for c in s8):
                    extra += ' ; S=%r' % s8[:80]
        w('%s: %s%s' % (hex(cur), line, extra))
        cur = idc.next_head(cur, f.end_ea)

for ea in [0xa2e7d0, 0xa31820, 0xa318c0, 0xa3aad0, 0xed2890, 0xed2a00, 0xa318e0, 0xa31900, 0xa31920]:
    dump_func_disasm(ea)

# dump data strings around stru_1262460 and stru_1262530
for ea in [0x1262460, 0x12624a4, 0x12624b0, 0x1262530]:
    s8 = ida_bytes.get_strlit_contents(ea, -1, 0)
    s16 = ida_bytes.get_strlit_contents(ea, -1, idc.STRTYPE_C_16)
    w('str at %s: ascii=%r utf16=%r' % (hex(ea), s8, s16))

# sub_B89750 tail (insert into map) 0xb89900..0xb89da4
w('=== sub_B89750 tail ===')
cur = 0xb89900
while cur < 0xb89da4:
    w('%s: %s' % (hex(cur), idc.generate_disasm_line(cur, 0)))
    cur = idc.next_head(cur, 0xb89da4)
"""

spec = {"py": py_code}
out = run(spec)
open("q_winrt_detail.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
