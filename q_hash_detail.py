from run_q import run

py_code = r"""
import idc, ida_funcs

for ea in [0xa31700, 0xaaa250, 0xd70350, 0xed2a00, 0xed2890]:
    f = ida_funcs.get_func(ea)
    w('=== FUNC %s %s..%s ===' % (idc.get_func_name(ea), hex(ea), hex(f.end_ea) if f else 0))
    if f and f.end_ea - ea < 0x800:
        cur = ea
        while cur < f.end_ea:
            w('%s: %s' % (hex(cur), idc.generate_disasm_line(cur, 0)))
            cur = idc.next_head(cur, f.end_ea)

w('=== sub_ED1B20 rest 0xed1c60..0xed1df0 ===')
cur = 0xed1c60
while cur < 0xed1df0:
    w('%s: %s' % (hex(cur), idc.generate_disasm_line(cur, 0)))
    cur = idc.next_head(cur, 0xed1df0)
"""

spec = {"py": py_code}
out = run(spec)
open("q_hash_detail.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
