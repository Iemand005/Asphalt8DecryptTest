from run_q import run

py_code = r"""
import idc, ida_funcs, idautils, ida_bytes, struct

def disasm_range(start, end):
    cur = start
    while cur < end:
        w('%s: %s' % (hex(cur), idc.generate_disasm_line(cur, 0)))
        cur = idc.next_head(cur, end)

for ea in [0xed27e0, 0xed2940, 0xed2890, 0xaaa250, 0xd70350, 0xed2a00, 0xa31700, 0xd51500]:
    f = ida_funcs.get_func(ea)
    w('=== disasm func %s %s ===' % (idc.get_func_name(ea), hex(ea)))
    if f:
        disasm_range(f.start_ea, f.end_ea)
    # print any string operands referenced
    if f:
        for h in idautils.FuncItems(f.start_ea):
            for opn in range(3):
                val = idc.get_operand_value(h, opn)
                if val and idc.is_loaded(val):
                    s = ida_bytes.get_strlit_contents(val, -1, 0)
                    if s:
                        w('   str ref at %s: %r' % (hex(h), s[:120]))
                    s2 = ida_bytes.get_strlit_contents(val, -1, 1)  # utf16? STRTYPE_C_16 = 1? use get_strlit_contents with STRTYPE_C_16
            # also check utf-16 strings via idc.get_strlit_contents(val, -1, idc.STRTYPE_C_16)

w('=== sub_B8AB10 disasm ===')
f = ida_funcs.get_func(0xb8ab10)
if f:
    disasm_range(f.start_ea, f.end_ea)

w('=== CheckStoredToken compare region 0xb8a280..0xb8a325 ===')
disasm_range(0xb8a280, 0xb8a325)

w('=== CheckStoredToken key build 0xb89f80..0xba0200? find call to sub_D51500 ===')
f = ida_funcs.get_func(0xb89db0)
for h in idautils.FuncItems(f.start_ea):
    line = idc.generate_disasm_line(h, 0)
    if 'call' in line and ('sub_' in line or 'strcmp' in line or 'memcmp' in line or 'wcscmp' in line):
        pass
# Print disasm from 0xb8a2a0? Let's print region around sub_A135A0 and strcmp
for h in idautils.FuncItems(f.start_ea):
    line = idc.generate_disasm_line(h, 0)
    if any(k in line for k in ['call', 'strcmp', 'lstrcmp']):
        pass
# simpler: find where v31 and chars2 compared near 0xb8a2xx
w('=== CheckStoredToken 0xb8a240..0xb8a290 ===')
disasm_range(0xb8a240, 0xb8a290)

# sub_ED27E0 helper callers / related sub_ED26xx strings
w('=== sub_ED1B20 disasm around calls ===')
disasm_range(0xed1b20, 0xed1c80)
"""

spec = {"py": py_code}
out = run(spec)
open("q_token_src2.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
