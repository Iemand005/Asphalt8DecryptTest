from run_q import run

py_code = r"""
import idc, ida_funcs, idautils

for ea in [0xed1b20, 0xed18b0, 0xb8ab10, 0xa81fa0, 0xa2e7d0, 0xa31670, 0xa31790, 0xa2e930, 0xd98bd0]:
    dump_func(ea)

w('=== tail disasm of ProfileDocument_CheckStoredToken ===')
cur = 0xb8a320
while cur < 0xb8a395:
    w('%s: %s' % (hex(cur), idc.generate_disasm_line(cur, 0)))
    cur = idc.next_head(cur, 0xb8a395)

# Also find callers of sub_B8A3A0 / who deletes or resets save files when load fails
# and xrefs to sub_B89750 (save token writer)
w('=== callers of sub_B89750 (save token writer) ===')
for x in idautils.XrefsTo(0xb89750):
    f = ida_funcs.get_func(x.frm)
    w('  from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
"""

spec = {"py": py_code}
out = run(spec)
open("q_token_src.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
