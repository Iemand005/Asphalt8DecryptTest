from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes

def dump_utf16(ea):
    b = ida_bytes.get_strlit_contents(ea, -1, idc.STRTYPE_C_16)
    return b.decode('utf-16le', 'replace') if b else None

targets = {
    0x1262408: 'ldap_win_credentials.json',
    0x1262424: 's_winLdap_credential',
    0x1274bb8: 'LoginMgr::sOnCredentialAdded OK',
    0x12a3cd4: 'Error getting player credential List from Gaia',
}
funcs = set()
for ea, label in targets.items():
    for x in idautils.XrefsTo(ea):
        f = ida_funcs.get_func(x.frm)
        w('xref to %s from %s in %s' % (label, hex(x.frm), hex(f.start_ea) if f else '?'))
        if f:
            funcs.add(f.start_ea)

for fea in sorted(funcs):
    dump_func(fea)

for ea in [0xd990b0, 0xa81fa0, 0xa31670, 0xa31790, 0xed1df0, 0xed18b0]:
    dump_func(ea)

# Disasm ED27E0 and ED2940 with proper utf16 strings
for start, end in [(0xed27e0, 0xed2890), (0xed2940, 0xed2a00)]:
    w('=== disasm %s..%s ===' % (hex(start), hex(end)))
    cur = start
    while cur < end:
        line = idc.generate_disasm_line(cur, 0)
        extra = ''
        for i in range(2):
            v = idc.get_operand_value(cur, i)
            if v and idc.is_loaded(v):
                s16 = dump_utf16(v)
                s8 = ida_bytes.get_strlit_contents(v, -1, 0)
                if s16 and len(s16) > 2 and all(32 <= ord(c) < 127 for c in s16):
                    extra += ' ; UTF16=%r' % s16
                elif s8 and len(s8) > 3 and all(32 <= c < 127 for c in s8):
                    extra += ' ; ASCII=%r' % s8[:60]
        w('%s: %s%s' % (hex(cur), line, extra))
        cur = idc.next_head(cur, end)
"""

spec = {"py": py_code}
out = run(spec)
open("q_ldap_check.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
