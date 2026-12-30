from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes, ida_nalt

lo = 0x8ab180 + 0x9e1600
hi = 0x8ab440 + 0x9e1600
w('=== strings region ===')
for s in idautils.Strings():
    if lo - 0x200 <= s.ea <= hi + 0x400:
        w('%s: %r' % (hex(s.ea), str(s)))

# Also dump raw bytes at 0x128c7c0..0x128c9c0 as hex/strings manually to catch wide strings
ea = 0x8ab3fd + 0x9e1600
raw16 = ida_bytes.get_bytes(ea - 0x40, 0x180)
w('raw16 around auth_credentials: %r' % raw16)

# find xrefs to strings containing keywords across whole idb
targets = []
for s in idautils.Strings():
    v = str(s)
    if ('Error getting a stored' in v) or ('auth_credentials' == v) or ('GLUID' == v) or ('credential' == v and 0x128b000 <= s.ea <= 0x1290000):
        w('target str %s %r' % (hex(s.ea), v))
        for x in idautils.XrefsTo(s.ea):
            f = ida_funcs.get_func(x.frm)
            w('   xref from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
            if f:
                targets.append(f.start_ea)

# Also search data for pointer to '_GAIA_ANON_GLUID' or wide equivalents constructed via offset (data arrays of pointers)
# Search binary patterns of immediate stack-built '_GAIA' via hex byte search in IDA
for pat in ['5F 47 41 49', '47 41 49 41', '47 4C 55 49', '55 53 45 52 4E 41']:
    ea_found = idc.find_binary(0, idc.BADADDR, pat, 16, idc.SEARCH_DOWN) if hasattr(idc, 'find_binary') else None

out_funcs = list(dict.fromkeys(targets))
for fea in out_funcs[:10]:
    try:
        dump_func(fea)
    except Exception as e:
        w('err dump %s: %s' % (hex(fea), e))
"""

spec = {"py": py_code}
out = run(spec)
open("q_cred_store.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
