"""Dump IDA local types / struct member offsets (IDA 9.4)."""
import idc
import idautils
import ida_typeinf

out = []
out.append("HAS " + str([x for x in dir(idautils) if "struct" in x.lower() or "name" in x.lower()]))
ti = ida_typeinf.get_idati()
for n in ["PlayerProfile", "ProfileDocument", "GameString", "GameStringData", "XTEAKey", "struct_this_2"]:
    t = ida_typeinf.tinfo_t()
    ok = t.get_named_type(ti, n)
    out.append("TYPE %s %s %s" % (n, ok, str(t)))
    if ok:
        out.append("  size %s" % t.get_size())
        udt = ida_typeinf.udt_type_data_t()
        if t.get_udt_details(udt):
            for m in udt:
                out.append("    %s %s %s" % (hex(m.offset), m.name, str(m.type)))
open(r"C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest\types_out.txt", "w").write("\n".join(out))
idc.qexit(0)
