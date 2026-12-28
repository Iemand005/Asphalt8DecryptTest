"""Headless IDAPython query helper: reads query.json, writes query_out.txt."""
import json
import os
import ida_funcs
import ida_bytes
import ida_name
import ida_xref
import idautils
import ida_strlist
import ida_segment
import idc
import ida_hexrays

HERE = r"C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest"
q = json.load(open(os.path.join(HERE, "query.json"), encoding="utf-8"))
out = []


def w(s=""):
    out.append(str(s))


def ea_of(x):
    return int(x, 0) if isinstance(x, str) else x


def dump_func(ea, maxlen=40000):
    f = ida_funcs.get_func(ea)
    if not f:
        w("NO FUNC at %s" % hex(ea))
        return
    ea = f.start_ea
    name = ida_name.get_name(ea)
    w("=" * 90)
    w("FUNC %s %s..%s" % (name, hex(ea), hex(f.end_ea)))
    try:
        cf = ida_hexrays.decompile(ea)
        if cf:
            s = str(cf)
            w(s[:maxlen])
            if len(s) > maxlen:
                w("...TRUNCATED %d" % len(s))
        else:
            w("DECOMPILE FAILED")
    except Exception as e:
        w("DECOMPILE ERROR: %r" % e)


for item in q.get("decompile", []):
    dump_func(ea_of(item))

for item in q.get("disasm", []):
    ea = ea_of(item)
    f = ida_funcs.get_func(ea)
    start = f.start_ea if f else ea
    end = f.end_ea if f else ea + int(q.get("disasm_len", 128))
    w("=" * 90)
    w("DISASM %s..%s" % (hex(start), hex(end)))
    a = start
    while a < end:
        w("%s: %s" % (hex(a), idc.generate_disasm_line(a, 0)))
        a = idc.next_head(a, end)

for item in q.get("xrefs_to", []):
    ea = ea_of(item)
    w("--- XREFS TO %s (%s)" % (hex(ea), ida_name.get_name(ea)))
    for x in idautils.XrefsTo(ea):
        w("  %s from %s (%s) type=%s" % (hex(x.to), hex(x.frm), ida_name.get_name(x.frm), x.type))

for item in q.get("xrefs_from", []):
    ea = ea_of(item)
    w("--- XREFS FROM %s (%s)" % (hex(ea), ida_name.get_name(ea)))
    for x in idautils.XrefsFrom(ea):
        w("  %s to %s (%s)" % (hex(x.frm), hex(x.to), ida_name.get_name(x.to)))

if q.get("strings_like"):
    needles = [s.lower() for s in q["strings_like"]]
    w("=" * 90)
    w("STRINGS")
    for i in range(ida_strlist.get_strlist_qty()):
        entry = ida_strlist.get_strlist_item(i)
        try:
            s = ida_bytes.get_strlit_contents(entry.ea, -1, entry.type)
        except Exception:
            s = None
        if s is None:
            continue
        try:
            t = s.decode("utf-8")
        except Exception:
            t = repr(s)
        if any(n in t.lower() for n in needles):
            w("  %s %s %r" % (hex(entry.ea), str(entry.type), t))

if q.get("names_like"):
    needles = [s.lower() for s in q["names_like"]]
    w("=" * 90)
    w("NAMES")
    for ea, name in ida_name.get_namelist():
        if any(n in name.lower() for n in needles):
            w("  %s %s" % (hex(ea), name))

with open(os.path.join(HERE, "query_out.txt"), "w", encoding="utf-8") as fp:
    fp.write("\n".join(out))
print("WROTE", len(out), "lines")
idc.qexit(0)
