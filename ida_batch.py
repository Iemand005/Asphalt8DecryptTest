"""IDAPython batch script: reads q_spec.json, writes q_result.txt."""
import json
import os
import traceback
import ida_funcs
import ida_name
import ida_xref
import ida_bytes
import idautils
import idc
import ida_hexrays

HERE = r"C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest"
spec = json.load(open(os.path.join(HERE, "q_spec.json"), encoding="utf-8"))
out = []


def w(s=""):
    out.append(str(s))


def ea_of(x):
    return int(x, 0) if isinstance(x, str) else int(x)


def dump_func(ea, maxlen=120000):
    f = ida_funcs.get_func(ea)
    if not f:
        w("NO FUNC at %s (%s)" % (hex(ea), idc.generate_disasm_line(ea, 0)))
        return
    ea = f.start_ea
    name = ida_name.get_name(ea)
    w("=" * 100)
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


for item in spec.get("decompile", []):
    dump_func(ea_of(item))

for item in spec.get("decompile_callers", []):
    target = ea_of(item)
    callers = sorted({ida_funcs.get_func(x.frm).start_ea for x in idautils.XrefsTo(target)
                      if x.type in (ida_xref.fl_CN, ida_xref.fl_CF) and ida_funcs.get_func(x.frm)})
    w("CALLERS OF %s: %d -> %s" % (hex(target), len(callers), [hex(c) for c in callers[:80]]))
    for c in callers[:int(spec.get("max_callers", 40))]:
        dump_func(c)

for item in spec.get("disasm", []):
    ea = ea_of(item)
    length = int(spec.get("disasm_len", 256))
    w("=" * 100)
    w("DISASM %s..%s" % (hex(ea), hex(ea + length)))
    cur = ea
    end = ea + length
    while cur < end and cur != idc.BADADDR:
        w("%s: %s" % (hex(cur), idc.generate_disasm_line(cur, 0)))
        cur = idc.next_head(cur, end)

for item in spec.get("xrefs_to", []):
    ea = ea_of(item)
    w("--- XREFS TO %s (%s)" % (hex(ea), ida_name.get_name(ea)))
    for x in idautils.XrefsTo(ea):
        f = ida_funcs.get_func(x.frm)
        fname = ida_name.get_name(f.start_ea) if f else "?"
        w("  %s from %s (func %s %s) type=%s disasm=%s" % (
            hex(x.to), hex(x.frm), hex(f.start_ea) if f else "?", fname, x.type,
            idc.generate_disasm_line(x.frm, 0)))

for item in spec.get("names_like", []):
    needle = item.lower()
    for ea, name in idautils.Names():
        if needle in name.lower():
            w("NAME %s %s" % (hex(ea), name))

for item in spec.get("strings_like", []):
    needle = item.lower()
    for entry in idautils.Strings():
        s = str(entry)
        if needle in s.lower():
            w("STR %s %r" % (hex(entry.ea), s[:200]))

if spec.get("py"):
    w("=== CUSTOM PY ===")
    try:
        ns = {"w": w, "ida_funcs": ida_funcs, "ida_name": ida_name, "idautils": idautils,
              "idc": idc, "ida_hexrays": ida_hexrays, "ida_bytes": ida_bytes, "dump_func": dump_func}
        exec(spec["py"], ns)
    except Exception:
        w(traceback.format_exc())

with open(os.path.join(HERE, "q_result.txt"), "w", encoding="utf-8") as fp:
    fp.write("\n".join(out))
idc.qexit(0)
