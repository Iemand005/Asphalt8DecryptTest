from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes, ida_name

want_strings = {
    'QADEBUG.txt': [],
    'debugSettings': [],
    'debug_overlay.bgin': [],
    'debug_overlay': [],
    'debug_button': [],
    'debug_text_area': [],
    'DebugMenuActiveTab': [],
    'CHEATS@Reset profile': [],
    'CHEATS@Quick Win': [],
    'Debug: Enabled': [],
    'main_menu/options_screen_about_final': [],
    'STR_ABOUT_VERSION': [],
    'WARNING: encryptedSize: %d': [],
    'EncryptedStream': [],
    'DebugCamera': [],
}

found = {}
for s in idautils.Strings():
    v = str(s)
    if v in want_strings:
        found.setdefault(v, []).append(s.ea)
        w('STR %r at %s' % (v, hex(s.ea)))
        for x in idautils.XrefsTo(s.ea):
            f = ida_funcs.get_func(x.frm)
            w('   xref from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
            if f:
                found[v].append(f.start_ea)

# Also find RTTI / class names and vtables for GS_DebugScreen, GS_DebugOptions, GS_DebugGarage, DebugOverlay, DebugButtonWidget
for ea, name in idautils.Names():
    if name and ('DebugScreen' in str(name) or 'DebugOptions' in str(name) or 'DebugGarage' in str(name) or 'DebugOverlay' in str(name) or 'DebugButtonWidget' in str(name)):
        w('NAME %s @ %s' % (name, hex(ea)))

# Decompile the interesting unique functions
targets = set()
for k in ('debugSettings', 'QADEBUG.txt', 'debug_overlay.bgin', 'debug_overlay', 'debug_button', 'DebugMenuActiveTab', 'CHEATS@Reset profile', 'main_menu/options_screen_about_final', 'STR_ABOUT_VERSION', 'WARNING: encryptedSize: %d'):
    for item in found.get(k, []):
        f = ida_funcs.get_func(item)
        if f:
            targets.add(f.start_ea)
        else:
            w('non-func ref for %s: %s -> %s' % (k, hex(item), hex(idc.get_xref_type(item, item)) if False else ''))

# Also xrefs to those addresses themselves (if vtable/data slot referenced the string address)
for k in ('debugSettings', 'DebugMenuActiveTab', 'QADEBUG.txt'):
    for s_ea in found.get(k, [])[:1]:
        pass

w('=== DECOMPILING %d FUNCS ===' % len(targets))
for fea in sorted(targets):
    try:
        dump_func(fea)
    except Exception as e:
        w('err dump %s: %s' % (hex(fea), e))
"""

spec = {"py": py_code}
out = run(spec)
open("q_debug_menu.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
