from run_q import run

py_code = r"""
import idc, idautils, ida_funcs, ida_bytes, ida_name

to_dump = set()

def note_xrefs(label, ea, dump_caller=True, depth2=False):
    w('=== Xrefs to %s (%s) ===' % (label, hex(ea)))
    for x in idautils.XrefsTo(ea):
        f = ida_funcs.get_func(x.frm)
        w('  xref from %s (type %s) in %s (%s)' % (hex(x.frm), x.type, hex(f.start_ea) if f else '?', idc.get_func_name(f.start_ea) if f else ''))
        if f and dump_caller:
            to_dump.add(f.start_ea)
            if depth2:
                for x2 in idautils.XrefsTo(f.start_ea):
                    f2 = ida_funcs.get_func(x2.frm)
                    w('     2nd xref from %s (type %s) in %s' % (hex(x2.frm), x2.type, hex(f2.start_ea) if f2 else '?'))
                    if f2 and x2.type == 17 and (f2.end_ea - f2.start_ea) < 30000:
                        to_dump.add(f2.start_ea)
        elif not f:
            # data ref (vtable or registration struct): find code xrefs to this data slot
            for x2 in idautils.XrefsTo(x.frm):
                f2 = ida_funcs.get_func(x2.frm)
                w('     data slot %s referenced from %s in %s' % (hex(x.frm), hex(x2.frm), hex(f2.start_ea) if f2 else '?'))
                if f2 and dump_caller:
                    to_dump.add(f2.start_ea)

note_xrefs('GS_DebugScreen factory sub_9FB250', 0x9fb250, True, True)
note_xrefs('SomeDebugButtonHandlersWihSeshatInit', 0xc961e0, True, True)
note_xrefs('SaveDebugSettings', 0xa0c9b0, True, True)
note_xrefs('SaveDebugSettings_2', 0xa276f0, True, True)
note_xrefs('SaveDebugSettings_1', 0xd533f0, True, True)
note_xrefs('SettingsManager_SaveDebugSettings', 0xa4c560, True, True)
note_xrefs('PlayerProfile::SetSerializationMode', 0xd98310, True, False)

# String xrefs for GS_DebugScreen, GS_DebugOptions, GS_DebugGarage
for target_s in ('GS_DebugScreen', 'GS_DebugOptions', 'GS_DebugGarage'):
    for s in idautils.Strings():
        if str(s) == target_s:
            w('String %s at %s' % (target_s, hex(s.ea)))
            for x in idautils.XrefsTo(s.ea):
                f = ida_funcs.get_func(x.frm)
                w('   str xref from %s in %s' % (hex(x.frm), hex(f.start_ea) if f else '?'))
                if f:
                    to_dump.add(f.start_ea)
                    for x2 in idautils.XrefsTo(f.start_ea):
                        f2 = ida_funcs.get_func(x2.frm)
                        if f2 and x2.type == 17:
                            to_dump.add(f2.start_ea)

# PlayerProfile +0x9C / +0x98 / +0xA0 / +0xA4 writers via mov
w('=== Scanning .text for writes to [reg+98h/9Ch/A0h/A4h] ===')
text_segs = [s for s in idautils.Segments() if idc.get_segm_name(s) == '.text']
seg_start, seg_end = text_segs[0], idc.get_segm_end(text_segs[0])
w('text range %s..%s' % (hex(seg_start), hex(seg_end)))
cnt = 0
for ea in idautils.Heads(seg_start, seg_end):
    if idc.print_insn_mnem(ea) != 'mov':
        continue
    if idc.get_operand_type(ea, 0) != 4:  # o_displ
        continue
    op0 = idc.print_operand(ea, 0)
    low = op0.lower()
    if 'ebp' not in low and 'esp' not in low:
        for tag in ('+9ch]', '+98h]', '+a0h]', '+a4h]'):
            if tag in low:
                f = ida_funcs.get_func(ea)
                w('  WRITE %s %s : %s' % (hex(ea), idc.generate_disasm_line(ea, 0), hex(f.start_ea) if f else '?'))
                if f and tag in ('+9ch]', '+a0h]', '+a4h]'):
                    to_dump.add(f.start_ea)
                break
    cnt += 1

# Directly dump key PlayerProfile / settings functions
for fea in (
    0xd98310, # SetSerializationMode
    0xb893f0, # PlayerProfile ctor
    0xb7c310, # InitProfile
    0xd971e0, # LoadFromStream
    0xd97580, # ParseStream
    0xd99380, # ProfileDocument_LoadFromFile
    0xd991e0, # ProfileDocument_Save
    0xa4c120, # ProfileDocument_LoadAndValidate
    0xa4c1e0, # ProfileDocument_SaveIfReady
    0xb88f60, # PlayerProfileMgr_InitializeProfiles
    0xb8a3a0, # sub_B8A3A0 (profile/localprofile load)
    0xb89db0, # CheckStoredToken
    0xa0c9b0, # SaveDebugSettings
    0xa276f0, # SaveDebugSettings_2
    0xd533f0, # SaveDebugSettings_1
    0xc961e0, # SomeDebugButtonHandlersWihSeshatInit
):
    to_dump.add(fea)

# Remove huge functions we already have or don't need (>80KB)
w('=== TOTAL TO DUMP: %d ===' % len(to_dump))
for fea in sorted(to_dump):
    try:
        f = ida_funcs.get_func(fea)
        if not f:
            continue
        sz = f.end_ea - f.start_ea
        if sz > 90000:
            w('SKIP HUGE %s size=0x%x' % (hex(fea), sz))
            continue
        dump_func(fea)
    except Exception as e:
        w('err dump %s: %s' % (hex(fea), e))
"""

spec = {"py": py_code}
out = run(spec)
open("q_debug_menu5.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
