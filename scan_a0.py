import ida_bytes, ida_funcs, ida_name, idc, json

seg = ida_segment.get_segm_by_name(".text") if hasattr(ida_segment, "get_segm_by_name") else None
start, end = 0x9e1000, 0x1236000
needle = b"\xa0\x00\x00\x00"
hits = []
pos = start
while True:
    ea = ida_bytes.find_bytes(needle, range_start=pos, range_end=end)
    if ea is None or ea < 0 or ea + 4 > end:
        break
    pos = ea + 1
    # check for disp32 ModRM at ea-1 or ea-2 (depending on opcode)
    for back in (1, 2, 3):
        c = ea - back
        if c < start:
            continue
        b = ida_bytes.get_byte(c)
        if (b & 0xC0) == 0x80:
            f = ida_funcs.get_func(c)
            if f and f.start_ea <= c < f.end_ea:
                line = idc.generate_disasm_line(c, 0)
                if "+0A0h]" in line or "+0A0h," in line:
                    hits.append((hex(f.start_ea), ida_name.get_name(f.start_ea), hex(c), line))
            break
with open(r"C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest\scan_a0.json", "w") as fp:
    json.dump(hits, fp, indent=1)
print("HITS", len(hits))
idc.qexit(0)
