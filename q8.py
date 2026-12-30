from run_q import run

py_code = r"""
import idc, ida_bytes, struct
# Extract CRC32 table dword_1239610 to verify zlib.crc32
ea = 0x1239610
raw = ida_bytes.get_bytes(ea, 1024)
vals = struct.unpack('<256I', raw)
w('CRC table first 8: %s' % [hex(v) for v in vals[:8]])
w('crc32 check ("123456789") via table vs standard:')
t_crc = 0xFFFFFFFF
for b in b"123456789":
    t_crc = vals[(t_crc ^ b) & 0xFF] ^ (t_crc >> 8)
w('table crc32 = %08x (zlib standard = cbf43926)' % ((~t_crc) & 0xFFFFFFFF))

# Find sub_D99580
ea2 = idc.get_name_ea_simple('sub_D99580')
dump_func(ea2)
"""

spec = {
    "decompile": ["0xe0c400", "0xe0c680", "0xe0c4b0", "0xdd1e70", "0xdd1eb0",
                  "0xe0c4e0", "0xe0c540", "0xe0c5c0", "0xe0c510", "0xe0c570", "0xe0c5a0",
                  "0xd991e0", "0xb8a630", "0xb8a7e0"],
    "py": py_code,
}
out = run(spec)
open("q_out8.txt", "w", encoding="utf-8").write(out)
print("wrote q_out8.txt, len", len(out))
