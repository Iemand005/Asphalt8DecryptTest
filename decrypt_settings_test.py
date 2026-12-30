import struct, zlib

def derive_key(key_source_bytes):
    k = bytearray(16)
    for i, b in enumerate(key_source_bytes):
        k[i & 0xF] ^= b & 0xFF
    return list(struct.unpack('<4I', bytes(k))), bytes(k)

def xtea_decrypt_block(v0, v1, key):
    mask = 0xFFFFFFFF
    s = 0xC6EF3720
    for _ in range(32):
        v1 = (v1 - (((s + key[(s >> 11) & 3]) & mask) ^ ((v0 + (((16 * v0) ^ (v0 >> 5)) & mask)) & mask))) & mask
        s = (s + 0x61C88647) & mask
        v0 = (v0 - (((s + key[s & 3]) & mask) ^ ((v1 + (((16 * v1) ^ (v1 >> 5)) & mask)) & mask))) & mask
    return v0, v1

def xtea_decrypt(data, key):
    out = bytearray()
    for i in range(0, len(data), 8):
        v0, v1 = struct.unpack_from('<2I', data, i)
        d0, d1 = xtea_decrypt_block(v0, v1, key)
        out += struct.pack('<2I', d0, d1)
    return bytes(out)

KEY_SETTINGS = b'trying to map a file opened for writing !'
kw, kb = derive_key(KEY_SETTINGS)
print("settings key bytes:", kb.hex(), "words:", [hex(x) for x in kw])

for fn in ['settings', 'settings.live']:
    try:
        d = open(fn, 'rb').read()
    except FileNotFoundError:
        continue
    print("===", fn, len(d))
    marker = d[0]
    enc_mode, outer_len, inner_len = struct.unpack_from('<3I', d, 1)
    print(f"marker={marker:#x} encMode={enc_mode} outerLen={outer_len} innerLen={inner_len} filesize={len(d)}")
    align8 = (inner_len + 7) & ~7
    enc = d[13:13 + align8]
    print("enc len:", len(enc), "expected align8:", align8)
    dec = xtea_decrypt(enc, kw)
    inner = dec[:inner_len]
    crc_stored = struct.unpack_from('<I', inner, 0)[0]
    crc_calc = zlib.crc32(inner[4:])
    print(f"crc_stored={crc_stored:#010x} crc_calc={crc_calc:#010x} match={crc_stored == crc_calc}")
    print("dec inner hex first 96:", inner[:96].hex(' '))
    print("dec inner ascii:", ''.join(chr(b) if 32 <= b < 127 else '.' for b in inner[:200]))
    outname = fn + '.dec'
    open(outname, 'wb').write(inner)
    open(outname + '.full', 'wb').write(dec)
