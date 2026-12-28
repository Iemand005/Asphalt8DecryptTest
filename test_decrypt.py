from xtea_py import XTEA_DeriveKey_XorFold16, decrypt_save_file
import struct

with open('settings', 'rb') as f:
    settings = f.read()

print('Settings size:', len(settings))
print('First 20 bytes hex:', settings[:20].hex(' '))

keys_to_try = ['SeshatFileKey', 'seshatKeyValue', 'seshatSaveKey', 'GLUID', '.xtea']

for s in keys_to_try:
    key = XTEA_DeriveKey_XorFold16(s)
    # The decrypt_save_file function expects: 0xED + u32_LE_length + encrypted_data
    # But settings has: 0xED + other stuff
    # Let's try different data offsets
    
    # Try offset 5 (skip 0xED + 4 bytes)
    try:
        dec = decrypt_save_file(settings, key)
        first16 = dec[:16].hex(' ') if dec else 'FAILED'
        print('Key', s, ': decrypted from offset 5, first 16 bytes:', first16, 'len=', len(dec) if dec else 0)
    except Exception as e:
        print('Key', s, ': error from offset 5:', str(e)[:60])

    # Try manually: skip 0xED + 4 bytes, decrypt rest
    try:
        # Manually: data after marker+length
        enc_data = settings[5:]  # skip 0xED + u32
        # XTEA_DecryptBlocks
        size = len(enc_data)
        if size >= 8:
            n_blocks = size // 8
            import struct
            result = bytearray()
            key_list = list(key)
            for i in range(n_blocks):
                block = enc_data[i*8:(i+1)*8]
                v = list(struct.unpack('<II', block))
                decrypted = v  # placeholder - need actual XTEA_DecryptBlock
                result.extend(struct.pack('<II', *v))  # just a placeholder
            print('Key', s, ': manual decrypt from offset 5, first 16 bytes:', bytes(result[:16]).hex(' '))
    except Exception as e:
        print('Key', s, ': manual error:', str(e)[:60])

print()
print('--- Trying different format interpretations ---')
# The settings file: 0xED 01 00 00 00 6c 01 00 00 63 01 00 00 84 9c 68 ...
# Byte 0: 0xED
# Bytes 1-4: 01 00 00 00 = u32 1 (could be version or flag)
# Bytes 5-8: 6c 01 00 00 = u32 364 (could be original plaintext length)
# Bytes 9-12: 63 01 00 00 = u32 355 (could be another length or offset)
# Bytes 13-16: 84 9c 68 ... 

# Maybe the format is: 0xED + u32 original_len + encrypted_data
# where original_len = 364 (at bytes 5-8), and encrypted data starts at byte 9
original_len = struct.unpack_from('<I', settings, 5)[0]
print('Original len at offset 5:', original_len)

# Try: marker at 0, length at 5-8, encrypted data at 9+
enc_data_v2 = settings[9:]
print('Encrypted data size (from offset 9):', len(enc_data_v2))

# Try decrypting with key
for s in keys_to_try:
    key = XTEA_DeriveKey_XorFold16(s)
    try:
        # Manual decryption
        dec_data = bytearray()
        for i in range(len(enc_data_v2) // 8):
            block = enc_data_v2[i*8:(i+1)*8]
            import struct as st
            v = list(st.unpack('<II', block))
            # XTEA_DecryptBlock with 16 rounds, delta 0x61C88647
            v0, v1 = v[0], v[1]
            sum_val = 0xC6EF3720  # 16 * 0x9E3779B9
            for _ in range(32):
                v1 -= ((v0 << 4) ^ (v0 >> 5)) + v0 ^ sum_val + key_list[(sum_val >> 11) & 3]
                v0 -= ((v1 << 4) ^ (v1 >> 5)) + v1 ^ sum_val + key_list[sum_val & 3]
                sum_val -= 0x9E3779B9
            dec_data.extend(struct.pack('<II', v0, v1))
        dec_data = bytes(dec_data)
        # Truncate to original_len
        dec_trunc = dec_data[:original_len]
        print('Key', s, ': decrypted, first 32 bytes:', dec_trunc[:32].hex(' '), 'truncated to', original_len)
        # Check if it looks like XML
        if dec_trunc[:4] == b'<?xml':
            print('  -> Starts with XML declaration!')
        if dec_trunc[:8] == b'Asphalt':
            print('  -> Starts with Asphalt!')
    except Exception as e:
        print('Key', s, ': manual decrypt error:', str(e)[:50])
