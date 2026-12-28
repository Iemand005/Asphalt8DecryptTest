from xtea_py import XTEA_DeriveKey_XorFold16, XTEA_DecryptBlock, XTEA_DecryptBlocks
import struct

with open('profile', 'rb') as f:
    profile = f.read()

print('Profile size:', len(profile))
print('First 10 bytes hex:', profile[:10].hex(' '))
print('Byte 0:', hex(profile[0]), 'Byte 1:', hex(profile[1]))
print('u32 at offset 1:', struct.unpack_from('<I', profile, 1)[0])

keys_to_try = ['SeshatFileKey', 'seshatKeyValue', 'seshatSaveKey', 'GLUID', '.xtea']

# Try decrypting from different offsets
for offset in [0, 4, 8]:
    print('\n--- Trying offset %d ---' % offset)
    for s in keys_to_try:
        key = XTEA_DeriveKey_XorFold16(s)
        enc_data = profile[offset:]
        block_count = len(enc_data) // 8
        if block_count == 0:
            print('  Key %s: not enough data' % s)
            continue

        try:
            dec = XTEA_DecryptBlocks(enc_data, key)
            print('  Key %s: decrypted %d bytes from %d enc bytes' % (s, len(dec), len(enc_data)))
            print('    First 16 bytes hex: %s' % dec[:16].hex(' '))

            # Check for recognizable patterns
            if dec[:4] == b'<?xml':
                print('    -> XML!')
            if dec[:8] == b'Asphalt':
                print('    -> Asphalt!')
            if dec[:4] == b'b6 ab':
                print('    -> b6 ab!')
            if dec[:4] == b'ca ee':
                print('    -> ca ee!')
        except Exception as e:
            print('  Key %s: Error: %s: %s' % (s, type(e).__name__, str(e)[:60]))
