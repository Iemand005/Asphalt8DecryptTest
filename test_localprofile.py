from xtea_py import XTEA_DeriveKey_XorFold16, XTEA_DecryptBlocks
import struct

with open('localprofile', 'rb') as f:
    localprofile = f.read()

print('localprofile size:', len(localprofile))
print('First 10 bytes hex:', localprofile[:10].hex(' '))

keys_to_try = ['SeshatFileKey', 'seshatKeyValue', 'seshatSaveKey', 'GLUID', '.xtea']

# Try offset 0, 4, 8
for offset in [0, 4, 8]:
    print('\n--- Offset %d ---' % offset)
    for s in keys_to_try:
        key = XTEA_DeriveKey_XorFold16(s)
        enc_data = localprofile[offset:]
        try:
            dec = XTEA_DecryptBlocks(enc_data, key)
            print('Key %s: decrypted %d bytes from %d enc bytes' % (s, len(dec), len(enc_data)))
            print('  First 16 bytes hex: %s' % dec[:16].hex(' '))
            if dec[:4] == b'<?xml':
                print('    -> XML!')
            if dec[:4] == b'b6 ab':
                print('    -> b6 ab!')
            if dec[:4] == b'ca ee':
                print('    -> ca ee!')
        except Exception as e:
            print('Key %s: Error: %s: %s' % (s, type(e).__name__, str(e)[:60]))
