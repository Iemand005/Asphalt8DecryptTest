#!/usr/bin/env python3
from xtea_py import XTEA_DeriveKey_XorFold16, XTEA_DecryptBlocks, XTEA_DecryptBlock
import struct

with open('settings', 'rb') as f:
    settings = f.read()

print('Settings size:', len(settings))
print('First 20 bytes hex:', settings[:20].hex(' '))

keys_to_try = ['SeshatFileKey', 'seshatKeyValue', 'seshatSaveKey', 'GLUID', '.xtea']

# The format: 0xED + u32(1) + u32(364) + encrypted_data(364 bytes) = 373 total
# So encrypted data starts at offset 9, length 364
enc_data = settings[9:]
print('Encrypted data from offset 9:', len(enc_data), 'bytes')

print('\n=== Testing XTEA_DecryptBlocks ===')
for s in keys_to_try:
    key = XTEA_DeriveKey_XorFold16(s)
    print('\nKey:', s, '=', key.hex(), '(', len(key), 'bytes)')
    
    try:
        dec = XTEA_DecryptBlocks(enc_data, key)
        print('  Decrypted len:', len(dec))
        print('  First 32 bytes:', dec[:32].hex(' '))
        
        # Try truncating to u32@5 value = 364
        original_len = struct.unpack_from('<I', settings, 5)[0]
        dec_trunc = dec[:original_len]
        print('  Truncated to', original_len, 'bytes, first 32:', dec_trunc[:32].hex(' '))
        
        # Check content
        if dec_trunc[:4] == b'<?xml':
            print('  -> Starts with XML declaration!')
        if dec_trunc[:8] == b'AsphaltShop':
            print('  -> AsphaltShop config!')
        if dec_trunc[:4] == b'b6 ab':
            print('  -> b6 ab (from decrypted_localprofile.bin)!')
        if dec_trunc[:4] == b'ca ee':
            print('  -> ca ee (from decrypted_buffer.bin)!')
            
    except Exception as e:
        print('  Error:', type(e).__name__, str(e)[:80])

print('\n=== Testing XTEA_DecryptBlock (single block) ===')
# Try decrypting first 8 bytes of encrypted data with each key
first_block = enc_data[:8]
print('First 8 bytes of encrypted data:', first_block.hex(' '))

for s in keys_to_try:
    key = XTEA_DeriveKey_XorFold16(s)
    decrypted_block = XTEA_DecryptBlock(list(first_block), list(key))
    print('Key', s, ': decrypted block =', struct.pack('<II', *decrypted_block).hex(' '))
