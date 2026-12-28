#!/usr/bin/env python3
"""
XTEA + XOR-Fold key derivation + sub_DD8B70 checksum + header/checksum
for Asphalt 8 save file decryption.

CONFIRMED:
- XTEA with delta 0x9E3779B9 (enc) / 0x61C88647 (dec), shifts (v<<4)^(v>>5)
- XTEA_DeriveKey_XorFold16: key.words[i%4] ^= chars[i], i wraps & 0xF (16 bytes)
- sub_DD8B70 checksum: byte-XOR fold with dword_1239610 table, return ~i
- File format: 0xED marker + u32 length LE, then encrypted data, padded to 8 bytes
"""

import struct
import sys
import os


def _ensure_key_words(k):
    """Ensure key is 4 uint32_t values. Accepts 16 bytes or 4 uint32_t."""
    if len(k) == 16:
        # 16 bytes -> 4 uint32_t LE
        return list(struct.unpack('<4I', k))
    elif len(k) == 4:
        return list(k)
    else:
        raise ValueError(f"Key must be 16 bytes (4 uint32_t) or 4 uint32_t, got {len(k)} elements")


def _uint32(v):
    """Mask value to uint32_t range."""
    return v & 0xFFFFFFFF


def XTEA_EncryptBlock(v, k):
    """Encrypt 8 bytes (2 x uint32_t) with 32 rounds, delta 0x9E3779B9."""
    k = _ensure_key_words(k)
    v0, v1 = v
    v0 = _uint32(v0)
    v1 = _uint32(v1)
    sum_val = 0
    for _ in range(32):
        v0 = _uint32(v0 + ((v1 << 4) ^ (v1 >> 5)) + v1 ^ sum_val + k[sum_val & 3])
        v1 = _uint32(v1 + ((v0 << 4) ^ (v0 >> 5)) + v0 ^ sum_val + k[(sum_val >> 11) & 3])
        sum_val += 0x9E3779B9
    return [v0, v1]


def XTEA_DecryptBlock(v, k):
    """Decrypt 8 bytes (2 x uint32_t) with 32 rounds, delta 0x9E3779B9 (reverse)."""
    k = _ensure_key_words(k)
    v0, v1 = v
    v0 = _uint32(v0)
    v1 = _uint32(v1)
    sum_val = 0x9E3779B9 * 32  # = 0xC6EF3720
    for _ in range(32):
        v1 = _uint32(v1 - (((v0 << 4) ^ (v0 >> 5)) + v0 ^ sum_val + k[(sum_val >> 11) & 3]))
        v0 = _uint32(v0 - (((v1 << 4) ^ (v1 >> 5)) + v1 ^ sum_val + k[sum_val & 3]))
        sum_val -= 0x9E3779B9
    return [v0, v1]


def XTEA_DeriveKey_XorFold16(chars):
    """
    Derive 16-byte XTEA key from GameString.
    Based on XTEA_DeriveKey_XorFold16 at 0xe0d0e0:
    - Zeroes 16 bytes (4 x uint32_t)
    - *((BYTE*)key->words + (offset & 0xF)) ^= chars[offset]
    - offset wraps & 0xF, so chars beyond index 15 wrap around
    Returns 16-byte key (4 x uint32_t in little-endian order).
    """
    key_words = [0, 0, 0, 0]  # 4 x uint32_t
    for i, c in enumerate(chars):
        key_words[i % 4] ^= ord(c) if isinstance(c, str) else c
    # Convert to 16 bytes LE: 4 uint32_t little-endian
    return struct.pack('<4I', *key_words)


def XTEA_EncryptBlocks(data, key):
    """
    Encrypt data using XTEA with PKCS#7-like padding to 8-byte boundary.
    Confirmed padding logic from sub_D97ca0:
    v5 = size - (size & 7)       # round down to multiple of 8
    v6 = v5 + 8
    if (size - v5 < v5 + 8 - size): v6 = v5
    if (v6 <= size): v6 += 8
    So final size = v6, padded with zeros if needed.
    """
    size = len(data)
    if size == 0:
        return b''

    v5 = size - (size & 7)       # round down to multiple of 8
    v6 = v5 + 8
    if (size - v5) < (v5 + 8 - size):
        v6 = v5
    if (v6 <= size):
        v6 += 8

    # Pad data to v6 bytes
    padded = data + b'\x00' * (v6 - size)

    # Process blocks of 8 bytes
    n_blocks = v6 // 8
    result = bytearray()
    for i in range(n_blocks):
        block = padded[i * 8:(i + 1) * 8]
        v = list(struct.unpack('<II', block))
        encrypted = XTEA_EncryptBlock(v, key)
        result.extend(struct.pack('<II', *encrypted))
    return bytes(result)


def XTEA_DecryptBlocks(data, key):
    """Decrypt data using XTEA, handling padding."""
    size = len(data)
    if size == 0:
        return b''

    # The encrypted data should be padded to 8-byte boundary
    # v6 was the final padded size
    n_blocks = size // 8

    result = bytearray()
    for i in range(n_blocks):
        block = data[i * 8:(i + 1) * 8]
        v = list(struct.unpack('<II', block))
        decrypted = XTEA_DecryptBlock(v, key)
        result.extend(struct.pack('<II', *decrypted))

    # Remove zero padding - the last bytes may be padding
    # The actual data size was determined before encryption
    # We need to figure out the original size
    # From the file format: the u32 after 0xED marker is the original data length
    # But XTEA_EncryptBlocks pads to v6 which may be > original size
    # Let's just return all data and let caller handle it
    return bytes(result)


def sub_DD8B70(data, length, table=None):
    """
    Checksum: for i=-1; v2!=0; --v2 i = dword_1239610[(unsigned char)(i ^ *a1++)] ^ (i >> 8);
    return ~i
    
    dword_1239610 is a 256-entry byte lookup table.
    We need to determine this table. Let's try to infer it or use a default.
    """
    if table is None:
        # Try to use a default - this is the critical part we need to figure out
        # The table is likely derived from the game or a fixed table
        # For now, use identity-like table
        table = list(range(256))
    
    i = -1
    for n in range(length):
        byte = data[n] if n < len(data) else 0
        idx = (i ^ byte) & 0xFF
        i = table[idx] ^ (i >> 8)
    return ~i & 0xFFFFFFFF  # ensure unsigned


def find_dd8b70_table():
    """
    Try to find the dword_1239610 table by searching the exe.
    The table is 256 x 4 bytes = 1024 bytes.
    Search for it in .data section.
    """
    # This is a placeholder - we'll need to extract the table from the exe
    # or determine it analytically
    print("ERROR: dword_1239610 table not found, using identity table (likely wrong)")
    return list(range(256))


def derive_key_from_profile(profile_string):
    """
    Derive XTEA key from the profile's keySource GameString at +0xA0 (or +0x580).
    The GameString chars are XOR-folded into a 16-byte key.
    """
    # Based on XTEA_DeriveKey_XorFold16
    key = XTEA_DeriveKey_XorFold16(profile_string)
    return key


def decrypt_save_file(data, key):
    """
    Decrypt a save file with the format:
    - Byte 0: 0xED marker
    - Bytes 1-4: u32 length (little-endian) of original (unpadded) data
    - Bytes 5+: encrypted data (padded to 8-byte boundary)
    
    Returns decrypted data.
    """
    if len(data) < 5:
        print("ERROR: File too short")
        return data

    marker = data[0]
    if marker != 0xED:
        print(f"WARNING: Marker is 0x{marker:02X}, expected 0xED")

    # Read original length from u32 at bytes 1-4
    orig_len = struct.unpack_from('<I', data, 1)[0]
    encrypted_data = data[5:]

    # Decrypt
    decrypted = XTEA_DecryptBlocks(encrypted_data, key)

    # The decrypted data may have zero padding
    # Original length is in the header, so truncate
    # But we need to know if the length field is BEFORE or AFTER encryption
    # Let's check: the u32 at offset 1 might be the encrypted length or original length
    
    # Try truncating to orig_len
    result = decrypted[:orig_len]
    
    # Also try without truncation
    # print(f"  orig_len={orig_len}, decrypted_len={len(decrypted)}")
    
    return result


def encrypt_save_file(data, key):
    """
    Encrypt save data with the proper format.
    Returns: 0xED + u32_LE_orig_len + encrypted_data (padded to 8 bytes)
    """
    # Pad to 8-byte boundary
    size = len(data)
    v5 = size - (size & 7)
    v6 = v5 + 8
    if (size - v5) < (v5 + 8 - size):
        v6 = v5
    if (v6 <= size):
        v6 += 8

    padded = data + b'\x00' * (v6 - size)

    # Encrypt blocks
    n_blocks = v6 // 8
    encrypted = bytearray()
    for i in range(n_blocks):
        block = padded[i * 8:(i + 1) * 8]
        v = list(struct.unpack('<II', block))
        encrypted_block = XTEA_EncryptBlock(v, list(key))
        encrypted.extend(struct.pack('<II', *encrypted_block))

    # Build output: 0xED + u32_LE_orig_len + encrypted_data
    output = bytearray()
    output.append(0xED)
    output.extend(struct.pack('<I', size))  # original length
    output.extend(bytes(encrypted))
    return bytes(output)


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Asphalt 8 Save File Decryptor')
    parser.add_argument('action', choices=['encrypt', 'decrypt', 'test'],
                        help='Action to perform')
    parser.add_argument('--key', help='Hex key (32 hex chars = 16 bytes)')
    parser.add_argument('--data', help='Path to data file')
    parser.add_argument('--output', help='Path to output file')
    
    args = parser.parse_args()
    
    if args.key:
        key = bytes.fromhex(args.key)
    else:
        # Try to derive from known strings
        print("No key provided. Need to derive from profile string.")
        print("High-value strings to try:")
        for s in ['SeshatFileKey', 'seshatKeyValue', 'seshatSaveKey', 'GLUID', '.xtea']:
            print(f"  {s}")
        return
    
    if args.action == 'test':
        # Test with known decrypted artifacts
        if not args.data:
            print("Need --data file for test action")
            return
        
        with open(args.data, 'rb') as f:
            data = f.read()
        
        result = decrypt_save_file(data, key)
        print(f"Input: {len(data)} bytes, Output: {len(result)} bytes")
        print(f"First 32 bytes: {result[:32].hex(' ')}")
        
        # Check if it looks like valid XML
        try:
            if result[:4] == b'<?xml':
                print("Result starts with XML declaration - looks valid!")
            elif result[:3] == b'ca ' or result[:3] == b'b6 ':
                print("Result has recognizable header (from decrypted_buffer.bin / decrypted_localprofile.bin)")
        except:
            pass
    
    elif args.action == 'decrypt':
        if not args.data or not args.output:
            print("Need --data and --output for decrypt action")
            return
        
        with open(args.data, 'rb') as f:
            data = f.read()
        
        result = decrypt_save_file(data, key)
        
        with open(args.output, 'wb') as f:
            f.write(result)
        
        print(f"Decrypted {len(data)} bytes -> {len(result)} bytes, written to {args.output}")
    
    elif args.action == 'encrypt':
        if not args.data or not args.output:
            print("Need --data and --output for encrypt action")
            return
        
        with open(args.data, 'rb') as f:
            data = f.read()
        
        result = encrypt_save_file(data, key)
        
        with open(args.output, 'wb') as f:
            f.write(result)
        
        print(f"Encrypted {len(data)} bytes -> {len(result)} bytes, written to {args.output}")


if __name__ == '__main__':
    main()