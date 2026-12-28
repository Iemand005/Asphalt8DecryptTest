def XTEA_EncryptBlock_fixed(v, k):
    """Encrypt 8 bytes (2 x uint32_t) with 32 rounds, delta 0x9E3779B9."""
    v0, v1 = v
    sum_val = 0
    delta = 0x9E3779B9
    for _ in range(32):
        sum_val += delta
        v0 += ((v1 << 4) ^ (v1 >> 5)) + v1 ^ sum_val + k[sum_val & 3]
        v1 += ((v0 << 4) ^ (v0 >> 5)) + v0 ^ sum_val + k[(sum_val >> 11) & 3]
    return [v0, v1]


def XTEA_DecryptBlock_fixed(v, k):
    """Decrypt 8 bytes (2 x uint32_t) with 32 rounds, delta 0x9E3779B9."""
    v0, v1 = v
    sum_val = 0x9E3779B9 * 32  # = 0xC6EF3720
    delta = 0x9E3779B9
    for _ in range(32):
        v1 -= ((v0 << 4) ^ (v0 >> 5)) + v0 ^ sum_val + k[(sum_val >> 11) & 3]
        v0 -= ((v1 << 4) ^ (v1 >> 5)) + v1 ^ sum_val + k[sum_val & 3]
        sum_val -= delta
    return [v0, v1]


import struct
key = [39, 116, 126, 100]  # from SeshatFileKey
test_v = [0x12345678, 0x9ABCDEF0]

encrypted = XTEA_EncryptBlock_fixed(test_v, key)
print('Encrypted:', encrypted)

decrypted = XTEA_DecryptBlock_fixed(encrypted, key)
print('Decrypted:', decrypted)
print('Match original==decrypted:', decrypted == test_v)
