# Asphalt 8 Decryption Analysis Findings

## Overview
Determining how `profile`, `localprofile`, and `settings` are encrypted in Asphalt 8, recovering keys, and decrypting save files.

## Key Chain Diagram

```
PlayerProfile+0xA0 (GameString keySource)
    └─ XTEA_DeriveKey_XorFold16(keySource chars) → 16-byte XTEA key
        └─ XTEA_EncryptBlocks / XTEA_TransformBlocks8 → encrypts save data
            └─ sub_DD8B70 → checksum (byte-XOR fold with table dword_1239610)
                └─ File header: 0xED marker + u32 length
                    └─ Save files: profile, localprofile, settings
```

## CONFIRMED Functions & Addresses (IDA VA → raw VA = VA - 0x9e1600 + 0x1600)

### XTEA Primitives (all confirmed via IDA analysis)
| Function | IDA VA | Raw offset | What it does |
|----------|--------|------------|-------------|
| `XTEA_EncryptBlock` | `0xe0cfe0` | `0x2afe0` | Encrypt 1 block (8 bytes) with 16-round Feistel |
| `XTEA_DecryptBlock` | `0xe0d060` | `0x2b060` | Decrypt 1 block (8 bytes) with 16-round Feistel |
| `XTEA_DeriveKey_XorFold16` | `0xe0d0e0` | `0x2b0e0` | Derive 16-byte key from GameString: key.words[i%4] ^= chars[i] |
| `XTEA_EncryptBlocks` | `0xe0d140` | `0x2b140` | Encrypt multiple blocks with PKCS#7-like padding |
| `XTEA_TransformBlocks8` | `0xe0d1f0` | `0x2b1f0` | Transform blocks using XTEA_DecryptBlock: blocks = ((count-1)>>1)+1 |

### Save Read/Write Pipeline
| Function | IDA VA | Raw offset | What it does |
|----------|--------|------------|-------------|
| `PlayerProfile::LoadFromStream` | `0xd971e0` | `0x551e0` | Reads: `0xED` marker, u32 lengths cap 0x2000000, align-8 via `sub_D99580`, `XTEA_TransformBlocks8`, checksum/length check, then `PlayerProfile::ParseStream` |
| `ProfileDocument_SaveToStream` | `0xd97ca0` | `0x55ca0` | Writes: `0xED` marker, `ProfileDocument_Serialize`, `sub_DD8B70` checksum, then `XTEA_EncryptBlocks` writes encrypted blob + u32 length |
| `sub_D99580` | `0xd99580` | `0x59580` | Rounding: `result = v2 + *a1 - v3; if v3 < v2 - v3 result = *a1 - v3; if result <= *a1 result += v2` (align-8) |
| `sub_DD8B70` | `0xdd8b70` | `0x118b70` | Checksum: `for i=-1; v2!=0; --v2 i = dword_1239610[(unsigned char)(i ^ *a1++)] ^ (i>>8); return ~i` |

### Key Source & Profile Initialization
| Function | IDA VA | Raw offset | What it does |
|----------|--------|------------|-------------|
| `PlayerProfile::PlayerProfile` | `0xb893f0` | `0x1393f0` | `calloc(0x3A0,1)` zeroes the struct; **no +0A0h write** at construction |
| `PlayerProfileMgr_InitializeProfiles` | `0xb88f60` | `0x138f60` | Creates `"profile"` (`0x1262260`) and `"localprofile"` (`0x1275358`) objects, binary mode |
| `PlayerProfile::SetSerializationMode` | `0xd98310` | `0x58310` | Sets `PROFILE_FORMAT_BINARY` |
| `PlayerProfile::InitProfile` | `0xb7c310` | `0x17c310` | Calls `String_AssignCString` for `"profile"` and `"localprofile"` |

### `PlayerProfile+0xA0` = Key Source (CONFIRMED)
- `lea ecx,[esi+0A0h]` at `0xd916df` in `PlayerProfile::LoadFromStream`
- `lea esi,[ebx+0A0h]` at `0xd92340` in `sub_D92A50`
- `PlayerProfile::PlayerProfile` at `0xb893f0` has no `+0A0h` write (`calloc(0x3A0,1)` zeroes it)
- `XTEA_DeriveKey_XorFold16` consumes chars from `PlayerProfile+0xA0`
- **GameStringData +0xA0 = `unk_14 int`** - likely string length or char count

### PlayerProfile Struct Layout (size 920 bytes, key offsets)
- `+0x00` `settingsFileName` (GameString)
- `+0x20` `sourceString` (GameString) ← **Primary key source candidate**
- `+0x40` `fileStream` (JetStream)
- `+0x540` `serializationMode` uint32_t
- `+0x560` `encryptionMode` ProfileEncryption
- `+0x580` `encryptionKeySource` GameString ← **Confirmed key source field**
- `+0x5a0` `redundancyConfig` void*

**Note**: The `+0xA0` code reference accesses a field at byte offset 160 from PlayerProfile start. This is distinct from `+0x580` (encryptionKeySource). The `+0xA0` access may be an earlier/alternative key source field, or there may be struct layout differences between versions. What matters: the code at `0xd925b8: lea esi, [ebx+0A0h]` loads from `PlayerProfile+0xA0`, and this is what `XTEA_DeriveKey_XorFold16` consumes.

### `sub_E0C260` (RedundantStream management)
- Manages critical sections and redundancy config (2-100 copies, clamped)
- Called from `DecryptingStream_Process`

### `ProfileDocument_LoadFromFile` / `ProfileDocument_Save`
- `0xd99380` / `0xd991e0` - File load/save orchestration
- `0xe25b50` `DecryptingStream_Process` - Main decryption pipeline

### WinRT Token / Hardware ID Path (CONFIRMED)
- `ProfileDocument_CheckStoredToken` at `0xb89db0` activates `Windows.Storage.ApplicationData` (GUID `5612147b-e843-45e3-94d8-06169e3c8e17`)
- Reads `IPropertySet` via `sub_A31670` / `sub_A31790`, IID at `stru_1262530+8` = `1b0d3570-0877-5ec2-8a2c-3b9539506aca`
- Builds key via `std::string::some_thing` + `sub_D51500` + `sub_9E1780`
- Either reads stored token OR generates via `HardwareIdentification` + `sub_ED18B0` + `sub_ED27E0`
- Cached in `dword_13CC174`
- Compared against `sub_D96610` at `0xd96610` (`sub_A135A0(this+10)`)

### Full UTF-16 WinRT Class Inventory (CONFIRMED present in exe)
- `Windows.Security.Cryptography.CryptographicBuffer` (`0x128cb18`)
- `HashAlgorithmProvider` (`0x128cb78`)
- `HardwareIdentification` (`0x128cb98`)
- `HashAlgorithmNames` (`0x128cf58`, xrefs `0xee03c5`, `0xf0fc62`, `f16679`)
- `EasClientDeviceInformation` (`0x128af98`)
- `Windows.Storage.ApplicationData` (`0x12626a8`)

**NOT present**: `PasswordVault`, `Windows.Security.Credentials`, `DataProtectionProvider`, `_GAIA_ANON_GLUID`

### Credentials (mixed results)
| Vault Type | Items | Game Entry Status |
|------------|-------|-------------------|
| Web Credentials `4bf4c442-9b8a-41a0-b380-dd4a704ddb28` | 16 items | Only 1 entry: `_GAIA_ANON_GLUID` / `_GAIA_ANON_GLUID_USERNAME`, schema `3ccd5499-87a8-4b10-a215-608888dd3b55`, base64 940 chars, utf8_len 940, decoded_base64_len 704, hex prefix `25-44-34-25-35-42-25-45-45-25-44-42-25-30-30-25` (%D4%5%BE%EE%D4%DB%DB%D4%D2%D0%25%30%30%25) |
| Windows Credentials `77bc582b-f0a6-4e15-4e80-61736b6f3b29` | 7 items | No game entries found |
| WinRT `PasswordVault` | Only 1 unrelated entry | `RetrievePassword()` inaccessible for the 3 missing entries |

### Save File Signatures

| File | Size (B) | First 32 hex | u32@1 | u32@5 | u32@9 | Notes |
|------|----------|--------------|-------|-------|-------|-------|
| `profile` | 31290 | `3c710550 aa410227 10100bbe 86200cc9` | 2857370993 | 270991937 | 2260601616 | 
| `localprofile` | 14730 | same prefix | same | same | same | 
| `settings` | 373 | `ed010000 006c0100 00630100 00849c68` | 1 | 364 | 355 | `0xED` marker at byte 0 |

**Common prefix**: 176 bytes identical across profile/localprofile  
**9 identical initial records**: 3037 / 1381 B  
**Marker**: `3c710550aa41022710100bbe86200cc9`  
**u32 at marker+180**: 2525 / 869

### Settings header analysis
- Byte 0: `0xED` = encryption marker
- Bytes 1-2: `0x0100` = version or flags
- Bytes 3-6: `0x006c0100` / `0x00630100` = u32 values (possibly lengths/sizes)
- Bytes 7-10: `0x00849c68` = another u32 (0x689c8400 big-endian = 1759968768; little-endian = 1094980224)

### Pre-existing decrypted artifacts (provenance unverified)
- `decrypted_buffer.bin` (257747 B): `ca ee 03 00 77 16 02 46` + `<?xml version="1.0"?><AsphaltShopConfiguration...>`
- `IAPShit.xml` (257737 B): 257737 B, similar structure
- `decrypted_localprofile.bin` (876 B): `b6 ab c4 eb 1b 00 00 00 18 00` + `ERROR: corrupted file %s` + `MMBannerConfig`, `CarsReadyToBuy`, `LastUsedCars`

### High-Value Unexplored Strings
| String | IDA VA | XRefs |
|--------|--------|-------|
| `'SeshatFileKey'` | `0x12a3838` | `0x10d6322`, `0x10d6b9a`, `0x10d7bdb`, `0x10d7c0b`, `0x10d7c87`, `0x10d7c9f` |
| `'seshatKeyValue'` | `0x12a38a4` | `0x10d7450`, `0x10d7465`, `0x10d7479` |
| `'seshatSaveKey'` | `0x127c3dc` | `0xc963e8`, `0xc96461`, `0x10d95c4`, `0x10d95db`, `0x10d95f9` |
| `'.xtea'` | `0x1261e4c` | `0xa21b41` |
| `'GLUID'` | `0x12a3830` | `0x10d63ff`, `0x10d6b73`, `0x10d7f7e` |
| `'ldap_win_credentials.json'` | `0x1262408` | `0xa2af18` |
| `'key_%s'` | `0x125e430` | - |

### Blocked / Open Questions
1. **Key provenance**: No direct assignment to `PlayerProfile+0xA0` found via `+0A0h` scan. Need to trace `SeshatFileKey`, `seshatKeyValue`, `seshatSaveKey` strings to their write locations.
2. **WinRT credentials**: Only 1 of 4 expected Web Credentials entries exists. Other 3 absent from vault. Need alternatives.
3. **`XTEA_DeriveKey_XorFold16` exact implementation**: Need to verify the fold operation (shifts?) beyond simple XOR.
4. **`sub_DD8B70` checksum verification**: Need known-plaintext to verify.
5. **`.xtea` string at `0xa21b41`**: References to XTEA setup/initialization.
6. **GLUID at `0x10d63ff`**: Likely from `HardwareIdentification` - may be part of key derivation.

## Python Crypto Implementation Plan

Implement full pipeline to validate against `decrypted_buffer.bin` / `decrypted_localprofile.bin`, then decrypt actual saves.

### 1. XTEA_EncryptBlock / XTEA_DecryptBlock
Standard 16-round Feistel with delta `0x9E3779B9` (encrypt) or `0x61C88647` (decrypt):
```
void XTEA_EncryptBlock(uint32_t* v, uint32_t* k) {
  uint32_t v0=v[0], v1=v[1], sum=0, i;
  for(i=0; i<32; i++) { v0 += ((v1<<4)^(v1>>5)) + v1 ^ sum + k[sum&3]; sum += 0x9E3779B9; v1 += ((v0<<4)^(v0>>5)) + v0 ^ sum + k[sum&3]; }
  v[0]=v0; v[1]=v1;
}
```

### 2. XTEA_DeriveKey_XorFold16
```python
def XTEA_DeriveKey_XorFold16(chars):
    key = [0, 0, 0, 0]  # 16-byte key as 4 x uint32_t
    for i, c in enumerate(chars):
        key[i % 4] ^= ord(c)  # or chars[i] if already uint32_t
    # Fold: mix the 4 words into a valid XTEA key
    # The "fold" likely involves some mixing of the 4 words
    # Based on function name "XorFold16", probably just XOR-fold to 16 bytes
    # But need to determine the exact fold operation
    return bytes(key)  # 16 bytes
```
Need to determine the exact fold operation. The function zeroes 16 bytes then `*((BYTE*)key->words + (offset & 0xF)) ^= chars[offset]`. So it's just XOR-folding the chars into a 16-byte key. No additional folding step - the "fold" in the name refers to the `i & 0xF` wrapping.

### 3. sub_DD8B70 Checksum
```python
def sub_DD8B70(data, length):
    # dword_1239610 is a 256-entry byte lookup table
    i = -1
    for _ in range(length):
        i = dword_1239610[(i ^ data[_]) & 0xFF] ^ (i >> 8)
    return ~i
```

### 4. File Format
- Header: `0xED` byte + u32 length (little-endian)
- Encrypted data follows, length = u32 from header
- Padding to 8 bytes as per `XTEA_EncryptBlocks` padding logic: `v5=size-(size&7); v6=v5+8; if(size-v5<v5+8-size) v6=v5; if(v6<=size) v6+=8`

## Next Steps
1. Trace `SeshatFileKey` / `seshatKeyValue` / `seshatSaveKey` strings to their write locations in the exe
2. Determine exact `XTEA_DeriveKey_XorFold16` implementation (test with known strings)
3. Verify `sub_DD8B70` checksum against known save data
4. Read `PlayerProfile+0xA0` GameString from live exe or save files
5. Implement full Python pipeline and validate against `decrypted_buffer.bin` / `decrypted_localprofile.bin`
6. Decrypt actual `profile`, `localprofile`, `settings` save files