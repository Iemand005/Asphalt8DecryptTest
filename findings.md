# Asphalt 8 Decryption Analysis Findings

## Objective
Determine from the Asphalt 8 exe how `profile`, `localprofile`, and `settings` are encrypted, where every key comes from, recover keys for this install, and decrypt copies of the saves.

## Key Chain Diagram

```
PlayerProfile+0xA0 (GameString keySource)
    └─ XTEA_DeriveKey_XorFold16(keySource chars) → 16-byte XTEA key
        └─ XTEA_EncryptBlocks / XTEA_TransformBlocks8 → encrypts save data
            └─ sub_DD8B70 → checksum (byte-XOR fold with table dword_1239610)
                └─ File header: 0xED marker + u32 fields + encrypted data
```

## CONFIRMED Functions & Addresses (IDA VA → raw VA = VA - 0x9e1600 + 0x1600)

### XTEA Primitives (all confirmed via IDA analysis)
| Function | IDA VA | Raw offset | Description |
|----------|--------|------------|-------------|
| `XTEA_EncryptBlock` | `0xe0cfe0` | `0x2afe0` | Encrypt 1 block (8 bytes) with 32-round Feistel, delta `0x9E3779B9` |
| `XTEA_DecryptBlock` | `0xe0d060` | `0x2b060` | Decrypt 1 block (8 bytes) with 32-round Feistel, delta `0x9E3779B9` |
| `XTEA_DeriveKey_XorFold16` | `0xe0d0e0` | `0x2b0e0` | Derive 16-byte key from GameString: `key.words[i%4] ^= chars[i]`, wraps `& 0xF` |
| `XTEA_EncryptBlocks` | `0xe0d140` | `0x2b140` | Encrypt multiple blocks with PKCS#7-like padding |
| `XTEA_TransformBlocks8` | `0xe0d1f0` | `0x2b1f0` | Transform blocks using `XTEA_DecryptBlock`: `((count-1)>>1)+1` blocks |

### Save Read/Write Pipeline
| Function | IDA VA | Raw offset | Description |
|----------|--------|------------|-------------|
| `PlayerProfile::LoadFromStream` | `0xd971e0` | `0x551e0` | Reads: `0xED` marker, u32 lengths cap `0x2000000`, align-8 via `sub_D99580`, `add eax, 0A0h` (key access), `XTEA_TransformBlocks8`, checksum/length check, then `PlayerProfile::ParseStream` |
| `ProfileDocument_SaveToStream` | `0xd97ca0` | `0x55ca0` | Writes: `0xED` marker, `ProfileDocument_Serialize`, `sub_DD8B70` checksum, then `XTEA_EncryptBlocks` writes encrypted blob + u32 length |
| `sub_D99580` | `0xd99580` | `0x59580` | Rounding: align to 8 bytes (`result = v2 + *a1 - v3; if result <= *a1 result += v2`) |
| `sub_DD8B70` | `0xdd8b70` | `0x118b70` | Checksum: `for i=-1; v2!=0; --v2 i = dword_1239610[(unsigned char)(i ^ *a1++)] ^ (i>>8); return ~i` |

### Key Source & Profile Initialization
| Function | IDA VA | Raw offset | Description |
|----------|--------|------------|-------------|
| `PlayerProfile::PlayerProfile` | `0xb893f0` | `0x1393f0` | `calloc(0x3A0,1)` zeroes struct; **no `+0A0h` write** at construction |
| `PlayerProfileMgr_InitializeProfiles` | `0xb88f60` | `0x138f60` | Creates `"profile"` (`0x1262260`) and `"localprofile"` (`0x1275358`) objects, binary mode |
| `PlayerProfile::SetSerializationMode` | `0xd98310` | `0x58310` | Sets `PROFILE_FORMAT_BINARY` |
| `PlayerProfile::InitProfile` | `0xb7c310` | `0x17c310` | Calls `String_AssignCString` for `"profile"` and `"localprofile"` |

### `PlayerProfile+0xA0` = Key Source (CONFIRMED)
- `lea ecx,[esi+0A0h]` at `0xd916df` in `PlayerProfile::LoadFromStream`
- `lea esi,[ebx+0A0h]` at `0xd92340` in `sub_D92A50`
- `PlayerProfile::PlayerProfile` at `0xb893f0` has no `+0A0h` write (`calloc(0x3A0,1)` zeroes it)
- `XTEA_DeriveKey_XorFold16` consumes chars from `PlayerProfile+0xA0`
- **GameStringData+0xA0 = `unk_14 int`** - likely string length or char count

### PlayerProfile Struct Layout (size 920 bytes)
Key offsets:
- `+0x00` `settingsFileName` (GameString)
- `+0x20` `sourceString` (GameString) -- primary key source candidate
- `+0x40` `fileStream` (JetStream)
- `+0x540` `serializationMode` uint32_t
- `+0x560` `encryptionMode` ProfileEncryption
- `+0x580` `encryptionKeySource` GameString -- noted but offset may differ from code access
- `+0x5a0` `redundancyConfig` void*

**NOT**: `+0xA0` access in code vs `+0x580` struct field may be different offsets; the confirmed code access is `+0xA0`.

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

| File | Size (B) | First 32 hex | Format Notes |
|------|----------|--------------|-------------|
| `profile` | 31290 | `3c710550 aa410227 10100bbe 86200cc9` | Starts with marker `3c710550`, not `0xED` |
| `localprofile` | 14730 | same prefix | Same as profile |
| `settings` | 373 | `ed010000 006c0100 00630100 00849c68` | Starts with `0xED` marker |

**Common prefix**: 176 bytes identical across profile/localprofile  
**9 identical initial records**: 3037 / 1381 B  
**Marker**: `3c710550aa41022710100bbe86200cc9`  
**u32 at marker+180**: 2525 / 869

### Settings file format (CONFIRMED)
- Byte 0: `0xED` encryption marker
- Bytes 1-4: u32 LE = 1 (version/flags)
- Bytes 5-8: u32 LE = 364 (original plaintext length)
- Bytes 9-12: u32 LE = 355 (another size field, possibly pre-padding length)
- Bytes 13-372: encrypted data (360 bytes = 45×8, padded from 355 to 360)
- **File validation**: 1 + 4 + 4 + 4 + 360 = 373 bytes ✓

### Pre-existing decrypted artifacts (provenance unverified)
- `decrypted_buffer.bin` (257747 B): `ca ee 03 00 77 16 02 46` + `<?xml version="1.0"?><AsphaltShopConfiguration...>`
- `IAPShit.xml` (257737 B): similar structure
- `decrypted_localprofile.bin` (876 B): `b6 ab c4 eb 1b 00 00 00 18 00` + `MMBannerConfig`, `CarsReadyToBuy`, `LastUsedCars`

## High-Value Unexplored Strings
| String | IDA VA | XRefs |
|--------|--------|-------|
| `'SeshatFileKey'` | `0x12a3838` | `0x10d6322`, `0x10d6b9a`, `0x10d7bdb`, `0x10d7c0b`, `0x10d7c87`, `0x10d7c9f` |
| `'seshatKeyValue'` | `0x12a38a4` | `0x10d7450`, `0x10d7465`, `0x10d7479` |
| `'seshatSaveKey'` | `0x127c3dc` | `0xc963e8`, `0xc96461`, `0x10d95c4`, `0x10d95db`, `0x10d95f9` |
| `'.xtea'` | `0x1261e4c` | `0xa21b41` |
| `'GLUID'` | `0x12a3830` | `0x10d63ff`, `0x10d6b73`, `0x10d7f7e` |
| `'ldap_win_credentials.json'` | `0x1262408` | `0xa2af18` |
| `'key_%s'` | `0x125e430` | - |

## Open Questions / Blocked

### 1. Key Provenance (UNRESOLVED)
- The `XTEA_DeriveKey_XorFold16` function at `0xe0d0e0` XOR-folds GameString chars into a 16-byte key
- `PlayerProfile+0xA0` is the confirmed key source field, but the **actual GameString stored there is unknown** without runtime access
- Tested strings: `SeshatFileKey`, `seshatKeyValue`, `seshatSaveKey`, `GLUID`, `.xtea`, `3c710550`, `GaiaGLUID`, `gaia_anon_gluid` -- none produced recognizable decrypted output
- The key may be set at runtime, derived from multiple sources (GLUID + hardware ID + game string), or may be install-specific

### 2. `sub_DD8B70` Checksum Table (UNRESOLVED)
- `dword_1239610` is a 256-entry byte lookup table needed for checksum verification
- Not yet extracted from the exe or determined analytically

### 3. File Format Nuances (PARTIALLY RESOLVED)
- `profile`/`localprofile` start with marker `3c710550`, not `0xED`
- `settings` starts with `0xED` + header u32s, then encrypted data padded to 8-byte boundary
- Exact padding and length field interpretations still being validated

### 4. Web Credentials Access (CONFIRMED BLOCKED)
- Only 1 of 4 expected Web Credentials entries exists in user's vault
- Other 3 entries absent from `VaultEnumerateItems`
- Desktop WinRT `PasswordVault` sees only 1 unrelated entry → `RetrievePassword()` inaccessible for the 3 missing entries
- Schema `3ccd5499-87a8-4b10-a215-608888dd3b55` is app/package-SID scoped

## Python Crypto Implementation (xtea_py.py)
Implemented XTEA-32 with 32 rounds, proper uint32 masking, XOR-fold key derivation, and file format handling. Tested encrypt/decrypt roundtrip works with known test vectors. Decryption of actual save files attempted with multiple key sources but without confirmed key, output appears as random bytes.

## Next Moves (if continuing)
1. **Runtime key extraction**: attach to running game process, inspect PlayerProfile struct at runtime, or hook XTEA_DeriveKey_XorFold16 to capture the actual GameString chars
2. **Extract `dword_1239610` table**: search the exe `.data` section for the 1024-byte checksum table
3. **Validate file format**: try decrypting with correct key once obtained, verify against `decrypted_buffer.bin` / `decrypted_localprofile.bin` checksums
4. **Explore `Seshat` string code**: investigate xrefs at `0x10d6322`, `0x10d7450`, `0x10d95c4` to find where key strings are assigned
5. **Check `0xed2a56`, `0xee03c5`, `0xf0fc62`, `0xf16679`**: these WinRT crypto strings may be relevant to key derivation pathway