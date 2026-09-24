# Asphalt 8 save investigation

## Verified locally

- Running executable: `C:\Program Files\WindowsApps\GAMELOFTSA.Asphalt8Airborne_1.0.0.10_x86__0pp20fcewvvtj\Asphalt8_w8.exe`.
- Package manifest confirms version `1.0.0.10`, x86. The current-user `Get-AppxPackage *Asphalt*` query returned no match, but the process path and manifest were readable.
- Original samples were inspected without modification. Run `python inspect_saves.py` to reproduce hashes and structural measurements.
- `profile`: 31,290 bytes. `localprofile`: 14,730 bytes. Their first 176 bytes match.
- Nine identical initial records occur in each file: 3,037 bytes per record in `profile`, 1,381 in `localprofile`.
- The common 16-byte prefix occurs at record offsets 0 and 184. Additional occurrences follow later; see script output. These are observed markers, not yet established encryption headers.
- A little-endian u32 at marker offset +180 is 2,525 in `profile`, 869 in `localprofile`. Each initial record is this value plus 512 bytes. Whether this value denotes a length requires tracing the reader.
- `settings` begins `ed010000006c01000063010000`; it has a different apparent structure.

## Executable clues

Offsets below are raw executable file offsets, not runtime addresses.

| Offset | String |
| --- | --- |
| `0x880c50` | `profile.bgin` |
| `0x880c60` | `profile` |
| `0x882028` | `settings` |
| `0x893d58` | `localprofile` |
| `0x8a8654` | `EncryptedStream` |
| `0x9cff3c` | `.?AVEncryptedStream@stream@jet@@` |
| `0x8c1d1c` | `Offline Store failed to decrypt buffer.` |

UTF-16 strings reference Windows cryptographic buffer and hash providers. These alone do not establish save encryption or key storage. A first import scan found no names matching crypt, vault, cred, bcrypt, or protect. This does not exclude dynamic/WinRT access or a separate component.

## Interpretation and next experiments

No cipher, key, plaintext, or integrity algorithm has been established. Repeated records explain much of the byte repetition; it is not sufficient evidence for ECB. Windows Vault involvement remains unverified.

1. Map the save filename and EncryptedStream references to code and trace the reader, writer, constructor, and any key arguments.
2. Locate the actual live save directory; compare its files to these sample hashes. The expected LocalState directory was not found during the initial check.
3. Capture copies before and after one controlled in-game setting change, with the game closed before each copy. This helps separate settings, profile changes, and repeated/backup records.
4. If code tracing points to Windows credential storage, inspect only the game's relevant entry and its use in the key derivation.

The nearby crashpad debug log does not establish the origin of the profile files. Preserve file provenance separately when collecting additional samples.

## IDA starting points

Preferred PE image base is `0x400000`. These are static virtual addresses. At runtime use module base plus (listed address minus `0x400000`). Absolute-reference hits below identify the address-containing bytes, potentially inside an instruction operand; navigate to the containing instruction/function before setting breakpoints. They are not verified function entry points.

| String VA | String | Absolute-reference byte locations |
| --- | --- | --- |
| `0xc82250` | profile.bgin | `0x444fdc` |
| `0xc82260` | profile | `0x445035`, `0x5a905f`, `0x5aa73b`, `0x8de031`, `0x8f6f31`, `0xb09c56`, `0xc3f773` |
| `0xc83628` | settings | `0x46c334`, `0x46c414` |
| `0xc95358` | localprofile | `0x5a919f`, `0x5aa8eb` |
| `0xca9c54` | EncryptedStream | `0x845811` |
| `0xcc331c` | Offline Store failed to decrypt buffer. | `0xaebf21` |

Raw constant scans also found `0x9e3779b9` near `0xa78c6a`, with its additive inverse `0x61c88647` near `0xa78a3f`, `0xa78b31`, and `0xa78d19`. Other hits occur near `0x81bdxx`, `0x8209xx`–`0x820exx`, and `0x82d0xx`. These are candidate regions only: the constants also occur in non-cipher code. Confirm shifts, word dependencies, key indexing, and callers before naming an algorithm.

For dynamic work, trace a confirmed save reader to its buffer transforms. Capture each stage's exact input/output length, bytes, calling convention, and key/context arguments. Once a cipher consumes a key, trace writes to that key buffer backward to derivation; do not infer key provenance from credential or identity strings alone.
