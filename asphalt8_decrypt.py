#!/usr/bin/env python3
"""
Asphalt 8 (Windows, Asphalt8_w8.exe) save decryptor for `settings`, `profile`, and `localprofile`.

Reverse-engineered layout (addresses are VAs in Asphalt8_w8.exe):

1. Outer container for `profile` and `localprofile`: jet::stream::RedundantStream
   (RedundantStream writer: sub_E0CB90 @ 0xE0CB90, reader scan: sub_E0C6E0 / sub_E0C800).
   With redundancyCount N (here N = 10), file bytes are:
     - 2 copies of HDR184, where HDR184 = MAGIC176 || u32le(crc32(data)) || u32le(len(data))
     - (N - 1) repetitions of: MAGIC144 || data || 2 copies of HDR184
     - 5 copies of HDR184 || MAGIC144 || data
   Every copy of `data` is immediately preceded by MAGIC144 (144 bytes, dword_1239AE8).

2. Inner PlayerProfile stream (PlayerProfile::LoadFromStream @ 0xD971E0):
     - u8  marker = 0xED (binary serialization)
     - u32 encMode (1 = encrypted)
     - u32 outerLen (= align8(innerLen) + 4)
     - u32 innerLen (length of [u32 crc32][payload])
     - align8(innerLen) bytes of XTEA-encrypted data (32 rounds, delta 0x9E3779B9, LE u32 words)
   After decryption, take innerLen bytes: first u32 is CRC32 of the remaining payload bytes.

3. XTEA key derivation (XTEA_DeriveKey_XorFold16 @ 0xE0D0E0):
     16-byte buffer zeroed, then for each byte b at index i of the keySource C-string:
         key[i & 0xF] ^= b

4. Key sources (PlayerProfile +0xA0 GameString):
     - settings:              "trying to map a file opened for writing !"   (global at 0x13C5170, set in Settings_Load @ 0xA4C2C0)
     - profile, localprofile: "ERROR: cannot open stream '%s'"               (global at 0x13C5D64, set in PlayerProfileMgr_InitializeProfiles @ 0xB88F60)
   Both strings are initialized via GameString ctors at 0x11FED82 and 0x120ABE2 respectively.

5. Decrypted payload: PlayerProfile::ParseStream binary map:
     u32 entryCount
     repeat entryCount times:
       u16 nameLen, name[nameLen] (UTF-8)
       u8  type   (1=bool/u32, 2=int64, 3=int32, 4=float32, 6=string(u16 len + chars), 7=custom binary blob)
       u32 valLen
       u8  val[valLen]
"""

import json
import os
import struct
import sys
import zlib

# Constant marker arrays from .rdata: dword_1239B78 (176 bytes) and dword_1239AE8 (144 bytes)
MAGIC176 = bytes.fromhex(
    "3c710550aa41022710100bbe86200cc925b56857b3856f2009d466b99fe461ce0ef9de5e98c9d9292298d0b0b4a8d7c7"
    "173db359810db42e3b5cbdb7ad6cbac02083b8edb6b3bf9a0ce2b6039ad2b1743947d5eaaf77d29d1526db048316dc73"
    "120b63e3843b64943e6a6d0da85a6a7a0bcf0ee49dff099327ae000ab19e077d44930ff0d2a3088768f2011efec20669"
    "5d5762f7cb67658071366c19e7066b6e761bd4fee02bd3895a7ada10cc4add67"
)
MAGIC144 = bytes.fromhex(
    "cd16be815b26b9f6e177b06f7747b718e65a0888706a0fffca3b06665c0b0111ff9e658f69ae62f8d3ff6b6145cf6c16"
    "78e20aa0eed20dd75483044ec2b30339612667a7f71660d04d476949db776e3e4a6ad1aedc5ad6d9660bdf40f03bd8375"
    "3aebca9c59ebbde7fcfb247e9ffb5301cf2bdbd8ac2baca3093b353a6a3b4240536d0ba9306d7cd2957de54bf67d923"
)
assert len(MAGIC176) == 176, len(MAGIC176)
assert len(MAGIC144) == 144, len(MAGIC144)
REDUNDANT_MAGIC_PREFIX = MAGIC176[:4]

KEY_SOURCES = {
    "settings": b"trying to map a file opened for writing !",
    "profile": b"ERROR: cannot open stream '%s'",
    "localprofile": b"ERROR: cannot open stream '%s'",
}

TYPE_NAMES = {
    1: "bool",
    2: "int64",
    3: "int32",
    4: "float",
    5: "unknown5",
    6: "string",
    7: "blob",
}


def derive_key(key_source: bytes):
    kb = bytearray(16)
    for i, b in enumerate(key_source):
        kb[i & 0xF] ^= b
    return list(struct.unpack("<4I", bytes(kb)))


def xtea_decrypt_block(v0, v1, k):
    mask = 0xFFFFFFFF
    s = 0xC6EF3720  # 32 * delta (mod 2^32)
    for _ in range(32):
        v1 = (v1 - (((s + k[(s >> 11) & 3]) & mask) ^ ((v0 + ((16 * v0) ^ (v0 >> 5))) & mask))) & mask
        s = (s - 0x9E3779B9) & mask
        v0 = (v0 - (((s + k[s & 3]) & mask) ^ ((v1 + ((16 * v1) ^ (v1 >> 5))) & mask))) & mask
    return v0, v1


def xtea_encrypt_block(v0, v1, k):
    mask = 0xFFFFFFFF
    s = 0
    for _ in range(32):
        v0 = (v0 + (((s + k[s & 3]) & mask) ^ ((v1 + ((16 * v1) ^ (v1 >> 5))) & mask))) & mask
        s = (s + 0x9E3779B9) & mask
        v1 = (v1 + (((s + k[(s >> 11) & 3]) & mask) ^ ((v0 + ((16 * v0) ^ (v0 >> 5))) & mask))) & mask
    return v0, v1


def xtea_crypt(data: bytes, key_words, encrypt: bool) -> bytes:
    assert len(data) % 8 == 0
    out = bytearray(len(data))
    blk = xtea_encrypt_block if encrypt else xtea_decrypt_block
    for i in range(0, len(data), 8):
        v0, v1 = struct.unpack_from("<2I", data, i)
        r0, r1 = blk(v0, v1, key_words)
        struct.pack_into("<2I", out, i, r0, r1)
    return bytes(out)


def unwrap_redundant_stream(raw: bytes):
    """Return list of (offset, payload_bytes, outer_crc_ok) for every copy in a RedundantStream file."""
    if len(raw) < 512 or raw[:4] != REDUNDANT_MAGIC_PREFIX:
        return None
    magic176 = raw[:176]
    m1_crc = struct.unpack_from("<I", raw, 176)[0]
    m1_size = struct.unpack_from("<I", raw, 180)[0]
    m2_crc, m2_size = struct.unpack_from("<2I", raw, 176 + 184)
    first_marker = raw[368:512]
    # second copy header check
    if raw[184:360] != magic176 or (m1_crc, m1_size) != (m2_crc, m2_size):
        raise ValueError("Malformed RedundantStream header")

    copies = []
    pos = 0
    while True:
        idx = raw.find(first_marker, pos)
        if idx < 0:
            break
        # Each data block is followed by 2x HDR184; read size/crc from the header immediately after data?
        # Simpler: size is stored in every HDR184; for data blocks preceded by headers, idx-4/idx-8 hold size/crc.
        # For the final trailing data block, the preceding bytes are 5x HDR184, so idx-8/idx-4 also hold crc/size.
        size = struct.unpack_from("<I", raw, idx - 4)[0]
        crc_expected = struct.unpack_from("<I", raw, idx - 8)[0]
        payload = raw[idx + 144: idx + 144 + size]
        if len(payload) == size:
            copies.append((idx + 144, payload, zlib.crc32(payload) == crc_expected))
        pos = idx + 144
    return copies


def decrypt_inner_stream(stream: bytes, key_source: bytes):
    if not stream or stream[0] != 0xED:
        raise ValueError(f"Expected 0xED stream marker, got {stream[:1].hex()}")
    enc_mode, outer_len, inner_len = struct.unpack_from("<3I", stream, 1)
    align8 = (inner_len + 7) & ~7
    if enc_mode == 0:
        plain_inner = stream[5:5 + inner_len]
        ciphertext = b""
    else:
        if outer_len - 4 != align8:
            raise ValueError(f"outerLen ({outer_len}) inconsistent with innerLen ({inner_len})")
        ciphertext = stream[13:13 + align8]
        if len(ciphertext) != align8:
            raise ValueError("Truncated ciphertext")
        k = derive_key(key_source)
        plain_inner = xtea_crypt(ciphertext, k, encrypt=False)

    inner = plain_inner[:inner_len]
    crc_stored = struct.unpack_from("<I", inner, 0)[0]
    payload = inner[4:]
    crc_ok = (zlib.crc32(payload) == crc_stored)
    if not crc_ok:
        raise ValueError(f"Inner CRC32 mismatch: stored {crc_stored:#010x}, calc {zlib.crc32(payload):#010x}")

    # Round-trip check: re-encrypt full aligned decrypted buffer and compare with original ciphertext
    roundtrip_ok = True
    if enc_mode != 0:
        re_enc = xtea_crypt(plain_inner, derive_key(key_source), encrypt=True)
        roundtrip_ok = (re_enc == ciphertext)

    return {
        "enc_mode": enc_mode,
        "outer_len": outer_len,
        "inner_len": inner_len,
        "crc32": crc_stored,
        "crc_ok": crc_ok,
        "roundtrip_ok": roundtrip_ok,
        "inner_with_crc": inner,
        "payload": payload,
    }


def parse_kv_payload(buf: bytes):
    pos = 0
    if len(buf) < 4:
        raise ValueError("Payload shorter than 4 bytes")
    count = struct.unpack_from("<I", buf, pos)[0]
    pos += 4
    items = []
    for _ in range(count):
        nlen = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        name = buf[pos:pos + nlen].decode("utf-8", errors="replace")
        pos += nlen
        vtype = buf[pos]
        pos += 1
        vlen = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        vraw = buf[pos:pos + vlen]
        pos += vlen
        items.append((name, vtype, vraw))
    return items, pos


def format_value(vtype: int, vraw: bytes):
    if vtype == 1 and len(vraw) == 4:
        val = struct.unpack("<I", vraw)[0]
        return {"type": "bool", "value": bool(val), "raw_u32": val}
    if vtype == 2 and len(vraw) == 8:
        val = struct.unpack("<q", vraw)[0]
        return {"type": "int64", "value": val}
    if vtype == 3 and len(vraw) == 4:
        val = struct.unpack("<i", vraw)[0]
        # Game sometimes stores 2-char language codes like 'ne' as int32; show hex too
        return {"type": "int32", "value": val, "hex": vraw.hex()}
    if vtype == 4 and len(vraw) == 4:
        val = struct.unpack("<f", vraw)[0]
        return {"type": "float", "value": val}
    if vtype == 6 and len(vraw) >= 2:
        slen = struct.unpack_from("<H", vraw, 0)[0]
        if slen == len(vraw) - 2:
            s = vraw[2:].decode("utf-8", errors="replace")
            extra = {}
            if name_looks_like_checksum_dict(s):
                extra["parts"] = s.split(" ")
            return {"type": "string", "value": s, **extra}
    return {
        "type": TYPE_NAMES.get(vtype, f"type_{vtype}"),
        "size": len(vraw),
        "hex": vraw.hex(),
    }


def name_looks_like_checksum_dict(s: str) -> bool:
    parts = s.split(" ")
    return len(parts) == 4 and all(p.isdigit() for p in parts)


def detect_kind(filename: str, raw: bytes) -> str:
    base = os.path.basename(filename).lower()
    for prefix in ("localprofile", "profile", "settings"):
        if base.startswith(prefix):
            return prefix
    # Fall back on content: RedundantStream -> profile, else settings key is default for non-redundant
    if raw[:4] == REDUNDANT_MAGIC_PREFIX:
        return "profile"
    return "settings"


def decrypt_file(path: str, out_dir: str = None, verbose: bool = True):
    raw = open(path, "rb").read()
    kind = detect_kind(path, raw)
    key_source = KEY_SOURCES[kind]

    redundant_info = None
    if raw[:4] == REDUNDANT_MAGIC_PREFIX:
        copies = unwrap_redundant_stream(raw)
        valid = [c for c in copies if c[2]]
        if not valid:
            raise ValueError(f"{path}: no RedundantStream copy passed outer CRC32")
        # Ensure all valid copies are identical
        payloads = {c[1] for c in valid}
        redundant_info = {
            "copies_found": len(copies),
            "copies_crc_ok": len(valid),
            "identical_valid_copies": len(payloads) == 1,
        }
        inner_stream = valid[0][1]
    else:
        inner_stream = raw

    res = decrypt_inner_stream(inner_stream, key_source)
    items, consumed = parse_kv_payload(res["payload"])

    base_out = os.path.join(out_dir, os.path.basename(path)) if out_dir else path
    dec_bin_path = base_out + ".decrypted.bin"
    json_path = base_out + ".decrypted.json"

    # Save exact decrypted inner stream (u32 CRC32 + payload), i.e. plaintext of the XTEA layer
    open(dec_bin_path, "wb").write(res["inner_with_crc"])

    kv_json = {}
    for name, vt, vraw in items:
        fv = format_value(vt, vraw)
        kv_json[name] = fv

    doc = {
        "source_file": os.path.abspath(path),
        "kind": kind,
        "key_source": key_source.decode("ascii"),
        "redundant_stream": redundant_info,
        "enc_mode": res["enc_mode"],
        "inner_len": res["inner_len"],
        "crc32": f"{res['crc32']:08x}",
        "crc_ok": res["crc_ok"],
        "xtea_roundtrip_byte_exact": res["roundtrip_ok"],
        "kv_entries_consumed": f"{consumed}/{len(res['payload'])}",
        "values": kv_json,
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)

    if verbose:
        print(f"=== {path} ({kind}) ===")
        if redundant_info:
            print(f"  RedundantStream: {redundant_info['copies_crc_ok']}/{redundant_info['copies_found']} copies CRC32 OK, "
                  f"identical={redundant_info['identical_valid_copies']}")
        print(f"  XTEA inner CRC32 OK: {res['crc_ok']} (0x{res['crc32']:08x}), "
              f"re-encrypt round-trip byte-exact: {res['roundtrip_ok']}")
        print(f"  KeySource: {key_source.decode('ascii')!r}")
        print(f"  Key-value entries: {len(items)} (parsed {consumed}/{len(res['payload'])} bytes)")
        for name, vt, vraw in items:
            fv = format_value(vt, vraw)
            if fv["type"] == "blob":
                preview = vraw[:32].hex(" ") + (" ..." if len(vraw) > 32 else "")
                print(f"    {name} [{fv['type']}, {fv['size']}B]: {preview}")
            else:
                print(f"    {name} [{fv['type']}]: {fv['value']!r}")
        print(f"  Wrote: {dec_bin_path}, {json_path}\n")

    return doc


def build_kv_payload(items):
    """Serialize a list of (name, vtype, vraw_bytes) back to PlayerProfile binary payload."""
    out = bytearray(struct.pack("<I", len(items)))
    for name, vt, vraw in items:
        nb = name.encode("utf-8")
        out += struct.pack("<H", len(nb)) + nb
        out += struct.pack("<BI", vt, len(vraw)) + vraw
    return bytes(out)


def kv_json_to_items(kv_json: dict):
    """Convert the 'values' dict from a .decrypted.json file back to (name, vtype, vraw) tuples."""
    items = []
    for name, entry in kv_json.items():
        t = entry["type"]
        if t == "bool":
            items.append((name, 1, struct.pack("<I", 1 if entry["value"] else 0)))
        elif t == "int64":
            items.append((name, 2, struct.pack("<q", int(entry["value"]))))
        elif t == "int32":
            items.append((name, 3, struct.pack("<i", int(entry["value"]))))
        elif t == "float":
            items.append((name, 4, struct.pack("<f", float(entry["value"]))))
        elif t == "string":
            sb = entry["value"].encode("utf-8")
            items.append((name, 6, struct.pack("<H", len(sb)) + sb))
        elif t == "blob" or "hex" in entry:
            items.append((name, 7 if t == "blob" else int(t.split("_")[1]), bytes.fromhex(entry["hex"])))
        else:
            raise ValueError(f"Cannot serialize entry {name!r} of type {t!r}")
    return items


def encrypt_inner_stream(payload: bytes, key_source: bytes, enc_mode: int = 1) -> bytes:
    """Build [u32 CRC32][payload], pad to 8 bytes with zeros, XTEA-encrypt, prepend 0xED header."""
    inner = struct.pack("<I", zlib.crc32(payload)) + payload
    inner_len = len(inner)
    align8 = (inner_len + 7) & ~7
    padded = inner.ljust(align8, b"\x00")
    if enc_mode == 0:
        body = padded
    else:
        body = xtea_crypt(padded, derive_key(key_source), encrypt=True)
    outer_len = align8 + 4
    return struct.pack("<BIII", 0xED, enc_mode, outer_len, inner_len) + body


def wrap_redundant_stream(data: bytes, redundancy_count: int = 10) -> bytes:
    """Reproduce sub_E0CB90 (RedundantStream writer) byte-for-byte."""
    if redundancy_count < 2:
        redundancy_count = 2
    hdr = MAGIC176 + struct.pack("<II", zlib.crc32(data), len(data))
    out = bytearray(hdr * 2)
    for _ in range(redundancy_count - 1):
        out += MAGIC144 + data + hdr * 2
    out += hdr * 5 + MAGIC144 + data
    return bytes(out)


def pack_save(payload: bytes, kind: str, redundant: bool = None, redundancy_count: int = 10) -> bytes:
    if redundant is None:
        redundant = kind in ("profile", "localprofile")
    inner_stream = encrypt_inner_stream(payload, KEY_SOURCES[kind], enc_mode=1)
    if redundant:
        return wrap_redundant_stream(inner_stream, redundancy_count)
    return inner_stream


def encrypt_file(in_path: str, out_path: str = None, kind_override: str = None, redundant=None):
    """
    Encrypt any of:
      - <name>.decrypted.json  (editable key/value JSON produced by decrypt mode)
      - <name>.decrypted.bin   (decrypted inner stream [u32 CRC32][payload])
      - a raw KV payload file (pass --raw-payload if extension is ambiguous)
    """
    lower = in_path.lower()
    if lower.endswith(".json"):
        doc = json.load(open(in_path, "r", encoding="utf-8"))
        kind = kind_override or doc.get("kind") or detect_kind(in_path, b"")
        items = kv_json_to_items(doc["values"])
        payload = build_kv_payload(items)
    elif lower.endswith(".decrypted.bin"):
        raw = open(in_path, "rb").read()
        kind = kind_override or detect_kind(in_path, b"")
        crc_stored = struct.unpack_from("<I", raw, 0)[0]
        payload = raw[4:]
        if zlib.crc32(payload) != crc_stored:
            raise ValueError(f"{in_path}: CRC32 in .decrypted.bin does not match payload")
    else:
        payload = open(in_path, "rb").read()
        kind = kind_override or detect_kind(in_path, b"")
        # If someone passes a full 0xED inner stream, just wrap/re-encrypt directly from its payload
        if payload[:1] == b"\xed":
            inner = decrypt_inner_stream(payload, KEY_SOURCES[kind])
            payload = inner["payload"]

    result = pack_save(payload, kind, redundant=redundant)
    if out_path is None:
        out_path = in_path + ".encrypted"

    # Sanity check: decrypt what we just produced and verify KV round-trips
    check = decrypt_bytes_in_memory(result, kind)
    check_items, check_consumed = parse_kv_payload(check["payload"])
    if check_consumed != len(check["payload"]):
        raise AssertionError("Internal self-check failed: leftover payload bytes after re-encryption")
    orig_items, _ = parse_kv_payload(payload)
    if check_items != orig_items:
        raise AssertionError("Internal self-check failed: KV entries differ after re-encryption")

    open(out_path, "wb").write(result)
    print(f"Encrypted {in_path} -> {out_path}")
    print(f"  kind={kind}, payload={len(payload)}B, output={len(result)}B, "
          f"inner+outer CRC32 verified, KV round-trip identical")
    return out_path


def decrypt_bytes_in_memory(raw: bytes, kind: str):
    if raw[:4] == REDUNDANT_MAGIC_PREFIX:
        copies = unwrap_redundant_stream(raw)
        valid = [c for c in copies if c[2]]
        if not valid:
            raise ValueError("No valid RedundantStream copies after re-encryption")
        return decrypt_inner_stream(valid[0][1], KEY_SOURCES[kind])
    return decrypt_inner_stream(raw, KEY_SOURCES[kind])


def selftest(files):
    """Decrypt -> serialize KV -> encrypt -> wrap and compare byte-for-byte with original files."""
    ok_all = True
    for f in files:
        raw = open(f, "rb").read()
        kind = detect_kind(f, raw)
        if raw[:4] == REDUNDANT_MAGIC_PREFIX:
            inner_orig = unwrap_redundant_stream(raw)[0][1]
        else:
            inner_orig = raw
        dec = decrypt_inner_stream(inner_orig, KEY_SOURCES[kind])
        items, consumed = parse_kv_payload(dec["payload"])
        assert consumed == len(dec["payload"])

        # 1) Rebuild directly from binary tuples
        rebuilt_kv = build_kv_payload(items)
        kv_bin_identical = (rebuilt_kv == dec["payload"])
        rebuilt_from_kv = pack_save(rebuilt_kv, kind)
        exact_from_kv = (rebuilt_from_kv == raw)

        # 2) Rebuild through the JSON representation (what a user edits)
        kv_json = {name: format_value(vt, vraw) for name, vt, vraw in items}
        rebuilt_from_json = pack_save(build_kv_payload(kv_json_to_items(kv_json)), kind)
        exact_from_json = (rebuilt_from_json == raw)

        print(f"{f}: KV binary identical={kv_bin_identical}, "
              f"full file byte-identical (from tuples)={exact_from_kv}, (via JSON)={exact_from_json}")
        ok_all = ok_all and exact_from_kv and exact_from_json
    return ok_all


def main():
    args = sys.argv[1:]
    out_dir = None
    if "--out-dir" in args:
        i = args.index("--out-dir")
        out_dir = args[i + 1]
        os.makedirs(out_dir, exist_ok=True)
        del args[i:i + 2]

    default_candidates = [
        "settings", "profile", "localprofile",
        "settings.live", "profile.live", "localprofile.live",
    ]

    if args and args[0] == "encrypt":
        rest = args[1:]
        out_path = None
        kind_override = None
        redundant = None
        if "-o" in rest:
            i = rest.index("-o")
            out_path = rest[i + 1]
            del rest[i:i + 2]
        if "--kind" in rest:
            i = rest.index("--kind")
            kind_override = rest[i + 1]
            del rest[i:i + 2]
        if "--no-redundant" in rest:
            rest.remove("--no-redundant")
            redundant = False
        if not rest:
            print("Usage: python asphalt8_decrypt.py encrypt <file.decrypted.json|file.decrypted.bin> "
                  "[-o out_file] [--kind settings|profile|localprofile] [--no-redundant]")
            sys.exit(1)
        encrypt_file(rest[0], out_path=out_path, kind_override=kind_override, redundant=redundant)
        return

    if args and args[0] == "decrypt":
        args = args[1:]

    if "--selftest" in args:
        args.remove("--selftest")
        files = args if args else [f for f in default_candidates if os.path.isfile(f)]
        ok = selftest(files)
        sys.exit(0 if ok else 1)

    files = args if args else [f for f in default_candidates if os.path.isfile(f)]
    if not files:
        print("Usage:\n"
              "  python asphalt8_decrypt.py [decrypt] [--out-dir DIR] [file1 file2 ...]\n"
              "  python asphalt8_decrypt.py encrypt <file.decrypted.json|file.decrypted.bin> [-o out] [--kind KIND]\n"
              "  python asphalt8_decrypt.py --selftest")
        sys.exit(1)

    for f in files:
        decrypt_file(f, out_dir=out_dir)


if __name__ == "__main__":
    main()
