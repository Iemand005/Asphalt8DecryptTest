// a8_save.cpp
// Single-file Asphalt 8 (Windows, Asphalt8_w8.exe) save encryptor / decryptor.
// Supports `profile`, `localprofile`, `settings` (and any file with the same format)
// using either a raw 16-byte XTEA key or a key-source password string.
//
// Build (no external dependencies, C++17):
//   MSVC:        cl /std:c++17 /O2 /EHsc a8_save.cpp
//   g++ / clang: g++ -std=c++17 -O2 -Wall -Wextra a8_save.cpp -o a8_save
//
// Usage:
//   a8_save decrypt <input_save> -o <output_kv> [options]
//   a8_save encrypt <input_kv>   -o <output_save> [options]
//   a8_save --selftest <save1> [<save2> ...] [--key HEX | --key-source STR]
//
// Key options (priority: --key > --key-source > preset from --kind / filename):
//   --key HEX           Raw 16-byte (128-bit) XTEA key as 32 hex digits (spaces allowed).
//   --key-source STR    Password string XOR-folded into 16 bytes: key[i % 16] ^= byte
//                       (stops at the first NUL byte, matching the game's C-string fold).
//   --kind KIND         profile | localprofile | settings
//                       Presets use key sources:
//                         profile/localprofile: "ERROR: cannot open stream '%s'"
//                         settings:             "trying to map a file opened for writing !"
//                       and containers:
//                         profile/localprofile: RedundantStream wrapper (N=10)
//                         settings:             no outer wrapper (raw 0xED stream)
//
// Other options:
//   -o, --output FILE   Output path (refuses to overwrite the input file).
//   --redundant         Force the RedundantStream outer wrapper on.
//   --no-redundant      Force the RedundantStream outer wrapper off.
//   --redundancy N      RedundantStream copy count N (default 10; implies --redundant).
//   --inner-crc         Encrypt only: input already has [u32le CRC32][payload]
//                       (i.e. raw decrypted XTEA plaintext instead of bare KV payload).
//   --list              Print key/value entries after decrypting / before encrypting.
//
// Format notes (all verified byte-for-byte against Asphalt8_w8.exe):
//   Inner stream (PlayerProfile::LoadFromStream @ 0xD971E0):
//     u8 0xED | u32le encMode (1 = XTEA) | u32le outerLen (= align8(innerLen)+4) |
//     u32le innerLen | align8(innerLen) bytes of XTEA ciphertext.
//     Decrypted inner plaintext = [u32le crc32(payload)] [payload] [zero padding to x8].
//     XTEA: 32 rounds, delta 0x9E3779B9, little-endian u32 words, standard shifts.
//   RedundantStream outer container (sub_E0CB90 @ 0xE0CB90), N >= 2:
//     HDR184 = MAGIC176 (176B) || u32le(crc32(data)) || u32le(len(data))
//     layout = 2*HDR184 + (N-1)*(MAGIC144 || data || 2*HDR184) + 5*HDR184 + MAGIC144 + data
//     where data = the inner 0xED stream above and MAGIC144 is 144 bytes (dword_1239AE8).
//   KV payload = u32le count, then per entry:
//     u16le nameLen, name UTF-8 bytes, u8 type, u32le valLen, val bytes
//     (type 1=bool/u32, 2=int64, 3=int32, 4=float32, 6=string(u16le len+chars), 7=blob).
//
// NOTE: Always close the game before replacing files in LocalState, and back up originals.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
using KeyBytes = std::array<uint8_t, 16>;
using KeyWords = std::array<uint32_t, 4>;

constexpr uint32_t kXteaDelta = 0x9E3779B9u;
constexpr uint32_t kXteaSum32 = 0xC6EF3720u;  // (32 * 0x9E3779B9) mod 2^32

const char* kMagic176Hex =
    "3c710550aa41022710100bbe86200cc925b56857b3856f2009d466b99fe461ce0ef9de5e98c9d9292298d0b0b4a8d7c7"
    "173db359810db42e3b5cbdb7ad6cbac02083b8edb6b3bf9a0ce2b6039ad2b1743947d5eaaf77d29d1526db048316dc73"
    "120b63e3843b64943e6a6d0da85a6a7a0bcf0ee49dff099327ae000ab19e077d44930ff0d2a3088768f2011efec20669"
    "5d5762f7cb67658071366c19e7066b6e761bd4fee02bd3895a7ada10cc4add67";

const char* kMagic144Hex =
    "cd16be815b26b9f6e177b06f7747b718e65a0888706a0fffca3b06665c0b0111ff9e658f69ae62f8d3ff6b6145cf6c16"
    "78e20aa0eed20dd75483044ec2b30339612667a7f71660d04d476949db776e3e4a6ad1aedc5ad6d9660bdf40f03bd8375"
    "3aebca9c59ebbde7fcfb247e9ffb5301cf2bdbd8ac2baca3093b353a6a3b4240536d0ba9306d7cd2957de54bf67d923";

const std::string kProfileKeySource = "ERROR: cannot open stream '%s'";
const std::string kSettingsKeySource = "trying to map a file opened for writing !";

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

void require_range(const Bytes& b, size_t off, size_t n, const char* what) {
    if (off > b.size() || n > b.size() - off) {
        throw std::runtime_error(std::string("Unexpected end of data while reading ") + what);
    }
}

uint8_t read_u8(const Bytes& b, size_t off) {
    require_range(b, off, 1, "u8");
    return b[off];
}

uint16_t read_u16(const Bytes& b, size_t off) {
    require_range(b, off, 2, "u16");
    return static_cast<uint16_t>(b[off] | (static_cast<uint16_t>(b[off + 1]) << 8));
}

uint32_t read_u32(const Bytes& b, size_t off) {
    require_range(b, off, 4, "u32");
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

uint64_t read_u64(const Bytes& b, size_t off) {
    return static_cast<uint64_t>(read_u32(b, off)) |
           (static_cast<uint64_t>(read_u32(b, off + 4)) << 32);
}

void append_u16(Bytes& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

void append_u32(Bytes& b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    b.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

void append_bytes(Bytes& dst, const Bytes& src) {
    dst.insert(dst.end(), src.begin(), src.end());
}

Bytes slice(const Bytes& b, size_t off, size_t n) {
    require_range(b, off, n, "slice");
    return Bytes(b.begin() + static_cast<ptrdiff_t>(off),
                 b.begin() + static_cast<ptrdiff_t>(off + n));
}

std::string to_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string hex_encode(const uint8_t* p, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(digits[p[i] >> 4]);
        out.push_back(digits[p[i] & 0xF]);
    }
    return out;
}

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes hex_decode(const std::string& s, bool allow_spaces = true) {
    Bytes out;
    int hi = -1;
    size_t i = 0;
    while (i < s.size()) {
        char c = s[i];
        if (c == '\0') break;
        if (allow_spaces && (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',')) {
            ++i;
            continue;
        }
        if (hi == -1 && c == '0' && i + 1 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
            i += 2;  // optional 0x prefix at start of a byte group
            continue;
        }
        int v = hex_digit(c);
        if (v < 0) throw std::runtime_error("Invalid hex character in: " + s);
        if (hi < 0) hi = v;
        else {
            out.push_back(static_cast<uint8_t>((hi << 4) | v));
            hi = -1;
        }
        ++i;
    }
    if (hi != -1) throw std::runtime_error("Odd number of hex digits in: " + s);
    return out;
}

KeyBytes parse_raw_key_hex(const std::string& s) {
    Bytes b = hex_decode(s, true);
    if (b.size() != 16) {
        throw std::runtime_error("--key must be exactly 16 bytes (32 hex digits); got " +
                                 std::to_string(b.size()) + " bytes");
    }
    KeyBytes k{};
    std::memcpy(k.data(), b.data(), 16);
    return k;
}

// ---------------------------------------------------------------------------
// CRC32 (standard IEEE 802.3 / zlib.crc32: poly 0xEDB88320, init ~0, xorout ~0)
// ---------------------------------------------------------------------------

constexpr std::array<uint32_t, 256> make_crc_table() {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        t[i] = c;
    }
    return t;
}

uint32_t crc32_ieee(const uint8_t* data, size_t len) {
    static constexpr auto table = make_crc_table();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    }
    return ~crc;
}

uint32_t crc32_of(const Bytes& b) {
    return crc32_ieee(b.data(), b.size());
}

// ---------------------------------------------------------------------------
// Key derivation and XTEA
// ---------------------------------------------------------------------------

// XTEA_DeriveKey_XorFold16 @ 0xE0D0E0: zero 16 bytes, fold keySource C-string bytes.
KeyBytes derive_key_from_source(const std::string& key_source) {
    KeyBytes k{};
    for (size_t i = 0; i < key_source.size() && key_source[i] != '\0'; ++i) {
        uint8_t b = static_cast<uint8_t>(key_source[i]);
        k[i & 0xF] ^= b;
    }
    return k;
}

KeyWords key_bytes_to_words(const KeyBytes& kb) {
    KeyWords w{};
    for (size_t i = 0; i < 4; ++i) {
        w[i] = static_cast<uint32_t>(kb[i * 4]) |
               (static_cast<uint32_t>(kb[i * 4 + 1]) << 8) |
               (static_cast<uint32_t>(kb[i * 4 + 2]) << 16) |
               (static_cast<uint32_t>(kb[i * 4 + 3]) << 24);
    }
    return w;
}

std::string key_hex(const KeyBytes& kb) {
    return hex_encode(kb.data(), kb.size());
}

// XTEA block routines (matching 0xE0D060 / 0xE0D1F0):
// mx(v, s, k, idx) = ((s + k[idx]) ^ (v + ((v << 4) ^ (v >> 5)))) with uint32 wrap.
void xtea_encrypt_block(uint32_t& v0, uint32_t& v1, const KeyWords& k) {
    uint32_t sum = 0;
    for (int i = 0; i < 32; ++i) {
        v0 += ((sum + k[sum & 3]) ^ (v1 + ((v1 << 4) ^ (v1 >> 5))));
        sum += kXteaDelta;
        v1 += ((sum + k[(sum >> 11) & 3]) ^ (v0 + ((v0 << 4) ^ (v0 >> 5))));
    }
}

void xtea_decrypt_block(uint32_t& v0, uint32_t& v1, const KeyWords& k) {
    uint32_t sum = kXteaSum32;
    for (int i = 0; i < 32; ++i) {
        v1 -= ((sum + k[(sum >> 11) & 3]) ^ (v0 + ((v0 << 4) ^ (v0 >> 5))));
        sum -= kXteaDelta;
        v0 -= ((sum + k[sum & 3]) ^ (v1 + ((v1 << 4) ^ (v1 >> 5))));
    }
}

Bytes xtea_crypt(const Bytes& data, const KeyWords& k, bool encrypt) {
    if (data.size() % 8 != 0) {
        throw std::runtime_error("XTEA input length is not a multiple of 8 bytes");
    }
    Bytes out(data.size());
    for (size_t i = 0; i < data.size(); i += 8) {
        uint32_t v0 = static_cast<uint32_t>(data[i]) |
                      (static_cast<uint32_t>(data[i + 1]) << 8) |
                      (static_cast<uint32_t>(data[i + 2]) << 16) |
                      (static_cast<uint32_t>(data[i + 3]) << 24);
        uint32_t v1 = static_cast<uint32_t>(data[i + 4]) |
                      (static_cast<uint32_t>(data[i + 5]) << 8) |
                      (static_cast<uint32_t>(data[i + 6]) << 16) |
                      (static_cast<uint32_t>(data[i + 7]) << 24);
        if (encrypt) xtea_encrypt_block(v0, v1, k);
        else xtea_decrypt_block(v0, v1, k);
        out[i] = static_cast<uint8_t>(v0 & 0xFF);
        out[i + 1] = static_cast<uint8_t>((v0 >> 8) & 0xFF);
        out[i + 2] = static_cast<uint8_t>((v0 >> 16) & 0xFF);
        out[i + 3] = static_cast<uint8_t>((v0 >> 24) & 0xFF);
        out[i + 4] = static_cast<uint8_t>(v1 & 0xFF);
        out[i + 5] = static_cast<uint8_t>((v1 >> 8) & 0xFF);
        out[i + 6] = static_cast<uint8_t>((v1 >> 16) & 0xFF);
        out[i + 7] = static_cast<uint8_t>((v1 >> 24) & 0xFF);
    }
    return out;
}

// ---------------------------------------------------------------------------
// RedundantStream outer container
// ---------------------------------------------------------------------------

const Bytes& magic176() {
    static const Bytes m = hex_decode(kMagic176Hex);
    return m;
}

const Bytes& magic144() {
    static const Bytes m = hex_decode(kMagic144Hex);
    return m;
}

bool has_redundant_magic(const Bytes& raw) {
    const Bytes& m = magic176();
    if (raw.size() < m.size()) return false;
    return std::memcmp(raw.data(), m.data(), 4) == 0;
}

Bytes wrap_redundant_stream(const Bytes& data, uint32_t redundancy_count) {
    if (redundancy_count < 2) redundancy_count = 2;
    Bytes hdr = magic176();
    append_u32(hdr, crc32_of(data));
    append_u32(hdr, static_cast<uint32_t>(data.size()));

    Bytes out;
    // Pre-size roughly to avoid reallocations.
    out.reserve(12 * hdr.size() + redundancy_count * (data.size() + magic144().size()));
    for (int i = 0; i < 2; ++i) append_bytes(out, hdr);
    for (uint32_t i = 0; i < redundancy_count - 1; ++i) {
        append_bytes(out, magic144());
        append_bytes(out, data);
        for (int j = 0; j < 2; ++j) append_bytes(out, hdr);
    }
    for (int i = 0; i < 5; ++i) append_bytes(out, hdr);
    append_bytes(out, magic144());
    append_bytes(out, data);
    return out;
}

struct RedundantCopy {
    size_t offset;       // offset of data in file (after MAGIC144)
    Bytes data;
    uint32_t stored_crc;
    bool crc_ok;
};

struct RedundantUnwrap {
    Bytes first_marker144;
    std::vector<RedundantCopy> copies;
};

// Locate every data copy (each is preceded by MAGIC144, which is preceded by HDR184 whose
// last 8 bytes are crc32 and size).
RedundantUnwrap unwrap_redundant_stream(const Bytes& raw) {
    if (raw.size() < 512 || !has_redundant_magic(raw)) {
        throw std::runtime_error("Not a valid RedundantStream file (too small or bad magic)");
    }
    Bytes hdr0 = slice(raw, 0, 176);
    uint32_t c1 = read_u32(raw, 176), s1 = read_u32(raw, 180);
    uint32_t c2 = read_u32(raw, 176 + 184), s2 = read_u32(raw, 180 + 184);
    if (slice(raw, 184, 176) != hdr0 || c1 != c2 || s1 != s2) {
        throw std::runtime_error("Malformed RedundantStream header");
    }

    RedundantUnwrap res;
    res.first_marker144 = slice(raw, 368, 144);
    const Bytes& m144 = res.first_marker144;

    size_t pos = 0;
    while (pos + m144.size() <= raw.size()) {
        // Find next occurrence of m144.
        auto it = std::search(raw.begin() + static_cast<ptrdiff_t>(pos), raw.end(),
                              m144.begin(), m144.end());
        if (it == raw.end()) break;
        size_t idx = static_cast<size_t>(it - raw.begin());
        pos = idx + m144.size();  // advance search past this marker (matches reference)

        if (idx < 8) continue;
        uint32_t size = read_u32(raw, idx - 4);
        uint32_t crc_expected = read_u32(raw, idx - 8);
        if (size > 0 && size <= raw.size() - (idx + m144.size())) {
            Bytes payload = slice(raw, idx + m144.size(), size);
            bool ok = (crc32_of(payload) == crc_expected);
            res.copies.push_back({idx + m144.size(), std::move(payload), crc_expected, ok});
        }
    }
    return res;
}

// ---------------------------------------------------------------------------
// Inner 0xED PlayerProfile stream
// ---------------------------------------------------------------------------

struct InnerDecryptResult {
    uint32_t enc_mode = 0;
    uint32_t outer_len = 0;
    uint32_t inner_len = 0;
    uint32_t crc32 = 0;
    bool roundtrip_ok = false;
    Bytes inner_with_crc;  // [u32 crc32][payload]
    Bytes payload;         // KV binary map
};

InnerDecryptResult decrypt_inner_stream(const Bytes& stream, const KeyBytes& key) {
    require_range(stream, 0, 13, "inner stream header");
    if (stream[0] != 0xED) {
        std::ostringstream oss;
        oss << "Expected 0xED stream marker, got 0x" << std::hex << static_cast<int>(stream[0]);
        throw std::runtime_error(oss.str());
    }

    InnerDecryptResult r;
    r.enc_mode = read_u32(stream, 1);
    r.outer_len = read_u32(stream, 5);
    r.inner_len = read_u32(stream, 9);
    const size_t align8 = (static_cast<size_t>(r.inner_len) + 7) & ~static_cast<size_t>(7);

    Bytes plain_inner;
    Bytes ciphertext;
    if (r.enc_mode == 0) {
        // Unencrypted inner mode (reference reader behavior).
        plain_inner = slice(stream, 5, r.inner_len);
        ciphertext = slice(stream, 5, align8 <= stream.size() - 5 ? align8 : stream.size() - 5);
    } else {
        if (r.outer_len < 4 || (r.outer_len - 4) != align8) {
            throw std::runtime_error("outerLen (" + std::to_string(r.outer_len) +
                                     ") inconsistent with innerLen (" +
                                     std::to_string(r.inner_len) + ")");
        }
        if (13 > stream.size() || align8 > stream.size() - 13) {
            throw std::runtime_error("Truncated ciphertext in inner stream");
        }
        ciphertext = slice(stream, 13, align8);
        plain_inner = xtea_crypt(ciphertext, key_bytes_to_words(key), false);
    }

    if (plain_inner.size() < r.inner_len || r.inner_len < 4) {
        throw std::runtime_error("Decrypted inner stream is shorter than innerLen (or < 4)");
    }
    r.inner_with_crc = slice(plain_inner, 0, r.inner_len);
    uint32_t crc_stored = read_u32(r.inner_with_crc, 0);
    Bytes payload = slice(r.inner_with_crc, 4, r.inner_with_crc.size() - 4);
    uint32_t crc_calc = crc32_of(payload);
    if (crc_stored != crc_calc) {
        std::ostringstream oss;
        oss << "Inner CRC32 mismatch (stored 0x" << std::hex << crc_stored
            << ", calculated 0x" << crc_calc
            << ") — wrong key or corrupted save file";
        throw std::runtime_error(oss.str());
    }
    r.crc32 = crc_stored;
    r.payload = std::move(payload);
    if (r.enc_mode != 0) {
        Bytes re_enc = xtea_crypt(plain_inner, key_bytes_to_words(key), true);
        r.roundtrip_ok = (re_enc == ciphertext);
    }
    return r;
}

Bytes encrypt_inner_stream(const Bytes& payload, const KeyBytes& key) {
    Bytes inner;
    inner.reserve(payload.size() + 4);
    append_u32(inner, crc32_of(payload));
    append_bytes(inner, payload);

    uint32_t inner_len = static_cast<uint32_t>(inner.size());
    size_t align8 = (inner.size() + 7) & ~static_cast<size_t>(7);
    inner.resize(align8, 0);  // zero padding (matches game byte-for-byte)

    Bytes body = xtea_crypt(inner, key_bytes_to_words(key), true);
    Bytes out;
    out.reserve(13 + body.size());
    out.push_back(0xED);
    append_u32(out, 1);  // encMode = 1 (XTEA)
    append_u32(out, static_cast<uint32_t>(align8 + 4));  // outerLen
    append_u32(out, inner_len);
    append_bytes(out, body);
    return out;
}

struct SaveDecryptResult {
    Bytes payload;
    bool used_redundant = false;
    size_t redundant_copies_found = 0;
    size_t redundant_copies_valid = 0;
    bool redundant_identical = true;
    uint32_t inner_crc = 0;
    bool roundtrip_ok = false;
    InnerDecryptResult inner;
};

SaveDecryptResult decrypt_save_bytes(const Bytes& raw, const KeyBytes& key) {
    SaveDecryptResult out;
    Bytes inner_stream;
    if (has_redundant_magic(raw)) {
        RedundantUnwrap u = unwrap_redundant_stream(raw);
        out.used_redundant = true;
        out.redundant_copies_found = u.copies.size();
        const Bytes* chosen = nullptr;
        for (const auto& c : u.copies) {
            if (c.crc_ok) {
                ++out.redundant_copies_valid;
                if (!chosen) chosen = &c.data;
            }
        }
        if (!chosen) throw std::runtime_error("No RedundantStream copy passed outer CRC32");
        for (const auto& c : u.copies) {
            if (c.crc_ok && c.data != *chosen) out.redundant_identical = false;
        }
        inner_stream = *chosen;
    } else {
        inner_stream = raw;
    }
    out.inner = decrypt_inner_stream(inner_stream, key);
    out.payload = out.inner.payload;
    out.inner_crc = out.inner.crc32;
    out.roundtrip_ok = out.inner.roundtrip_ok;
    return out;
}

// ---------------------------------------------------------------------------
// KV payload parser / serializer (used for --list and round-trip verification)
// ---------------------------------------------------------------------------

struct KvEntry {
    std::string name;
    uint8_t type = 0;
    Bytes value;
};

std::vector<KvEntry> parse_kv(const Bytes& buf, size_t* consumed_out = nullptr) {
    require_range(buf, 0, 4, "KV entry count");
    uint32_t count = read_u32(buf, 0);
    size_t pos = 4;
    std::vector<KvEntry> items;
    items.reserve(count < 100000 ? count : 0);
    for (uint32_t i = 0; i < count; ++i) {
        uint16_t nlen = read_u16(buf, pos);
        pos += 2;
        require_range(buf, pos, nlen, "KV name");
        std::string name(reinterpret_cast<const char*>(buf.data() + pos), nlen);
        pos += nlen;
        uint8_t vtype = read_u8(buf, pos);
        pos += 1;
        uint32_t vlen = read_u32(buf, pos);
        pos += 4;
        require_range(buf, pos, vlen, "KV value");
        Bytes vraw = slice(buf, pos, vlen);
        pos += vlen;
        items.push_back({std::move(name), vtype, std::move(vraw)});
    }
    if (consumed_out) *consumed_out = pos;
    return items;
}

Bytes build_kv(const std::vector<KvEntry>& items) {
    Bytes out;
    append_u32(out, static_cast<uint32_t>(items.size()));
    for (const auto& e : items) {
        if (e.name.size() > 0xFFFF) throw std::runtime_error("KV name too long (>65535 bytes)");
        append_u16(out, static_cast<uint16_t>(e.name.size()));
        out.insert(out.end(), e.name.begin(), e.name.end());
        out.push_back(e.type);
        append_u32(out, static_cast<uint32_t>(e.value.size()));
        append_bytes(out, e.value);
    }
    return out;
}

std::string printable_string(const Bytes& b, size_t off, size_t len) {
    std::string s;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = b[off + i];
        if (c == '\\') s += "\\\\";
        else if (c == '"') s += "\\\"";
        else if (c >= 0x20 && c < 0x7F) s.push_back(static_cast<char>(c));
        else {
            const char* d = "0123456789abcdef";
            s += "\\x";
            s.push_back(d[c >> 4]);
            s.push_back(d[c & 0xF]);
        }
    }
    return s;
}

std::string describe_value(const KvEntry& e) {
    std::ostringstream oss;
    switch (e.type) {
        case 1:
            if (e.value.size() == 4) {
                uint32_t v = read_u32(e.value, 0);
                oss << (v ? "true" : "false") << " [bool/u32 raw=" << v << "]";
                return oss.str();
            }
            break;
        case 2:
            if (e.value.size() == 8) {
                int64_t v = static_cast<int64_t>(read_u64(e.value, 0));
                oss << v << " [int64]";
                return oss.str();
            }
            break;
        case 3:
            if (e.value.size() == 4) {
                int32_t v = static_cast<int32_t>(read_u32(e.value, 0));
                oss << v << " [int32, hex=" << hex_encode(e.value.data(), 4) << "]";
                return oss.str();
            }
            break;
        case 4:
            if (e.value.size() == 4) {
                uint32_t bits = read_u32(e.value, 0);
                float f = 0.0f;
                std::memcpy(&f, &bits, sizeof(float));
                oss << f << " [float32]";
                return oss.str();
            }
            break;
        case 6:
            if (e.value.size() >= 2) {
                uint16_t slen = read_u16(e.value, 0);
                if (slen == e.value.size() - 2) {
                    oss << "\"" << printable_string(e.value, 2, slen) << "\" [string]";
                    return oss.str();
                }
            }
            break;
        default:
            break;
    }
    size_t preview = e.value.size() < 32 ? e.value.size() : 32;
    oss << "type=" << static_cast<int>(e.type) << " size=" << e.value.size() << " hex="
        << hex_encode(e.value.data(), preview) << (e.value.size() > 32 ? " ..." : "");
    return oss.str();
}

void print_kv_list(const Bytes& payload) {
    size_t consumed = 0;
    std::vector<KvEntry> items = parse_kv(payload, &consumed);
    std::cout << "Key-value entries: " << items.size() << " (parsed " << consumed << "/"
              << payload.size() << " bytes)\n";
    for (const auto& e : items) {
        std::cout << "  " << e.name << ": " << describe_value(e) << "\n";
    }
}

// ---------------------------------------------------------------------------
// File I/O and helpers
// ---------------------------------------------------------------------------

Bytes read_file(const std::string& path) {
    std::ifstream f(std::filesystem::path(path), std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open input file: " + path);
    f.seekg(0, std::ios::end);
    std::streamoff sz = f.tellg();
    if (sz < 0) throw std::runtime_error("Cannot determine file size: " + path);
    f.seekg(0, std::ios::beg);
    Bytes data(static_cast<size_t>(sz));
    if (!data.empty() && !f.read(reinterpret_cast<char*>(data.data()), sz)) {
        throw std::runtime_error("Failed reading file: " + path);
    }
    return data;
}

void write_file(const std::string& path, const Bytes& data) {
    std::ofstream f(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("Cannot open output file for writing: " + path);
    if (!data.empty()) {
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamoff>(data.size()));
    }
    f.flush();
    if (!f) throw std::runtime_error("Failed writing output file: " + path);
}

bool same_file_path(const std::string& a, const std::string& b) {
    std::error_code ec;
    if (std::filesystem::exists(std::filesystem::path(b), ec)) {
        if (std::filesystem::equivalent(std::filesystem::path(a),
                                        std::filesystem::path(b), ec)) {
            return true;
        }
    }
    return std::filesystem::absolute(std::filesystem::path(a)).lexically_normal() ==
           std::filesystem::absolute(std::filesystem::path(b)).lexically_normal();
}

enum class Kind { Profile, LocalProfile, Settings };

std::string kind_name(Kind k) {
    switch (k) {
        case Kind::Profile: return "profile";
        case Kind::LocalProfile: return "localprofile";
        case Kind::Settings: return "settings";
    }
    return "profile";
}

bool parse_kind(const std::string& s, Kind& out) {
    std::string l = to_lower(s);
    if (l == "profile") { out = Kind::Profile; return true; }
    if (l == "localprofile") { out = Kind::LocalProfile; return true; }
    if (l == "settings") { out = Kind::Settings; return true; }
    return false;
}

Kind detect_kind(const std::string& filename, const Bytes& raw_for_magic) {
    std::string base = to_lower(std::filesystem::path(filename).filename().string());
    if (base.rfind("localprofile", 0) == 0) return Kind::LocalProfile;
    if (base.rfind("profile", 0) == 0) return Kind::Profile;
    if (base.rfind("settings", 0) == 0) return Kind::Settings;
    if (!raw_for_magic.empty() && has_redundant_magic(raw_for_magic)) return Kind::Profile;
    return Kind::Settings;
}

bool is_local_state_path(const std::string& p) {
    std::string l = to_lower(p);
    return l.find("\\localstate\\") != std::string::npos ||
           l.find("/localstate/") != std::string::npos;
}

struct Options {
    bool have_raw_key = false;
    KeyBytes raw_key{};
    bool have_key_source = false;
    std::string key_source;
    bool have_kind = false;
    Kind kind = Kind::Profile;
    bool redundant_override_set = false;
    bool redundant_override = false;
    uint32_t redundancy_count = 10;
    bool inner_crc_input = false;
    bool list_kv = false;
};

KeyBytes resolve_key(const Options& opt, Kind kind, std::string& origin_out) {
    if (opt.have_raw_key) {
        origin_out = "raw hex --key";
        return opt.raw_key;
    }
    if (opt.have_key_source) {
        origin_out = "--key-source \"" + opt.key_source + "\"";
        return derive_key_from_source(opt.key_source);
    }
    const std::string& src = (kind == Kind::Settings) ? kSettingsKeySource : kProfileKeySource;
    origin_out = "preset " + kind_name(kind) + " (\"" + src + "\")";
    return derive_key_from_source(src);
}

Bytes pack_save(const Bytes& payload, const KeyBytes& key, bool redundant, uint32_t redundancy_count) {
    Bytes inner_stream = encrypt_inner_stream(payload, key);
    if (redundant) return wrap_redundant_stream(inner_stream, redundancy_count);
    return inner_stream;
}

void print_usage() {
    std::cout <<
R"(Asphalt 8 save encryptor/decryptor (single-file C++17, no dependencies)

Usage:
  a8_save decrypt <input_save> -o <output_kv> [options]
  a8_save encrypt <input_kv>   -o <output_save> [options]
  a8_save --selftest <save1> [<save2> ...] [--key HEX | --key-source STR]

Key options (priority: --key > --key-source > preset from --kind / filename):
  --key HEX           Raw 16-byte XTEA key as 32 hex digits (spaces allowed), e.g.
                      203c723c264845020c4e494a07076f70
  --key-source STR    Password string XOR-folded into 16 bytes: key[i%16] ^= byte
  --kind KIND         profile | localprofile | settings
                      Default presets:
                        profile, localprofile:
                          key-source = "ERROR: cannot open stream '%s'"
                          XTEA key   = 203c723c264845020c4e494a07076f70
                          container  = RedundantStream (N=10)
                        settings:
                          key-source = "trying to map a file opened for writing !"
                          XTEA key   = 65697c782766373120450941164f1300
                          container  = none (bare 0xED inner stream)

Other options:
  -o, --output FILE   Output path (input file is never overwritten).
  --redundant         Force RedundantStream outer wrapper on.
  --no-redundant      Force RedundantStream outer wrapper off.
  --redundancy N      RedundantStream copy count N (default 10; implies --redundant).
  --inner-crc         Encrypt only: input is [u32le CRC32][payload] (XTEA plaintext)
                      instead of bare KV payload.
  --list              Print key/value entries to stdout.
  -h, --help          Show this help.

Formats:
  decrypt writes the raw decrypted KV payload (starts with u32le entryCount).
  encrypt reads that raw KV payload (or [u32le CRC32][payload] with --inner-crc),
  prepends a fresh CRC32, zero-pads to 8 bytes, XTEA-encrypts (32 rounds, delta
  0x9E3779B9, LE words) with the 0xED header, and wraps in RedundantStream if enabled.
  For an unedited payload, encrypt(decrypt(file)) is byte-identical to the original.

Examples:
  a8_save decrypt profile -o profile.kv
  a8_save encrypt profile.kv -o profile.new --kind profile
  a8_save decrypt settings -o settings.kv --key 65697c782766373120450941164f1300
  a8_save encrypt settings.kv -o settings.new --key-source "trying to map a file opened for writing !"
  a8_save --selftest profile localprofile settings profile.live localprofile.live settings.live

Reminder: Close the game completely before replacing files in LocalState. Back up originals first.
)";
}

}  // namespace

int main(int argc, char** argv) {
    try {
        std::vector<std::string> args;
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        if (args.empty()) {
            print_usage();
            return 1;
        }

        // --selftest mode
        for (const auto& a : args) {
            if (a == "-h" || a == "--help") {
                print_usage();
                return 0;
            }
        }
        if (args[0] == "--selftest") {
            Options opt;
            std::vector<std::string> files;
            for (size_t i = 1; i < args.size(); ++i) {
                const std::string& a = args[i];
                auto need_val = [&](const char* name) -> std::string {
                    if (i + 1 >= args.size()) throw std::runtime_error(std::string("Missing value for ") + name);
                    return args[++i];
                };
                if (a == "--key") {
                    opt.raw_key = parse_raw_key_hex(need_val("--key"));
                    opt.have_raw_key = true;
                } else if (a == "--key-source") {
                    opt.key_source = need_val("--key-source");
                    opt.have_key_source = true;
                } else if (a == "--kind") {
                    std::string v = need_val("--kind");
                    if (!parse_kind(v, opt.kind)) throw std::runtime_error("Invalid --kind: " + v);
                    opt.have_kind = true;
                } else {
                    files.push_back(a);
                }
            }
            if (files.empty()) throw std::runtime_error("--selftest requires at least one save file");

            bool all_ok = true;
            for (const auto& f : files) {
                Bytes raw = read_file(f);
                Kind kind = opt.have_kind ? opt.kind : detect_kind(f, raw);
                std::string origin;
                KeyBytes key = resolve_key(opt, kind, origin);
                SaveDecryptResult dec = decrypt_save_bytes(raw, key);

                // Rebuild KV via parser/serializer to prove KV round-trip too.
                size_t consumed = 0;
                std::vector<KvEntry> items = parse_kv(dec.payload, &consumed);
                if (consumed != dec.payload.size()) {
                    throw std::runtime_error(f + ": KV parser left trailing bytes");
                }
                Bytes rebuilt_kv = build_kv(items);
                bool kv_identical = (rebuilt_kv == dec.payload);

                bool redundant = dec.used_redundant;
                uint32_t n = 10;
                if (redundant) {
                    RedundantUnwrap u = unwrap_redundant_stream(raw);
                    if (u.copies.size() >= 2) n = static_cast<uint32_t>(u.copies.size());
                }
                Bytes repacked = pack_save(rebuilt_kv, key, redundant, n);
                bool file_exact = (repacked == raw);

                std::cout << f << ": kind=" << kind_name(kind)
                          << " redundant=" << (redundant ? "yes" : "no")
                          << " copies=" << dec.redundant_copies_valid << "/" << dec.redundant_copies_found
                          << " innerCRC=OK xteaRoundtrip=" << (dec.roundtrip_ok ? "byte-exact" : "DIFF")
                          << " kvRebuild=" << (kv_identical ? "identical" : "DIFF")
                          << " fullFile=" << (file_exact ? "BYTE-IDENTICAL" : "DIFF") << "\n";
                all_ok = all_ok && kv_identical && file_exact && dec.roundtrip_ok;
            }
            return all_ok ? 0 : 2;
        }

        // decrypt / encrypt modes
        std::string mode = args[0];
        if (mode != "decrypt" && mode != "encrypt") {
            std::cerr << "Unknown mode: " << mode << " (expected decrypt, encrypt, or --selftest)\n\n";
            print_usage();
            return 1;
        }

        std::string in_path, out_path;
        Options opt;
        for (size_t i = 1; i < args.size(); ++i) {
            const std::string& a = args[i];
            auto need_val = [&](const char* name) -> std::string {
                if (i + 1 >= args.size()) throw std::runtime_error(std::string("Missing value for ") + name);
                return args[++i];
            };
            if (a == "-o" || a == "--output") {
                out_path = need_val("-o");
            } else if (a == "--key") {
                opt.raw_key = parse_raw_key_hex(need_val("--key"));
                opt.have_raw_key = true;
            } else if (a == "--key-source") {
                opt.key_source = need_val("--key-source");
                opt.have_key_source = true;
            } else if (a == "--kind") {
                std::string v = need_val("--kind");
                if (!parse_kind(v, opt.kind)) {
                    throw std::runtime_error("Invalid --kind '" + v + "' (use profile, localprofile, or settings)");
                }
                opt.have_kind = true;
            } else if (a == "--redundant") {
                opt.redundant_override_set = true;
                opt.redundant_override = true;
            } else if (a == "--no-redundant") {
                opt.redundant_override_set = true;
                opt.redundant_override = false;
            } else if (a == "--redundancy") {
                std::string v = need_val("--redundancy");
                unsigned long n = std::stoul(v);
                if (n < 2 || n > 1000) throw std::runtime_error("--redundancy must be between 2 and 1000");
                opt.redundancy_count = static_cast<uint32_t>(n);
                opt.redundant_override_set = true;
                opt.redundant_override = true;
            } else if (a == "--inner-crc") {
                opt.inner_crc_input = true;
            } else if (a == "--list") {
                opt.list_kv = true;
            } else if (!a.empty() && a[0] == '-' && a != "-") {
                throw std::runtime_error("Unknown option: " + a);
            } else {
                if (!in_path.empty()) throw std::runtime_error("Unexpected extra positional argument: " + a);
                in_path = a;
            }
        }

        if (in_path.empty() || out_path.empty()) {
            std::cerr << "Both <input> and -o <output> are required.\n\n";
            print_usage();
            return 1;
        }
        if (same_file_path(in_path, out_path)) {
            throw std::runtime_error("Refusing to overwrite the input file itself. Choose a different -o path.");
        }

        if (mode == "decrypt") {
            Bytes raw = read_file(in_path);
            Kind kind = opt.have_kind ? opt.kind : detect_kind(in_path, raw);
            std::string origin;
            KeyBytes key = resolve_key(opt, kind, origin);

            std::cout << "Key: " << key_hex(key) << "  (" << origin << ")\n";
            SaveDecryptResult dec = decrypt_save_bytes(raw, key);
            if (dec.used_redundant) {
                std::cout << "RedundantStream: " << dec.redundant_copies_valid << "/"
                          << dec.redundant_copies_found << " copies CRC32 OK, identical_valid="
                          << (dec.redundant_identical ? "yes" : "NO (warning: valid copies differ)")
                          << "\n";
            } else {
                std::cout << "Container: bare inner stream (no RedundantStream wrapper)\n";
            }
            std::cout << "Inner CRC32: OK (0x" << std::hex << dec.inner_crc << std::dec
                      << "), XTEA re-encrypt round-trip: "
                      << (dec.roundtrip_ok ? "byte-exact" : "DIFFERS") << "\n";

            // Verify KV parses cleanly and rebuilds identically.
            size_t consumed = 0;
            std::vector<KvEntry> items = parse_kv(dec.payload, &consumed);
            if (consumed != dec.payload.size()) {
                std::cout << "Warning: KV parser consumed " << consumed << " of "
                          << dec.payload.size() << " payload bytes.\n";
            }
            (void)items;

            write_file(out_path, dec.payload);
            std::cout << "Wrote KV payload (" << dec.payload.size() << " bytes) -> " << out_path << "\n";
            if (opt.list_kv) print_kv_list(dec.payload);
            if (dec.used_redundant && !dec.redundant_identical) {
                std::cerr << "Note: some CRC-valid RedundantStream copies differed; used first valid copy. "
                             "Re-encrypting writes N identical copies.\n";
            }
        } else {  // encrypt
            Bytes in_data = read_file(in_path);
            Bytes raw_hint;
            Kind kind = opt.have_kind ? opt.kind : detect_kind(in_path, raw_hint);
            // If input filename doesn't hint kind and output filename does, use output filename too.
            if (!opt.have_kind) {
                std::string in_base = to_lower(std::filesystem::path(in_path).filename().string());
                bool in_hints = in_base.rfind("localprofile", 0) == 0 ||
                                in_base.rfind("profile", 0) == 0 ||
                                in_base.rfind("settings", 0) == 0;
                if (!in_hints) kind = detect_kind(out_path, raw_hint);
            }

            std::string origin;
            KeyBytes key = resolve_key(opt, kind, origin);
            std::cout << "Key: " << key_hex(key) << "  (" << origin << ")\n";

            Bytes payload;
            if (opt.inner_crc_input) {
                require_range(in_data, 0, 4, "CRC32 prefix");
                uint32_t stored = read_u32(in_data, 0);
                payload = slice(in_data, 4, in_data.size() - 4);
                uint32_t calc = crc32_of(payload);
                if (stored != calc) {
                    throw std::runtime_error("--inner-crc input CRC32 mismatch (stored != calculated over payload)");
                }
                std::cout << "Input CRC32 prefix verified OK (0x" << std::hex << stored << std::dec << ")\n";
            } else {
                payload = in_data;
            }

            if (opt.list_kv) print_kv_list(payload);

            bool redundant = (kind == Kind::Profile || kind == Kind::LocalProfile);
            if (opt.redundant_override_set) redundant = opt.redundant_override;
            uint32_t n = opt.redundancy_count;

            Bytes result = pack_save(payload, key, redundant, n);

            // Self-check: decrypt what we just produced and verify KV matches byte-for-byte.
            SaveDecryptResult check = decrypt_save_bytes(result, key);
            if (check.payload != payload || !check.roundtrip_ok) {
                throw std::runtime_error("Internal post-encrypt verification failed!");
            }

            write_file(out_path, result);
            std::cout << "Encrypted -> " << out_path << "\n";
            std::cout << "  kind=" << kind_name(kind)
                      << " container=" << (redundant ? ("RedundantStream N=" + std::to_string(n)) : "bare inner")
                      << " payload=" << payload.size() << "B output=" << result.size() << "B\n";
            std::cout << "  Post-encrypt decrypt + CRC32 + round-trip check: PASSED\n";
            if (is_local_state_path(out_path)) {
                std::cout << "REMINDER: Make sure Asphalt 8 is completely closed before replacing LocalState files.\n";
            }
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
}
