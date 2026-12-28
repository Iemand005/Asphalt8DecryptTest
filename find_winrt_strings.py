"""Read-only scan of the game exe for UTF-16LE and ASCII strings of interest."""
import re
import struct
from pathlib import Path

EXE = Path(r"C:\Program Files\WindowsApps\GAMELOFTSA.Asphalt8Airborne_1.0.0.10_x86__0pp20fcewvvtj\Asphalt8_w8.exe")
data = EXE.read_bytes()
needles = ["password", "vault", "credential", "gaia", "gluid", "asphalt", "gameloft",
           "protection", "encrypt", "decrypt", "key", "token", "hardware", "device",
           "uniqueid", "localprofile", "profile"]
# UTF-16LE strings: 2+ chars, printable ASCII or CJK, terminated by 0000
pat16 = re.compile(rb"(?:[\x20-\x7e]\x00){3,}")
pat8 = re.compile(rb"[\x20-\x7e]{4,}")
hits = []
for m in pat16.finditer(data):
    s = m.group().decode("utf-16le")
    if any(n in s.lower() for n in needles):
        off = m.start()
        # VA = image_base(0x400000) + RVA; map raw offset via PE sections below
        hits.append(("utf16", off, s))
for m in pat8.finditer(data):
    s = m.group().decode("ascii")
    if any(n in s.lower() for n in needles) and len(s) < 120:
        hits.append(("ascii", m.start(), s))

# Map raw offsets to VAs using PE section table
pe_off = struct.unpack_from("<I", data, 0x3c)[0]
nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
image_base = struct.unpack_from("<I", data, pe_off + 24 + 28)[0]
secs = []
for i in range(nsec):
    o = pe_off + 24 + opt_size + i * 40
    name = data[o:o+8].rstrip(b"\0").decode("ascii", "replace")
    vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, o + 8)
    secs.append((name, vaddr, vsize, roff, rsize))
print("IMAGE_BASE", hex(image_base), "SECTIONS", secs)

def va_of(raw):
    for name, vaddr, vsize, roff, rsize in secs:
        if roff <= raw < roff + rsize:
            return image_base + vaddr + (raw - roff), name
    return None, None

for kind, off, s in sorted(hits, key=lambda x: x[1]):
    if kind == "utf16" or any(k in s.lower() for k in ("password", "vault", "gaia", "gluid", "protect", "hardware", "uniqueid", "credential", "encryption", "decrypt")):
        va, sec = va_of(off)
        print(f"{kind:5s} raw=0x{off:x} va={va and hex(va)} sec={sec} {s!r}")
