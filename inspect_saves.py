"""Read-only inspection of the Asphalt save samples; standard library only."""
from pathlib import Path
from collections import Counter
import argparse
import hashlib
import json
import math
import struct


def inspect(root):
    result = {}
    for name in ('profile', 'localprofile', 'settings'):
        data = (root / name).read_bytes()
        counts = Counter(data)
        marker = data[:16]
        offsets = [i for i in range(len(data)) if data.startswith(marker, i)]
        result[name] = {
            'size': len(data),
            'sha256': hashlib.sha256(data).hexdigest(),
            'entropy_bits_per_byte': -sum(
                (n / len(data)) * math.log2(n / len(data)) for n in counts.values()
            ),
            'first_16_bytes': marker.hex(),
            'first_16_byte_recurrences': offsets,
        }
        if name != 'settings':
            result[name]['u32_le_at_marker_plus_180'] = [
                [i, struct.unpack_from('<I', data, i + 180)[0]]
                for i in offsets if i + 184 <= len(data)
            ]
            # Observed sample-specific periods, not a presumed file format.
            period = 3037 if name == 'profile' else 1381
            repeats = 1
            while data[repeats * period:(repeats + 1) * period] == data[:period]:
                repeats += 1
            result[name]['observed_initial_period'] = period
            result[name]['identical_initial_records'] = repeats
    a, b = [(root / name).read_bytes() for name in ('profile', 'localprofile')]
    result['comparison'] = {'common_prefix_bytes': next(
        (i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b))
    )}
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', nargs='?', type=Path, default=Path('.'))
    args = parser.parse_args()
    print(json.dumps(inspect(args.directory), indent=2))
