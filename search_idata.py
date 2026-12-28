import sys

with open('query_out.txt', 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

patterns = [
    'PlayerProfile::',
    '0xd971e0',
    '0xd97ca0',
    '0xd99580',
    '0xdd8b70',
    '0xe0d0e0',
    '0xe0d060',
    '0xe0cfe0',
    '0xe0d140',
    '0xe0d1f0',
]

for p in patterns:
    idx = content.find(p)
    result = idx if idx >= 0 else "NOT FOUND"
    print(f"'{p}' found at {idx}: {content[idx:idx+80] if idx >= 0 else 'NOT FOUND'}")  