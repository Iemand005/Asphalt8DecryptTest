import json

with open('query_out.txt', 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

for p in ['LoadFromStream', '0xd971e0', 'SaveToStream', '0xd97ca0', 'XTEA_TransformBlocks8', 'sub_DD8B70', '0xdd8b70', 'PlayerProfile::']:
    idx = content.find(p)
    result = idx if idx >= 0 else 'NOT FOUND'
    print(f'"{p}" found at {idx}: {content[idx:idx+120] if idx >= 0 else "NOT FOUND"}')