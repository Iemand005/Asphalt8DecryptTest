import json

with open('query_out.txt', 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

for t in ['sub_A213D0', 'sub_A287B0', 'InitializeResources']:
    idx = content.find(t)
    result = idx if idx >= 0 else 'NOT FOUND'
    print(f'"{t}" found at {idx}: {content[idx:idx+150] if idx >= 0 else "NOT FOUND"}')"