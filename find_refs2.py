import json

with open('query_out.txt', 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

for t in ['sub_A213D0', 'sub_A287B0', 'InitializeResources']:
    idx = content.find(t)
    if idx >= 0:
        print(f'"{t}" found at {idx}')
        print(content[idx:idx+150])
    else:
        print(f'"{t}" NOT FOUND')