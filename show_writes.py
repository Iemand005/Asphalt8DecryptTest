import json

with open('scan_a0.json', 'r') as f:
    data = json.load(f)

# Show first 15 entries
for i, item in enumerate(data[:15]):
    ea, name, ea2, line = item
    print(f'{i}: {ea} {name} {ea2}: {line[:120]}')