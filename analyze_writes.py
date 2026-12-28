import json

with open('scan_a0.json', 'r') as f:
    data = json.load(f)

# Show all entries with PlayerProfile or Init or Initialize in the line
for i, item in enumerate(data):
    ea, name, ea2, line = item
    lower_line = line.lower()
    if 'playerprofile' in lower_line or 'initprofile' in lower_line or 'initialize' in lower_line or 'sub_b8' in lower_line or 'sub_b7' in lower_line or i < 15 or i > len(data) - 5:
        print(f'{i}: {ea} {name} {ea2}: {line[:150]}')