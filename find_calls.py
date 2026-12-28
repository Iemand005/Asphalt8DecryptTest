import json

with open('scan_a0.json', 'r') as f:
    data = json.load(f)

# Find all references to sub_A213D0, Game::InitializeResources, sub_A287B0
for item in data:
    ea, name, ea2, line = item
    lower_line = line.lower()
    if 'sub_a213d0' in lower_line or 'game::initializeresources' in lower_line or 'sub_a287b0' in lower_line:
        print(f'{ea} {name} {ea2}: {line[:150]}')