import json

with open('query_out.txt', 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

print('query_out.txt size:', len(content))

# Count FUNCTION lines
func_count = sum(1 for line in content.split('\n') if line.strip().startswith('FUNC '))
print('FUNCTION lines:', func_count)

# Show first 80 lines
lines = content.split('\n')
for i, line in enumerate(lines[:80]):
    print(f'{i+1}: {line[:150]}')
