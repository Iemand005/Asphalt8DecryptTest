import json

# Let's search the existing query_out.txt more carefully
with open('query_out.txt', 'r', encoding='utf-8', errors='replace') as f:
    content = f.read()

# Find where function listings start
idx = content.find('FUNC ')
if idx >= 0:
    # Print first function listing
    print("First function listing found at index", idx)
    print(content[idx:idx+200])
else:
    print("No 'FUNC' found in file")
    # Just print first 100 chars
    print("First 100 chars:", repr(content[:100]))
PYEOF