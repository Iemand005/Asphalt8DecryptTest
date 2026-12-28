with open('query_out.txt', 'r', encoding='utf-8') as f:
    content = f.read()
for term in ['LoadFromStream', '0xd971e0', 'SaveToStream', '0xd97ca0', 'XTEA_TransformBlocks8', 'sub_DD8B70', '0xdd8b70']:
    idx = content.find(term)
    print('"%s" found at %d: %s' % (term, idx, content[idx:idx+120] if idx >= 0 else 'NOT FOUND'))
