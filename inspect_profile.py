d = open('profile', 'rb').read()
print('total len', len(d))
for label, start, end in [('head', 0, 200), ('around 2840..3230', 2840, 3230), ('tail', 27280, 27700)]:
    print('---', label)
    for off in range(start, min(end, len(d)), 16):
        chunk = d[off:off+16]
        print(f'{off:05d}: {chunk.hex(" ")}')

diffs = [i for i in range(3037) if d[i] != d[3037+i]]
print('num diffs between 0..3037 and 3037..6074:', len(diffs), 'first 20:', diffs[:20], 'last 20:', diffs[-20:])

# Compare 184-byte records throughout file
magic = d[:16]
offs = []
pos = 0
while True:
    i = d.find(magic, pos)
    if i < 0: break
    offs.append(i)
    pos = i + 1

print('magic offsets count:', len(offs))
# Compare consecutive 184-byte segments starting at magic offsets
segs = [d[o:o+184] for o in offs]
for i in range(len(segs)):
    diffs_prev = sum(1 for j in range(184) if segs[i][j] != segs[0][j])
    print(f'seg {i} at {offs[i]}: diffs vs seg0 = {diffs_prev}, tail 32 bytes: {segs[i][-32:].hex(" ")}')
