import shutil
import os

src = 'Asphalt8_w8.exe.i64'
dst = 'fresh_analysis.i64'
shutil.copy2(src, dst)
print('Copied', src, 'to', dst)
print('Original size:', os.path.getsize(src))
print('Copy size:', os.path.getsize(dst))