#!/usr/bin/env python3
import subprocess
import sys

idat_path = r'C:\Users\Lasse\Downloads\IDA 9.4\idat.exe'
db_path = r'C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest\fresh_analysis.i64'
script_path = r'C:\Users\Lasse\Documents\Projects\Asphalt8DecryptTest\ida_query.py'

cmd = [
    idat_path, '-A', '-S"' + script_path + '"', db_path
]

print('Running IDA command:', ' '.join(cmd))
result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
print('returncode:', result.returncode)
if result.stdout:
    print('stdout (first 1000):', result.stdout[:1000])
if result.stderr:
    print('stderr (first 500):', result.stderr[:500])