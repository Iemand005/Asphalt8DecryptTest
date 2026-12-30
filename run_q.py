#!/usr/bin/env python3
"""Run a batch IDA query via idat.exe on work.i64."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
IDAT = r"C:\Users\Lasse\Downloads\IDA 9.4\idat.exe"


def run(spec, timeout=300):
    (HERE / "q_spec.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
    qres = HERE / "q_result.txt"
    if qres.exists():
        qres.unlink()
    work_q = HERE / "work_q.i64"
    shutil.copy2(HERE / "fresh_analysis.i64", work_q)
    cmd = [IDAT, "-A", '-S' + str(HERE / "ida_batch.py"), str(work_q)]
    p = None
    for attempt in range(4):
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if qres.exists():
            break
        import time
        time.sleep(2)
    if not qres.exists():
        print("FAILED returncode", p.returncode)
        print("stdout:", p.stdout[-2000:])
        print("stderr:", p.stderr[-2000:])
        sys.exit(1)
    text = qres.read_text(encoding="utf-8", errors="replace")
    return text


if __name__ == "__main__":
    if len(sys.argv) > 1:
        spec = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
        print(run(spec))
