from run_q import run

py_code = r"""
for ea in [0xce60d0, 0xce6370, 0xce6a50, 0xce6030, 0xce6180, 0xb7d070, 0xb83230, 0xb850a0]:
    dump_func(ea)
"""

spec = {"py": py_code}
out = run(spec)
open("q_cloud_flow.txt", "w", encoding="utf-8").write(out)
print("done, len", len(out))
