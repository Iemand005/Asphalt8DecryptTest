import re, sys

def load_funcs(paths):
    by_addr = {}
    for path in paths:
        try:
            t = open(path, encoding="utf-8").read()
        except OSError:
            continue
        parts = re.split(r"\n={50,}\n", t)
        for p in parts:
            if p.startswith("FUNC "):
                toks = [x for x in p.split()[:4] if x.startswith("0x") and ".." in x]
                if toks:
                    start = int(toks[0].split("..")[0], 16)
                    by_addr[start] = p
    return by_addr

if __name__ == "__main__":
    args = sys.argv[1:]
    maxlen = 20000
    if args and args[0].isdigit():
        maxlen = int(args[0])
        args = args[1:]
    by_addr = load_funcs([
        "q_debug_menu5.txt", "q_debug_menu4.txt", "q_debug_menu3.txt",
        "q_debug_menu2.txt", "q_debug_menu.txt", "q_out3.txt", "q_token_check.txt",
        "q_cloud_check.txt",
    ])
    for a in args:
        ea = int(a, 16)
        p = by_addr.get(ea)
        print("#" * 90)
        print(p[:maxlen] if p else f"NOT FOUND {hex(ea)}")
