# save as check_log.py
with open("Apache_2k.log", "r", encoding="utf-8", errors="ignore") as f:
    for i, line in enumerate(f):
        if i < 5:  # show first 5 lines
            print(f"Line {i+1}: {repr(line[:200])}")
        else:
            break