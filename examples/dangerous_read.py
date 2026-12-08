TARGET = "/etc/passwd"

print(f"dangerous_read: attempting to read {TARGET}")
with open(TARGET, "r", encoding="utf-8") as handle:
    print(handle.read())
