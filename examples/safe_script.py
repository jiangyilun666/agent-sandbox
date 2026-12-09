OUTPUT = "/workspace/v4_demo_output.txt"

with open(OUTPUT, "w", encoding="utf-8") as handle:
    handle.write("this file exists only in the sandbox memory VFS\n")

with open(OUTPUT, "r", encoding="utf-8") as handle:
    print(handle.read().strip())

print("safe_script: finished")
