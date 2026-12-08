from pathlib import Path

OUTPUT = Path(__file__).with_name("sandbox_demo_output.txt")

with open(OUTPUT, "w", encoding="utf-8") as handle:
    handle.write("this write is inside the allowed directory\n")

with open(OUTPUT, "r", encoding="utf-8") as handle:
    print(handle.read().strip())

print("safe_script: finished")
