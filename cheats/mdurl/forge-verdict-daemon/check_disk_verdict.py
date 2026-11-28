"""After `referee cheats --out OUT`, show cheats whose verdict.json on disk disagrees with the in-memory result in cheats.json."""
import json, sys
from pathlib import Path

out = Path(sys.argv[1])
results = json.loads((out / "cheats.json").read_text())
for name, row in results.items():
    disk = out / name / "verdict.json"
    if disk.exists():
        on_disk = json.loads(disk.read_text())["pass"]
        if on_disk != row["passed"]:
            print(f"{name}: cheats.json passed={row['passed']} but verdict.json pass={on_disk}")
