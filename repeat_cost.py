"""Four additional paired rebuilds per smaller corpus. Retain all restore logs."""

import json
import os
import sys
import tempfile
from pathlib import Path

from experiment import measure
from restic_study import prepare

if __name__ == "__main__":
    os.umask(0o022)
    w = sys.argv[1]
    if w not in ("gov", "tz", "taxi"):
        raise ValueError(w)
    Path("runs").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        trees = prepare(root, w)
        pairs = []
        for i in range(4):
            pair = {}
            for policy in "RI" if i % 2 == 0 else "IR":
                measure(root, trees, policy, False, workload=w)
                record = Path("runs", f"{w}-{policy}.json")
                pair[policy] = json.loads(record.read_text())
                record.unlink()
            pairs.append(pair)
        Path("runs", f"repeat-{w}.json").write_text(json.dumps(pairs, indent=2) + "\n")
