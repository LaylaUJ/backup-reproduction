"""Check the integrity and completeness of the archived GitHub Actions evidence."""

import hashlib
import json
from pathlib import Path

from compare import analyze


def verify_archive():
    info = json.loads(Path("provenance.json").read_text())
    jobs = info["jobs"]
    artifacts = info["artifacts"]
    if (
        len(jobs) != 8
        or len(artifacts) != 8
        or any(j["conclusion"] != "success" for j in jobs.values())
    ):
        raise ValueError("Incomplete workflow")
    records = {}
    for artifact in artifacts.values():
        for name, digest in artifact["records"].items():
            if name in records or Path(name).name != name:
                raise ValueError(name)
            records[name] = digest
    if len(records) != 13 or set(records) != {
        p.name for p in Path("results").glob("*.json")
    }:
        raise ValueError("Record list mismatch")
    for name, expected in records.items():
        data = (Path("results") / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("Changed record " + name)
    print("All 13 result files match the digests recorded at retrieval.")
    analyze(Path("results"))


if __name__ == "__main__":
    verify_archive()
