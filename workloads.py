"""Two independent additional histories, pinned to downloaded source hashes."""

import hashlib
import json
import os
import sys
import tarfile
import tempfile
from pathlib import Path

from experiment import DATES, PLANS, fetch, fingerprint, inventory, measure, sha


def members(path, w):
    if w == "taxi":
        b = path.read_bytes()
        if b[:4] != b"PAR1" or b[-4:] != b"PAR1":
            raise ValueError(path)
        yield "green.parquet", b
    elif w == "tz":
        with tarfile.open(path) as t:
            for x in t:
                if not x.isfile() or Path(x.name).name != x.name:
                    raise ValueError(x.name)
                yield x.name, t.extractfile(x).read()
    else:
        raise ValueError(w)


def pin(folder):
    meta = {}
    for w, pattern, url in [
        (
            "taxi",
            "green_tripdata_*.parquet",
            "https://d37ci6vzurychx.cloudfront.net/trip-data/",
        ),
        ("tz", "tzdata*.tar.gz", "https://data.iana.org/time-zones/releases/"),
    ]:
        items = []
        for f in sorted(folder.glob(pattern)):
            tree = {
                n: {
                    "bytes": len(b),
                    "sha256": hashlib.sha256(b).hexdigest(),
                    "mode": 420,
                }
                for n, b in members(f, w)
            }
            items.append(
                {
                    "name": f.name,
                    "url": url + f.name,
                    "sha256": sha(f),
                    "files": len(tree),
                    "bytes": sum(v["bytes"] for v in tree.values()),
                    "inventory": fingerprint(tree),
                }
            )
        if len(items) != 4 or len({x["inventory"] for x in items}) != 4:
            raise ValueError(w)
        meta[w] = items
    Path("public_inputs.json").write_text(json.dumps(meta, indent=2) + "\n")


def materialize(root, w):
    trees = []
    for i, record in enumerate(json.loads(Path("public_inputs.json").read_text())[w]):
        f = fetch(record["name"], record["url"], record["sha256"])
        dest = root / f"s{i}"
        dest.mkdir()
        for n, b in members(f, w):
            (dest / n).write_bytes(b)
            (dest / n).chmod(0o644)
        tree = inventory(dest)
        if fingerprint(tree) != record["inventory"]:
            raise ValueError(record)
        for n, x in tree.items():
            t = (
                (root / f"s{i - 1}" / n).stat().st_mtime
                if i and trees[-1].get(n) == x
                else DATES[i] - 60
            )
            os.utime(dest / n, (t, t))
        trees.append(tree)
    return trees


if __name__ == "__main__":
    os.umask(0o022)
    w = sys.argv[1]
    Path("runs").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        trees = materialize(root, w)
        for policy in PLANS:
            measure(root, trees, policy, False, workload=w)
