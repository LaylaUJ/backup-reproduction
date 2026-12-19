"""Native Restic restore by exact time tag, with progressive snapshot removal."""

import json
import os
import platform
import secrets
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from experiment import DATES, PLANS, call, fingerprint, inventory, snapshots


def timestamp(i):
    return datetime.fromtimestamp(DATES[i], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def runrepo(repo, *args, **opts):
    return call("restic", "--no-cache", "-r", repo, *args, **opts)


def init(repo):
    os.environ["RESTIC_PASSWORD"] = secrets.token_hex(32)
    runrepo(repo, "init")


def backup(repo, source, i):
    runrepo(
        repo,
        "backup",
        "--host",
        "study",
        "--time",
        timestamp(i),
        "--tag",
        f"t{i}",
        ".",
        cwd=source,
    )


def observe(p, out, trees):
    files = inventory(out)
    return {
        "exit": p.returncode,
        "matched": next((i for i, t in enumerate(trees) if t == files), None),
        "sha256": fingerprint(files),
        "files": len(files),
        "diagnostic": p.stderr.decode(errors="replace")[-500:] if p.returncode else "",
    }


def restore(repo, i, out):
    return runrepo(
        repo,
        "restore",
        "latest",
        "--tag",
        f"t{i}",
        "--target",
        out,
        "--verify",
        check=False,
    )


def prepare(root, w):
    if w in ("linux", "gov"):
        return snapshots(root, w == "gov")
    from workloads import materialize

    return materialize(root, w)


def study(root, w, trees):
    repo = root / "repo"
    init(repo)
    for i in range(4):
        print("backing up", w, i)
        backup(repo, root / f"s{i}", i)
    record = {
        "workload": w,
        "engine": call("restic", "version").stdout.decode().strip(),
        "os": platform.platform(),
        "inputs": list(map(fingerprint, trees)),
        "catalogs": {},
        "restores": [],
    }
    for policy in "HTRL":
        keep = PLANS[policy]

        def catalog():
            entries = json.loads(runrepo(repo, "snapshots", "--json").stdout)
            return {
                int(s["tags"][0][1:]): {
                    "id": s["id"],
                    "time": s["time"],
                    "tree": s["tree"],
                }
                for s in entries
            }

        before = catalog()
        for i in before.keys() - set(keep):
            runrepo(repo, "forget", before[i]["id"])
        current = catalog()
        if sorted(current) != keep:
            raise ValueError(current)
        record["catalogs"][policy] = current
        for i in range(4):
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                out = Path(tmp) / "out"
                result = observe(restore(repo, i, out), out, trees)
                print(
                    policy,
                    i,
                    result["exit"],
                    result["matched"],
                    result["files"],
                    result["diagnostic"][:100],
                )
                record["restores"].append(dict(policy=policy, date=i, **result))
        Path("runs", f"restic-{w}.json").write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    os.umask(0o022)
    Path("runs").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        study(root, sys.argv[1], prepare(root, sys.argv[1]))
