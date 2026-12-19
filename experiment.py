"""Independent archive orchestration. Run from the project root on Linux."""

import csv
import hashlib
import json
import lzma
import os
import platform
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

DATES = [1790812800 + i * 86400 for i in range(4)]
PLANS = {
    "H": [0, 1, 2, 3],
    "T": [1, 2, 3],
    "R": [1, 3],
    "I": [1, 3],
    "L": [3],
    "F": [0, 1, 2, 3],
}
DATA = Path("data").resolve()
os.environ.update(TZ="UTC", LC_ALL="C")


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inventory(root):
    return {
        p.relative_to(root).as_posix(): {"symlink": os.readlink(p)}
        if p.is_symlink()
        else {
            "bytes": p.stat().st_size,
            "mode": p.stat().st_mode & 0o7777,
            "sha256": sha(p),
        }
        for p in root.rglob("*")
        if p.is_symlink() or p.is_file()
    }


def fingerprint(mapping):
    return hashlib.sha256(
        json.dumps(mapping, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def call(*args, check=True, **kw):
    p = subprocess.run(list(map(str, args)), capture_output=True, check=False, **kw)
    if check and p.returncode:
        raise RuntimeError((args, p.stderr[-2000:], p.stdout[-1000:]))
    return p


def fetch(name, url, digest):
    DATA.mkdir(exist_ok=True)
    path = DATA / name
    if not path.exists():
        call("curl", "--retry", "4", "--max-time", "240", "-fsSL", url, "-o", path)
    if sha(path) != digest:
        raise ValueError("Input checksum mismatch: " + name)
    return path


def snapshots(root, gov):
    hashes = json.loads(Path("sources.json").read_text())
    trees = []
    if not gov:
        files = [
            fetch(n, "https://cdn.kernel.org/pub/linux/kernel/v6.x/" + n, h)
            for n, h in hashes["linux"].items()
        ]
        call(
            "tar",
            "--no-same-owner",
            "--no-same-permissions",
            "-xf",
            files[0],
            "-C",
            root,
        )
        (root / "linux-6.12").rename(root / "s0")
        # Match tarfile's data filter, including redundant dot components.
        for link in (root / "s0").rglob("*"):
            if link.is_symlink():
                target = os.readlink(link)
                if target != os.path.normpath(target):
                    link.unlink()
                    link.symlink_to(os.path.normpath(target))
    for i, t in enumerate(DATES):
        dest = root / f"s{i}"
        if gov:
            dest.mkdir()
            y = 2022 + i
            name = f"CFR-{y}-title-21.zip"
            path = fetch(
                name,
                f"https://www.govinfo.gov/bulkdata/CFR/{y}/title-21/" + name,
                hashes["gov"][name],
            )
            with zipfile.ZipFile(path) as z:
                if len(z.namelist()) != 9 or z.testzip() is not None:
                    raise ValueError(name)
                for v in range(1, 10):
                    (dest / f"vol{v}.xml").write_bytes(
                        z.read(f"CFR-{y}-title21-vol{v}.xml")
                    )
        elif i:
            call("cp", "-a", root / "s0", dest)
            call(
                "git",
                "apply",
                "--whitespace=nowarn",
                "-",
                cwd=dest,
                input=lzma.decompress(files[i].read_bytes()),
            )
        current = inventory(dest)
        for n, val in current.items():
            mtime = (
                (root / f"s{i - 1}" / n).lstat().st_mtime
                if i and trees[-1].get(n) == val
                else t - 60
            )
            os.utime(dest / n, (mtime, mtime), follow_symlinks=False)

        with Path("expected.csv").open() as f:
            expected = next(
                r
                for r in csv.DictReader(f)
                if r["workload"] == ("gov" if gov else "linux") and int(r["date"]) == i
            )
        if fingerprint(current) != expected["sha256"]:
            raise ValueError(
                ("input inventory mismatch", i, fingerprint(current), expected)
            )
        trees.append(current)
        print(i, len(current), fingerprint(current))
    if len(set(map(fingerprint, trees))) != 4:
        raise ValueError("Non-distinct inputs")
    return trees


def measure(root, trees, policy, gov, workload=None):
    name = (workload or ("gov" if gov else "linux")) + "-" + policy
    plan = PLANS["H" if policy == "migration" else policy]
    with tempfile.TemporaryDirectory(dir=root) as temp:
        base = Path(temp)
        raw = base / "raw"
        raw.mkdir()
        for i in plan:
            print("backup", name, i)
            full = i == plan[0] or policy == "I"
            call(
                "duplicity",
                "full" if full else "incremental",
                "--no-encryption",
                "--allow-source-mismatch",
                "--archive-dir",
                base / "cache",
                "--volsize",
                10,
                "--current-time",
                DATES[i],
                root / f"s{i}",
                raw.as_uri(),
            )
        for p in raw.iterdir():
            if (policy == "F" and ".to.20261004T000000Z." not in p.name) or (
                policy == "L" and ".sigtar." in p.name
            ):
                p.unlink()
        call("node", "hybrid_control.mjs", raw, base)
        packet = json.loads((base / "hybrid-results.json").read_text())
        records = []
        result = {
            "name": name,
            "os": platform.platform(),
            "python": sys.version,
            "duplicity": call("duplicity", "--version").stdout.decode().strip(),
            "input_hashes": list(map(fingerprint, trees)),
            "packet": packet,
            "restores": records,
        }
        for case in ["rsa", "rewrap", "fresh"] if policy == "migration" else ["fresh"]:
            for i, t in enumerate(DATES):
                with tempfile.TemporaryDirectory(dir=base) as tmp:
                    d = Path(tmp)
                    stage = d / "stage"
                    worker = json.loads(
                        call(
                            "node",
                            "hybrid_worker.mjs",
                            base / "disposable-pq.asc",
                            base / (case + "-encrypted"),
                            stage,
                        ).stdout
                    )
                    p = call(
                        "duplicity",
                        "restore",
                        "--no-encryption",
                        "--archive-dir",
                        d / "cold",
                        "--time",
                        t,
                        stage.as_uri(),
                        d / "out",
                        check=False,
                    )
                    observed = inventory(d / "out")
                    match = next(
                        (j for j, x in enumerate(trees) if x == observed), None
                    )
                    ok = (
                        p.returncode == 0 and not worker["denied"] and match is not None
                    )
                    outcome = (
                        ("Exact" if i == match else "Wrong-version") if ok else "Other"
                    )
                    records.append(
                        {
                            "case": case,
                            "date": i,
                            "exit": p.returncode,
                            "matched": match,
                            "outcome": outcome,
                            "files": len(observed),
                            "sha256": fingerprint(observed),
                            "accepted": len(worker["accepted"]),
                            "denied": len(worker["denied"]),
                            "diagnostic": (p.stderr + p.stdout).decode(
                                errors="replace"
                            )[-600:]
                            if p.returncode
                            else "",
                        }
                    )
                    print(name, case, i, p.returncode, outcome, match)
        Path("runs", name + ".json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    task = sys.argv[1]
    gov = task == "gov"
    os.umask(0o022)
    Path("runs").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        trees = snapshots(root, gov)
        for policy in PLANS if gov else [task]:
            measure(root, trees, policy, gov)
