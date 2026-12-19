"""Isolated fault challenges on fresh single-version repositories, no production paths."""

import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path

from experiment import DATES, call, fingerprint, inventory, sha
from restic_study import backup, init, observe, prepare, restore, runrepo

CASES = ("clean", "byte", "mode", "rename", "stale", "stored_bit", "stored_loss")


def flip(path, offset):
    with path.open("r+b") as f:
        f.seek(offset)
        value = f.read(1)
        if not value:
            raise ValueError(offset)
        f.seek(offset)
        f.write(bytes([value[0] ^ 1]))


def build(repo, engine, source, i):
    if engine == "restic":
        init(repo)
        backup(repo, source, i)
        catalog = json.loads(runrepo(repo, "snapshots", "--json").stdout)
        if len(catalog) != 1 or catalog[0]["tags"] != [f"t{i}"]:
            raise ValueError(catalog)
        return catalog[0]["time"]
    repo.mkdir()
    call(
        "duplicity",
        "full",
        "--no-encryption",
        "--archive-dir",
        repo.parent / "build",
        "--volsize",
        "10",
        "--current-time",
        DATES[i],
        source,
        repo.as_uri(),
    )
    (manifest,) = repo.glob("*.manifest")
    if f"2026100{i + 1}T000000Z" not in manifest.name:
        raise ValueError(manifest)
    return manifest.name


def target(repo, engine):
    if engine == "duplicity":
        x = next(repo.glob("*.vol1.difftar.gz"))
        return x, x.stat().st_size // 2
    candidates = []
    for index in (repo / "index").glob("*"):
        if not index.is_file():
            continue
        data = json.loads(runrepo(repo, "cat", "index", index.name).stdout)
        for pack in data["packs"]:
            for blob in pack["blobs"]:
                if blob["type"] == "data":
                    candidates.append((blob["length"], pack["id"], blob["offset"]))
    length, name, offset = max(candidates)
    return repo / "data" / name[:2] / name, offset + length // 2


def checkcase(root, base, w, trees, i, engine, case):
    source = base / "source"
    shutil.copytree(root / f"s{i - 1 if case == 'stale' else i}", source, symlinks=True)
    pristine = trees[i]
    file = max(sorted(pristine), key=lambda n: pristine[n]["bytes"])
    path = source / file
    info = {}
    if case in ["byte", "mode", "rename"]:
        info["file"] = file
        if case == "byte":
            info["offset"] = path.stat().st_size // 2
            flip(path, info["offset"])
        if case == "mode":
            path.chmod(0o600)
        if case == "rename":
            path.rename(path.with_name(path.name + ".renamed"))
    captured = inventory(source)
    if (captured != pristine) != (case in ["byte", "mode", "rename", "stale"]):
        raise ValueError(case)
    repo = base / "repo"
    label = build(repo, engine, source, i)
    if case.startswith("stored"):
        # Damage only a disposable copy. Preserve the catalog and original object.
        path, offset = target(repo, engine)
        original = repo
        repo = base / "damaged"
        shutil.copytree(original, repo)
        item = repo / path.relative_to(original)
        info = {
            "file": item.relative_to(repo).as_posix(),
            "before": sha(path),
            "size": path.stat().st_size,
        }
        if case == "stored_bit":
            item.chmod(0o600)
            flip(item, offset)
            info.update(offset=offset, after=sha(item))
            if info["before"] == info["after"]:
                raise ValueError("no change")
        else:
            item.unlink()
        if sha(path) != info["before"]:
            raise ValueError("original changed")
    out = base / "out"
    if engine == "restic":
        p = restore(repo, i, out)
    else:
        p = call(
            "duplicity",
            "restore",
            "--no-encryption",
            "--archive-dir",
            base / "cold",
            "--time",
            DATES[i],
            repo.as_uri(),
            out,
            check=False,
        )
    result = observe(p, out, trees)
    actual = inventory(out)
    result.update(
        workload=w,
        date=i,
        engine=engine,
        case=case,
        endpoint=label,
        expected=fingerprint(pristine),
        captured=fingerprint(captured),
        change=info,
        missing=len(pristine.keys() - actual.keys()),
        extra=len(actual.keys() - pristine.keys()),
        bytes_changed=sum(
            pristine[n]["sha256"] != actual[n]["sha256"]
            for n in pristine.keys() & actual.keys()
        ),
        modes_changed=sum(
            pristine[n]["mode"] != actual[n]["mode"]
            for n in pristine.keys() & actual.keys()
        ),
    )
    print(
        w,
        i,
        engine,
        case,
        p.returncode,
        result["matched"],
        result["sha256"] == result["captured"],
    )
    return result


if __name__ == "__main__":
    w = sys.argv[1]
    if w not in ("gov", "taxi", "tz"):
        raise ValueError(w)
    os.umask(0o022)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        trees = prepare(root, w)
        doc = {
            "workload": w,
            "inputs": list(map(fingerprint, trees)),
            "os": platform.platform(),
            "restic": call("restic", "version").stdout.decode().strip(),
            "duplicity": call("duplicity", "--version").stdout.decode().strip(),
            "checks": [],
        }
        Path("runs").mkdir(exist_ok=True)
        for i in [1, 3]:
            for engine in ["duplicity", "restic"]:
                for case in CASES:
                    with tempfile.TemporaryDirectory(dir=root) as base:
                        doc["checks"].append(
                            checkcase(root, Path(base), w, trees, i, engine, case)
                        )
                        Path("runs", f"fault-{w}.json").write_text(
                            json.dumps(doc, indent=2) + "\n"
                        )
