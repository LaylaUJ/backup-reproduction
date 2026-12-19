"""Check the pinned inputs without Duplicity, a Linux file system or OpenPGP."""

import hashlib
import json
import lzma
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

from audit import check_dot, govinfo, require, save
from experiment import fingerprint, sha


def entry(data, mode):
    return {
        "bytes": len(data),
        "mode": mode,
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def independent(folder):
    meta = json.loads(Path("sources.json").read_text())
    for group in meta.values():
        for n, h in group.items():
            require(sha(folder / n) == h, n)
    govinfo(folder)
    observed = []
    for i, n in enumerate(sorted(meta["gov"])):
        with zipfile.ZipFile(folder / n) as z:
            tree = {
                f"vol{j}.xml": entry(
                    z.read(f"CFR-{2022 + i}-title21-vol{j}.xml"), 0o644
                )
                for j in range(1, 10)
            }
            observed.append(
                [
                    "gov",
                    i,
                    len(tree),
                    sum(x["bytes"] for x in tree.values()),
                    fingerprint(tree),
                ]
            )
    files = sorted(meta["linux"])
    patches = [lzma.decompress((folder / n).read_bytes()) for n in files[1:]]
    pattern = rb"^diff --git a/(.*?) b/(.*?)$"
    touched = {
        n.decode()
        for patch in patches
        for pair in re.findall(pattern, patch, re.MULTILINE)
        for n in pair
    }
    require(
        all(not Path(n).is_absolute() and ".." not in Path(n).parts for n in touched),
        "patch paths",
    )
    base = {}
    keep = {}
    with tarfile.open(folder / files[0], "r|xz") as stream:
        for item in stream:
            if item.isdir():
                continue
            name = item.name.removeprefix("linux-6.12/")
            if item.issym():
                base[name] = {"symlink": posixpath.normpath(item.linkname)}
            else:
                require(item.isfile(), name)
                data = stream.extractfile(item).read()
                base[name] = entry(data, item.mode & 0o755)
                if name in touched:
                    keep[name] = data
    prev = {}
    changes = []
    for i in range(4):
        tree = base.copy()
        if i:
            patch = patches[i - 1]
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                active = {
                    n.decode()
                    for pair in re.findall(pattern, patch, re.MULTILINE)
                    for n in pair
                }
                for n, b in keep.items():
                    if n not in active:
                        continue
                    (root / n).parent.mkdir(parents=True, exist_ok=True)
                    (root / n).write_bytes(b)
                subprocess.run(
                    [
                        "git",
                        "-c",
                        "core.autocrlf=false",
                        "apply",
                        "--whitespace=nowarn",
                        "-",
                    ],
                    cwd=root,
                    input=patch,
                    check=True,
                )
                modes = {
                    m[0].decode(): int(m[1], 8) & 0o777
                    for m in re.findall(
                        rb"^diff --git a/.*? b/(.*?)\nnew file mode ([0-7]+)$",
                        patch,
                        re.MULTILINE,
                    )
                }
                for n in active:
                    if (root / n).is_file():
                        mode = modes[n] if n in modes else base[n]["mode"]
                        tree[n] = entry((root / n).read_bytes(), mode)
                    else:
                        tree.pop(n, None)
            changes.append(
                [
                    i,
                    len(tree.keys() - prev.keys()),
                    len(prev.keys() - tree.keys()),
                    sum(tree[n] != prev[n] for n in tree.keys() & prev.keys()),
                ]
            )
        observed.append(
            [
                "linux",
                i,
                len(tree),
                sum(x.get("bytes", 0) for x in tree.values()),
                fingerprint(tree),
            ]
        )
        print(observed[-1])
        prev = tree
    save("source_hashes.csv", "workload date paths bytes sha256", observed)
    save("changes.csv", "to_date added removed modified", changes)
    require([r[-1] for r in observed[4:]] == check_dot(), "Dot vs source hashes")
    print("All input inventories agree")


if __name__ == "__main__":
    independent(Path(sys.argv[1]))
