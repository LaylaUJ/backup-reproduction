"""Recompute published summaries. Never classify these rows as new experiments."""

import csv
import gzip
import hashlib
import json
import re
import statistics
import sys
import zipfile
from pathlib import Path

from experiment import fingerprint, sha

REF = Path("reference")
OUT = Path("analysis")
OUT.mkdir(exist_ok=True)
paper = json.loads((REF / "revision3.json").read_text())
dot = json.loads((REF / "kernel-full-restores.json").read_text())
arms = ["original", "rewrap", "fresh"]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def save(name, header, rows):
    with (OUT / name).open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(header.split())
        writer.writerows(rows)


def kind(file):
    if file.endswith(".manifest"):
        return "manifests"
    if file.endswith(".sigtar.gz"):
        return "signatures"
    if file.endswith(".difftar.gz"):
        return "volumes"
    raise ValueError(file)


def totals(rows):
    return [len(rows)] + [sum(r[k] for r in rows) for k in arms]


def delta(p, q):
    if q <= 0:
        raise ValueError(q)
    return 100 * (q - p) / q


def check_dot():
    rows = dot["packet_results"]["rows"]
    require(len({r["file"] for r in rows}) == len(rows) == 35, "object identity")
    diffs = []
    for r in rows:
        require(
            r["exact"] and r["preservedBulkSha256"] != r["replacedBulkSha256"],
            "bulk metadata",
        )
        diffs.append(r["fresh"] - r["rewrap"])
    save(
        "dot_objects.csv",
        "file class original rewrap fresh fresh_minus_rewrap",
        [
            [r["file"], kind(r["file"]), *[r[a] for a in arms], d]
            for r, d in zip(rows, diffs)
        ],
    )
    for k, expected in paper["migration"].items():
        require(totals([r for r in rows if kind(r["file"]) == k]) == expected, k)
    require(
        totals(rows)[1:] == [dot["emitted_encrypted_bytes"][a] for a in arms], "totals"
    )
    print(
        "Dot differences: sum, min, median, max",
        sum(diffs),
        min(diffs),
        statistics.median(diffs),
        max(diffs),
    )
    inv = json.loads(
        gzip.decompress((REF / "kernel-full-inventories.json.gz").read_bytes())
    )
    tree = inv["base"]
    inputs = []
    log = dot["restore_results"]
    require(len(log) == 12, "restore count")
    for i in range(4):
        if i:
            change = inv["deltas"][i - 1]
            for n in change["delete"]:
                del tree[n]
            tree.update(change["upsert"])
        h = fingerprint(tree)
        inputs.append(
            [
                i,
                len(tree),
                sum(v.get("bytes", 0) for v in tree.values()),
                sum("symlink" in v for v in tree.values()),
                h,
            ]
        )
        for arm in ["rsa", "rewrap", "fresh"]:
            (r,) = [r for r in log if r["index"] == i and r["strategy"] == arm]
            good = arm != "rsa"
            require(
                r["inventory_sha256"] == (h if good else fingerprint({}))
                and (r["restore_exit"] == 0) == good
                and r["exact"] == good
                and r["decrypted_artifacts"] == 35 * good
                and r["denied_artifacts"] == 35 * (not good),
                str(r),
            )
    save("dot_inputs.csv", "date paths regular_bytes symlinks sha256", inputs)
    return [r[-1] for r in inputs]


def sensitivity():
    matrix = dict(zip(paper["policy_order"], paper["binary"]))
    rows = []
    for mask in range(1, 16):
        dates = [i for i in range(4) if mask & (1 << i)]
        eligible = sorted(
            (v, k)
            for k, v in paper["synthetic"].items()
            if all(matrix[k][i] == "1" for i in dates)
        )
        for j, (v, k) in enumerate(eligible):
            for w, l in eligible[j + 1 :] or (
                [(None, None)] if len(eligible) == 1 else []
            ):
                rows.append(
                    [
                        " ".join(map(str, dates)),
                        ",".join(a for _, a in eligible),
                        k,
                        v,
                        l,
                        w,
                        w - v if w else None,
                        round(delta(v, w), 6) if w else None,
                    ]
                )
    save(
        "synthetic_sensitivity.csv",
        "required eligible_by_cost P bytes_P Q bytes_Q saved percent",
        rows,
    )


def govinfo(folder):
    rows = []
    for n, d in json.loads(Path("sources.json").read_text())["gov"].items():
        require(sha(folder / n) == d, n)
        with zipfile.ZipFile(folder / n) as z:
            require(z.testzip() is None and len(z.namelist()) == 9, n)
            for member in sorted(z.namelist()):
                xml = z.read(member)
                revised = re.search(rb"<REVISED>(.*?)</REVISED>", xml)[1].decode()
                amended = re.search(rb"<AMDDATE>(.*?)</AMDDATE>", xml)[1].decode()
                rows.append(
                    [
                        member,
                        len(xml),
                        hashlib.sha256(xml).hexdigest(),
                        revised,
                        amended,
                        member[4:8] not in revised,
                    ]
                )
    save(
        "govinfo_members.csv",
        "file bytes sha256 revised amended earlier_title_year",
        rows,
    )
    print("ZIP members, earlier title dates", len(rows), sum(r[-1] for r in rows))


if __name__ == "__main__":
    check_dot()
    sensitivity()
    if len(sys.argv) > 1:
        govinfo(Path(sys.argv[1]))
