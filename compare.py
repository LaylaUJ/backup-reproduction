"""Cross-check complete experimental output against the independent source inventory and Dot."""

import collections
import csv
import json
import statistics
import sys
from pathlib import Path

from audit import arms, check_dot, delta, dot, kind, paper, require, save, totals


def classify(row, hashes):
    match = hashes.index(row["sha256"]) if row["sha256"] in hashes else None
    require(match == row["matched"], "incorrect matched date")
    if row["exit"] or row["denied"] or match is None:
        return "Other"
    return "Exact" if row["date"] == match else "Wrong-version"


def verify(record, expected, strategies):
    require(
        record["input_hashes"] == expected and len(set(expected)) == 4,
        "source inventory mismatch",
    )
    require(record["duplicity"].startswith("duplicity 3.0.4 "), "Duplicity version")
    data = record["packet"]
    require(
        data["openpgpJsCommit"] == dot["packet_results"]["openpgpJsCommit"]
        and data["rfc9980AppendixA2"] == [1, 2],
        "OpenPGP build or vectors",
    )
    require(
        data["packetTuples"] == dot["packet_results"]["packetTuples"], "packet tuple"
    )
    rows = data["rows"]
    require(len(rows) == len({r["file"] for r in rows}) > 0, "duplicate/missing object")
    require(
        all(
            r["exact"] and r["preservedBulkSha256"] != r["replacedBulkSha256"]
            for r in rows
        ),
        "bulk checks",
    )
    log = record["restores"]
    require(len(log) == 4 * len(strategies), "restore count")
    for strategy in strategies:
        for i in range(4):
            (row,) = [r for r in log if (r["case"], r["date"]) == (strategy, i)]
            require(row["outcome"] == classify(row, expected), "outcome")
            require(row["accepted"] + row["denied"] == len(rows), "worker accounting")
            if strategy == "rsa":
                require(
                    row["exit"] != 0 and not row["accepted"] and row["files"] == 0,
                    "RSA control",
                )
            else:
                require(not row["denied"], "unexpected decryption failure")
    return rows


def analyze(root):
    linux = check_dot()
    with Path("expected.csv").open() as f:
        gov = [r["sha256"] for r in csv.DictReader(f) if r["workload"] == "gov"]

    def load(id):
        rec = json.loads((root / (id + ".json")).read_text())
        require(rec["name"] == id, id)
        return rec

    migration = load("linux-migration")
    rows = verify(migration, linux, ["rsa", "rewrap", "fresh"])
    save(
        "migration_restores.csv",
        "strategy date exit accepted denied matched outcome files sha256",
        [
            [
                r[k]
                for k in (
                    "case",
                    "date",
                    "exit",
                    "accepted",
                    "denied",
                    "matched",
                    "outcome",
                    "files",
                    "sha256",
                )
            ]
            for r in migration["restores"]
        ],
    )
    diff = [r["fresh"] - r["rewrap"] for r in rows]
    for arm in ["rsa", "rewrap", "fresh"]:
        print(
            arm,
            sum(
                r["outcome"] == "Exact"
                for r in migration["restores"]
                if r["case"] == arm
            ),
        )
    print(
        "New migration totals",
        totals(rows),
        "sum, min, median, max",
        sum(diff),
        min(diff),
        statistics.median(diff),
        max(diff),
    )
    byname = {r["file"]: r for r in dot["packet_results"]["rows"]}
    save(
        "migration_objects.csv",
        "file class dot_delta new_delta new_original new_rewrap new_fresh same_raw_digest",
        [
            [
                r["file"],
                kind(r["file"]),
                byname[r["file"]]["fresh"] - byname[r["file"]]["rewrap"]
                if r["file"] in byname
                else None,
                r["fresh"] - r["rewrap"],
                *[r[a] for a in arms],
                r["rawSha256"] == byname.get(r["file"], {}).get("rawSha256"),
            ]
            for r in rows
        ],
    )
    classes = []
    for k in [*paper["migration"], "total"]:
        old = totals(
            [r for r in byname.values() if k == "total" or kind(r["file"]) == k]
        )
        new = totals([r for r in rows if k == "total" or kind(r["file"]) == k])
        classes.append([k, *old, *new, old[-1] - old[-2], new[-1] - new[-2]])
    save(
        "migration.csv",
        "class dot_count dot_rsa dot_rewrap dot_fresh run_count run_rsa run_rewrap run_fresh dot_gap run_gap",
        classes,
    )
    cells = []
    policies = []
    savings = []
    for workload in ["linux", "gov"]:
        hashes = linux if workload == "linux" else gov
        costs = {}
        for j, p in enumerate(paper["policy_order"]):
            rec = load(workload + "-" + p)
            obj = verify(rec, hashes, ["fresh"])
            size = sum(r["fresh"] for r in obj)
            oldcount, oldsize = paper[workload][j]
            mask = ""
            for r in sorted(rec["restores"], key=lambda x: x["date"]):
                i = r["date"]
                mask += str(int(r["outcome"] == "Exact"))
                cells.append(
                    [
                        workload,
                        p,
                        i,
                        paper["binary"][j][i],
                        r["exit"],
                        r["matched"],
                        r["outcome"],
                        r["files"],
                        r["sha256"],
                    ]
                )
            required = int(mask[1]) + int(mask[3])
            if required == 2:
                costs[p] = size
            policies.append(
                [
                    workload,
                    p,
                    oldcount,
                    len(obj),
                    oldsize,
                    size,
                    size - oldsize,
                    paper["binary"][j],
                    mask,
                    required,
                    mask.count("1"),
                ]
            )
        for p, q in [("R", "I"), ("H", "R")]:
            for source, values in [
                (
                    "Dot",
                    dict(zip(paper["policy_order"], [v[1] for v in paper[workload]])),
                ),
                ("Run", costs),
            ]:
                if p in values and q in values:
                    savings.append(
                        [
                            workload,
                            source,
                            p,
                            q,
                            values[p],
                            values[q],
                            values[q] - values[p],
                            round(delta(values[p], values[q]), 8),
                        ]
                    )
    save(
        "policies.csv",
        "workload policy dot_count run_count dot_bytes run_bytes run_minus_dot dot_mask run_mask required_exact all_exact",
        policies,
    )
    save(
        "outcomes.csv",
        "workload policy requested dot_exact exit returned outcome files sha256",
        cells,
    )
    save("costs.csv", "workload source P Q P_bytes Q_bytes saved percent", savings)
    outcomes = collections.Counter(r[6] for r in cells)
    print("New outcomes", outcomes, "matches aggregate", outcomes == paper["aggregate"])
    print("Exactness disagreements", sum(p[7] != p[8] for p in policies))


if __name__ == "__main__":
    analyze(Path(sys.argv[1] if len(sys.argv) > 1 else "results"))
