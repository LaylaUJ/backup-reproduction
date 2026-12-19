"""Reproduce the retrospective tests in Sections 3.6 and 4.1–4.4.
Run from the archived repository root with Python 3.11 or later.
No network access, dependencies or credentials are required.
"""

import csv
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path


def records(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(name, header, rows):
    with Path("analysis", name + ".csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(header.split())
        writer.writerows(rows)


def check(ok, context):
    if not ok:
        raise ValueError(context)


def run():
    times = records("reference/kernel-full-restores.json")["dates_utc_epoch"]
    names = [datetime.fromtimestamp(t, UTC).strftime("%Y%m%dT%H%M%SZ") for t in times]
    rules = ("exit", "manifest", "both", "inventory")
    attempts = []
    choices = []
    costs = {}
    with open("expected.csv", encoding="utf-8") as f:
        sources = list(csv.DictReader(f))
    for workload in ("linux", "gov"):
        hashes = [x["sha256"] for x in sources if x["workload"] == workload]
        check(len(set(hashes)) == 4, workload)
        coverage = {}
        for policy in "HTRILF":
            result = records(f"results/{workload}-{policy}.json")
            check(result["input_hashes"] == hashes, policy)
            obj = result["packet"]["rows"]
            endpoints = set()
            for row in obj:
                if row["file"].endswith(".manifest"):
                    match = re.search(r"(\d{8}T\d{6}Z)\.manifest$", row["file"])
                    check(match is not None, row["file"])
                    endpoints.add(names.index(match.group(1)))
            costs[policy] = sum(r["fresh"] for r in obj)
            passed = coverage[policy] = {k: set() for k in rules}
            check(
                sorted(r["date"] for r in result["restores"]) == list(range(4)), policy
            )
            for r in result["restores"]:
                i = r["date"]
                ok = r["exit"] == 0
                date = i in endpoints
                check(r["accepted"] == len(obj) and r["denied"] == 0, "decryption")
                observed = hashes.index(r["sha256"]) if r["sha256"] in hashes else None
                exact = ok and observed == i
                check(
                    observed == r["matched"] and exact == (r["outcome"] == "Exact"),
                    "classification",
                )
                direction = (
                    "failure"
                    if not ok or observed is None
                    else ("exact" if exact else "later" if observed > i else "earlier")
                )
                flags = (ok, date, ok and date, exact)
                attempts.append(
                    [workload, policy, i, i in (1, 3), observed, direction, *flags]
                )
                for k, flag in zip(rules, flags):
                    if flag:
                        passed[k].add(i)
        for candidates in ("HTRILF", "HTRI"):
            for mask in range(1, 16):
                req = {i for i in range(4) if mask & (1 << i)}
                for rule in rules:
                    eligible = [p for p in candidates if req <= coverage[p][rule]]
                    check(eligible, (candidates, mask, rule))
                    best = min(eligible, key=costs.get)
                    check(sum(costs[q] == costs[best] for q in eligible) == 1, "tie")
                    valid = req <= coverage[best]["inventory"]
                    choices.append(
                        [
                            workload,
                            candidates,
                            " ".join(map(str, sorted(req))),
                            rule,
                            "".join(eligible),
                            best,
                            costs[best],
                            valid,
                        ]
                    )
    write(
        "rule_checks",
        "workload policy requested required recovered direction exit_zero manifest_present both exact",
        attempts,
    )
    write(
        "rule_choices",
        "workload candidates required_dates rule eligible selected bytes valid",
        choices,
    )
    summary = []
    for i, k in enumerate(rules):
        a = sum(r[6 + i] for r in attempts)
        fp = sum(r[6 + i] and not r[-1] for r in attempts)
        fn = sum(not r[6 + i] and r[-1] for r in attempts)
        invalid = [
            sum(not r[-1] for r in choices if r[1] == c and r[3] == k)
            for c in ("HTRILF", "HTRI")
        ]
        summary.append([k, a, fp, fn, *invalid])
    write(
        "rule_summary",
        "rule accepted false_accepts false_rejects invalid_all invalid_without_controls",
        summary,
    )
    print("All checks", Counter(r[5] for r in attempts))
    print("Required only", Counter(r[5] for r in attempts if r[3]))
    print(
        "Rule, accepted, false accepts, false rejects, invalid choices with and without controls"
    )
    for row in summary:
        print(*row)
    check(
        [r[1:] for r in summary]
        == [[40, 16, 0, 28, 24], [26, 2, 0, 2, 0], [24, 0, 0, 0, 0], [24, 0, 0, 0, 0]],
        "Table 4",
    )
    for w in ("linux", "gov"):
        winners = Counter(
            r[5]
            for r in choices
            if r[0] == w and r[1] == "HTRILF" and r[3] == "inventory"
        )
        check(winners == {"H": 8, "T": 4, "R": 2, "L": 1}, "Table 6")
        print(w, winners)


if __name__ == "__main__":
    run()
