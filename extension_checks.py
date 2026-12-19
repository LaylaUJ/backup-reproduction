"""Paired costs and fault-specific checks for reported observations."""

import csv
from collections import Counter
from pathlib import Path

from audit import require, save
from compare import verify
from extended_analysis import EXT, WORKLOADS, analyze, inputs, read


def check():
    result = []
    for w in WORKLOADS[1:]:
        folder = Path("results") if w == "gov" else EXT
        pairs = [{p: read(folder / f"{w}-{p}.json") for p in "RI"}] + read(
            EXT / f"repeat-{w}.json"
        )
        require(len(pairs) == 5, w)
        for i, pair in enumerate(pairs):
            cost = {}
            for p, rec in pair.items():
                require(rec["name"] == w + "-" + p, p)
                objs = verify(rec, inputs(w), ["fresh"])
                require(
                    [r["matched"] for r in rec["restores"]] == [1, 1, 1, 3]
                    and all(not r["exit"] for r in rec["restores"]),
                    w,
                )
                cost[p] = sum(o["fresh"] for o in objs)
            diff = cost["I"] - cost["R"]
            result.append(
                [
                    w,
                    i + 1,
                    "".join(pair),
                    cost["R"],
                    cost["I"],
                    diff,
                    100 * diff / cost["I"],
                ]
            )
        print(w, "paired gaps", [x[5] for x in result if x[0] == w])
    save(
        "repeat_costs.csv",
        "workload pair order required_bytes independent_bytes saving_bytes percent",
        result,
    )
    with open("analysis/fault_checks.csv") as f:
        rows = list(csv.DictReader(f))
    summary = []
    for case in [
        "clean",
        "byte",
        "mode",
        "rename",
        "stale",
        "stored_bit",
        "stored_loss",
    ]:
        group = [r for r in rows if r["case"] == case]
        ok = [r for r in group if r["exit"] == "0"]
        digest = [
            r
            for r in ok
            if all(int(r[k]) == 0 for k in ("missing", "extra", "changed_bytes_files"))
        ]
        complete = [r for r in digest if int(r["changed_mode_files"]) == 0]
        require(
            len(group) == 12
            and complete == [r for r in group if r["result"] == "exact"],
            case,
        )
        summary.append(
            [
                case,
                len(group),
                len(ok),
                len(digest),
                len(complete),
                sum(r["matches_capture"] == "True" for r in group),
            ]
        )
    print(summary)
    save(
        "fault_rules.csv",
        "case requests exit_plus_date plus_paths_and_content plus_modes same_as_captured",
        summary,
    )
    with open("analysis/engine_queries.csv") as f:
        q = list(csv.DictReader(f))
    for e in ["duplicity", "restic"]:
        for mode in ("all", "shared"):
            z = [
                r
                for r in q
                if r["engine"] == e and (mode == "all" or r["policy"] in "HTRL")
            ]
            print(e, mode, Counter((r["present"], r["result"]) for r in z))
            print(
                "required",
                Counter(r["result"] for r in z if r["requested"] in ("1", "3")),
            )
    with open("analysis/extended_choices.csv") as f:
        choices = list(csv.DictReader(f))
    print(
        "invalid choices",
        Counter((r["candidates"], r["rule"]) for r in choices if r["valid"] == "False"),
    )


if __name__ == "__main__":
    analyze()
    check()
