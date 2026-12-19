"""Offline recomputation of the expanded experiments. Run at repository root."""

import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from audit import require, save
from compare import verify
from experiment import PLANS
from fault_study import CASES

WORKLOADS = ["linux", "gov", "tz", "taxi"]
EXT = Path("extension")


def read(p):
    return json.loads(p.read_text())


def verify_artifacts():
    evidence = {}
    for file in EXT.glob("*.meta"):
        m = read(file)
        require(
            m["conclusion"] == "success"
            and all(j["conclusion"] == "success" for j in m["jobs"]),
            str(file),
        )
        for artifact in m["artifacts"].values():
            for name, digest in artifact["records"].items():
                require(name not in evidence and Path(name).name == name, name)
                require(
                    hashlib.sha256((EXT / name).read_bytes()).hexdigest() == digest,
                    name,
                )
                evidence[name] = digest
    require(
        len(evidence) == 22 and set(evidence) == {p.name for p in EXT.glob("*.json")},
        "extension file list",
    )


def inputs(w):
    if w in ("linux", "gov"):
        with open("expected.csv") as f:
            return [r["sha256"] for r in csv.DictReader(f) if r["workload"] == w]
    return [r["inventory"] for r in read(Path("public_inputs.json"))[w]]


def check_match(x, tree):
    match = tree.index(x["sha256"]) if x["sha256"] in tree else None
    require(x["matched"] == match, "wrong match")
    return (
        "failed"
        if x["exit"]
        else "exact"
        if match == x["date"]
        else "different"
        if match is None
        else "later"
        if match > x["date"]
        else "earlier"
    )


def analyze():
    verify_artifacts()
    queries = []
    costs = []
    faults = []
    rules = []
    counts = []
    for w in WORKLOADS:
        hashes = inputs(w)
        require(len(set(hashes)) == 4, w)
        rs = read(EXT / f"restic-{w}.json")
        require(rs["inputs"] == hashes and rs["engine"].startswith("restic 0.18.0 "), w)
        require(len(rs["restores"]) == 16, w)
        policies = {}
        for policy in "HTRILF":
            record = read(
                (Path("results") if w in ("linux", "gov") else EXT)
                / f"{w}-{policy}.json"
            )
            require(record["name"] == w + "-" + policy, "label")
            objs = verify(record, hashes, ["fresh"])
            present = {
                int(re.search(r"2026100([1-4])T000000Z\.manifest$", o["file"])[1]) - 1
                for o in objs
                if o["file"].endswith(".manifest")
            }
            values = {k: set() for k in ("exit", "date", "combined", "exact")}
            cost = sum(o["fresh"] for o in objs)
            for i in range(4):
                (x,) = [x for x in record["restores"] if x["date"] == i]
                result = check_match(x, hashes)
                queries.append(
                    [
                        w,
                        "duplicity",
                        policy,
                        i,
                        i in present,
                        x["exit"],
                        x["matched"],
                        result,
                        x["sha256"],
                    ]
                )
                for key, accepted in zip(
                    values,
                    [
                        not x["exit"],
                        i in present,
                        not x["exit"] and i in present,
                        result == "exact",
                    ],
                ):
                    if accepted:
                        values[key].add(i)
                if policy in "HTRL":
                    (y,) = [
                        r
                        for r in rs["restores"]
                        if r["policy"] == policy and r["date"] == i
                    ]
                    catalog = rs["catalogs"][policy]
                    require(
                        set(map(int, catalog)) == present == set(PLANS[policy]),
                        "catalog",
                    )
                    for k, v in catalog.items():
                        require(
                            v["time"].startswith(f"2026-10-0{int(k) + 1}T00:00:00"),
                            "timestamp",
                        )
                    queries.append(
                        [
                            w,
                            "restic",
                            policy,
                            i,
                            i in present,
                            y["exit"],
                            y["matched"],
                            check_match(y, hashes),
                            y["sha256"],
                        ]
                    )
            policies[policy] = (values, cost)
            costs.append(
                [
                    w,
                    policy,
                    len(objs),
                    cost,
                    len(values["exact"]),
                    len(values["exact"] & {1, 3}),
                ]
            )
        for mask in range(1, 16):
            dates = {i for i in range(4) if mask & (1 << i)}
            for candidates in ("HTRILF", "HTRI"):
                for rule in values:
                    ok = sorted(
                        (policies[k][1], k)
                        for k in candidates
                        if dates <= policies[k][0][rule]
                    )
                    require(
                        ok and (len(ok) == 1 or ok[0][0] != ok[1][0]),
                        "tie or no eligible policy",
                    )
                    size, k = ok[0]
                    rules.append(
                        [
                            w,
                            candidates,
                            ",".join(map(str, sorted(dates))),
                            rule,
                            k,
                            size,
                            dates <= policies[k][0]["exact"],
                        ]
                    )
        print(
            w,
            "R vs I",
            100 * (1 - policies["R"][1] / policies["I"][1]),
            "H extra",
            policies["H"][1] - policies["R"][1],
        )
        if w == "linux":
            continue
        doc = read(EXT / f"fault-{w}.json")
        require(
            doc["inputs"] == hashes
            and len(doc["checks"]) == 28
            and doc["workload"] == w,
            w,
        )
        for engine in ("duplicity", "restic"):
            for date in (1, 3):
                for case in CASES:
                    (x,) = [
                        x
                        for x in doc["checks"]
                        if (x["date"], x["case"], x["engine"]) == (date, case, engine)
                    ]
                    require(x["expected"] == hashes[date], "pristine")
                    require(
                        (x["expected"] == x["captured"])
                        == (case in ("clean", "stored_bit", "stored_loss")),
                        "mutation",
                    )
                    if case == "stale":
                        require(x["captured"] == hashes[date - 1], "stale")
                    if case == "stored_bit":
                        require(x["change"]["before"] != x["change"]["after"], "bit")
                    label = (
                        f"2026100{date + 1}T000000Z"
                        if engine == "duplicity"
                        else f"2026-10-0{date + 1}T00:00:00"
                    )
                    require(label in x["endpoint"], "fault endpoint")
                    faults.append(
                        [
                            w,
                            engine,
                            date,
                            case,
                            x["exit"],
                            x["matched"],
                            check_match(x, hashes),
                            x["captured"] == x["sha256"],
                            x["missing"],
                            x["extra"],
                            x["bytes_changed"],
                            x["modes_changed"],
                            x["sha256"],
                        ]
                    )
    save(
        "engine_queries.csv",
        "workload engine policy requested present exit matched result sha256",
        queries,
    )
    save("extended_costs.csv", "workload policy objects bytes exact required", costs)
    save(
        "extended_choices.csv",
        "workload candidates dates rule winner bytes valid",
        rules,
    )
    save(
        "fault_checks.csv",
        "workload engine requested case exit matched result matches_capture missing extra changed_bytes_files changed_mode_files sha256",
        faults,
    )
    for engine in ["duplicity", "restic"]:
        for group in ["HTRILF", "HTRL"]:
            q = [x for x in queries if x[1] == engine and x[2] in group]
            print(engine, group, Counter(x[7] for x in q))
        for case in CASES:
            f = [x for x in faults if x[1] == engine and x[3] == case]
            counts.append(
                [
                    engine,
                    case,
                    len(f),
                    sum(not x[4] for x in f),
                    sum(x[6] == "exact" for x in f),
                    sum(x[7] for x in f),
                ]
            )
    print("invalid", Counter((x[1], x[3]) for x in rules if not x[-1]))
    print(
        "winners",
        Counter((x[0], x[4]) for x in rules if x[1] == "HTRILF" and x[3] == "exact"),
    )
    save(
        "fault_summary.csv",
        "engine case attempts zero_exit exact matches_capture",
        counts,
    )
    require(
        len(queries) == 160 and len(faults) == 84 and len(rules) == 480,
        "incomplete matrix",
    )


if __name__ == "__main__":
    analyze()
