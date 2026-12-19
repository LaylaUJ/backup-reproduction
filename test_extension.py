"""Regression checks on archived experimental outcomes, independent of CSV summaries."""

import json
import unittest
from collections import Counter
from pathlib import Path

from extended_analysis import inputs, verify_artifacts


def load(name):
    return json.loads(Path("extension", name + ".json").read_text())


class EvidenceTests(unittest.TestCase):
    def test_extension_hashes(self):
        verify_artifacts()

    def test_restic_requested_dates(self):
        for w in ("linux", "gov", "tz", "taxi"):
            d = load("restic-" + w)
            hashes = inputs(w)
            self.assertEqual(d["inputs"], hashes)
            for p, indices in {"H": "0123", "T": "123", "R": "13", "L": "3"}.items():
                self.assertEqual(set(d["catalogs"][p]), set(indices))
                for i in range(4):
                    (row,) = [
                        r for r in d["restores"] if r["policy"] == p and r["date"] == i
                    ]
                    if str(i) in indices:
                        self.assertEqual(row["sha256"], hashes[i])
                        self.assertEqual(row["exit"], 0)
                    else:
                        self.assertNotEqual(row["exit"], 0)
                        self.assertIn("no snapshot found", row["diagnostic"])
                        self.assertEqual(row["files"], 0)

    def test_duplicity_missing_and_retained(self):
        for w in ("tz", "taxi", "gov", "linux"):
            hashes = inputs(w)
            result = Counter()
            for p in "HTRILF":
                name = w + "-" + p
                d = (
                    load(name)
                    if w in ("tz", "taxi")
                    else json.loads(Path("results", name + ".json").read_text())
                )
                for r in d["restores"]:
                    self.assertEqual(r["denied"], 0)
                    if r["exit"]:
                        self.assertEqual((p, r["exit"]), ("F", 30))
                        result["fail"] += 1
                    else:
                        observed = hashes.index(r["sha256"])
                        result[
                            "later"
                            if observed > r["date"]
                            else "earlier"
                            if observed < r["date"]
                            else "exact"
                        ] += 1
            self.assertEqual(result, {"exact": 12, "later": 6, "earlier": 2, "fail": 4})

    def test_injection_and_capture_integrity(self):
        for w in ("gov", "tz", "taxi"):
            d = load("fault-" + w)
            self.assertEqual(len(d["checks"]), 28)
            for r in d["checks"]:
                case = r["case"]
                if case.startswith("stored"):
                    self.assertNotEqual(r["exit"], 0)
                    self.assertEqual(r["expected"], r["captured"])
                    self.assertTrue(r["diagnostic"])
                else:
                    self.assertEqual(r["exit"], 0)
                    self.assertEqual(r["sha256"], r["captured"])
                    self.assertEqual(r["sha256"] == r["expected"], case == "clean")
                if case == "rename":
                    self.assertEqual((r["extra"], r["missing"]), (1, 1))
                if case == "byte":
                    self.assertEqual(r["bytes_changed"], 1)
                if case == "mode":
                    self.assertEqual((r["modes_changed"], r["bytes_changed"]), (1, 0))
                if case == "stale":
                    self.assertEqual(r["matched"], r["date"] - 1)

    def test_repeats(self):
        for w in ("gov", "tz", "taxi"):
            pairs = load("repeat-" + w)
            self.assertEqual(["".join(x) for x in pairs], ["RI", "IR", "RI", "IR"])
            for pair in pairs:
                for d in pair.values():
                    self.assertEqual(d["input_hashes"], inputs(w))
                    self.assertEqual(
                        [x["matched"] for x in d["restores"]], [1, 1, 1, 3]
                    )
                    self.assertTrue(all(x["exit"] == 0 for x in d["restores"]))
