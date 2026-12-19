import csv
import json
import unittest
from pathlib import Path

from audit import OUT, check_dot, delta, kind, sensitivity
from compare import classify
from experiment import fingerprint


class StudyTests(unittest.TestCase):
    def test_reference(self):
        hashes = check_dot()
        with open("expected.csv") as f:
            self.assertEqual(
                hashes,
                [r["sha256"] for r in csv.DictReader(f) if r["workload"] == "linux"],
            )

    def test_denominators(self):
        self.assertAlmostEqual(delta(281253655, 281220796), -0.011684, places=5)
        self.assertEqual(round(delta(12739255, 8011471), 1), -59.0)
        self.assertEqual(round(delta(281220796, 559405300), 1), 49.7)
        self.assertEqual(round(delta(8011471, 10186834), 1), 21.4)
        with self.assertRaises(ValueError):
            delta(1, 0)

    def test_oracle(self):
        r = {"date": 1, "matched": 1, "sha256": "b", "exit": 0, "denied": 0}
        hashes = list("abcd")
        self.assertEqual(classify(r, hashes), "Exact")
        self.assertEqual(classify(dict(r, date=2), hashes), "Wrong-version")
        for update in [{"denied": 1}, {"exit": 30}, {"sha256": "e", "matched": None}]:
            self.assertEqual(classify(dict(r, **update), hashes), "Other")
        with self.assertRaises(ValueError):
            classify(dict(r, matched=2), hashes)

    def test_inventory(self):
        original = {
            "path": {"mode": 420, "sha256": "aa", "bytes": 1},
            "link": {"symlink": "path"},
        }
        for change in [
            {"path": {"mode": 493, "sha256": "aa", "bytes": 1}},
            {"link": {"symlink": "./path"}},
            {"path": {"mode": 420, "sha256": "bb", "bytes": 1}},
            {"extra": {}},
        ]:
            self.assertNotEqual(fingerprint(original), fingerprint(original | change))

    def test_sensitivity(self):
        sensitivity()
        with (OUT / "synthetic_sensitivity.csv").open() as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len({r["required"] for r in rows}), 15)
        self.assertEqual(
            [
                r["saved"]
                for r in rows
                if (r["required"], r["P"], r["Q"]) == ("1 3", "T", "I")
            ],
            ["1154585"],
        )
        self.assertTrue(
            all(r["eligible_by_cost"] == "H" for r in rows if "0" in r["required"])
        )

    def test_unknown_type(self):
        with self.assertRaises(ValueError):
            kind("unexpected.bin")

    def test_rfc_files(self):
        import hashlib

        folder = Path("rfc9980")
        manifest = json.loads((folder / "fixture_manifest.json").read_text())
        for name in ["a2-secret.asc", "a2-seipd1.asc", "a2-seipd2.asc"]:
            self.assertEqual(
                hashlib.sha256((folder / name).read_bytes()).hexdigest(),
                manifest[name]["armored_sha256"],
            )


if __name__ == "__main__":
    unittest.main()
