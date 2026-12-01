"""Offline checks of accepted.py. Run: python3 -m unittest discover -s tools"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import accepted

TAGS = {"demo/2026-12-01", "demo/2026-12-02", "demo/2026-12-02-2"}


def listing(version, *releases, **changes):
    return dict({"schema": accepted.SCHEMA, "workload": "demo", "version": version, "releases": list(releases)}, **changes)


class Rules(unittest.TestCase):
    def found(self, current, base):
        return accepted.problems("demo", current, base, TAGS)

    def test_a_new_list_starts_at_one(self):
        self.assertEqual(self.found(listing(1), None), [])
        self.assertTrue(self.found(listing(2), None))

    def test_unchanged_is_fine(self):
        self.assertEqual(self.found(listing(3, "demo/2026-12-01"), listing(3, "demo/2026-12-01")), [])

    def test_a_change_raises_the_version_by_one(self):
        base = listing(3, "demo/2026-12-01")
        self.assertEqual(self.found(listing(4, "demo/2026-12-01", "demo/2026-12-02"), base), [])
        self.assertEqual(self.found(listing(4), base), [], "a revocation is a change like any other")
        for version in (3, 5, 2):
            with self.subTest(version):
                self.assertTrue(self.found(listing(version, "demo/2026-12-01", "demo/2026-12-02"), base))

    def test_the_version_does_not_move_alone(self):
        self.assertTrue(self.found(listing(4, "demo/2026-12-01"), listing(3, "demo/2026-12-01")))

    def test_tags_must_exist_and_belong_to_the_workload(self):
        self.assertTrue(any("does not exist" in p for p in self.found(listing(1, "demo/2026-12-09"), None)))
        self.assertTrue(any("is not a" in p for p in self.found(listing(1, "other/2026-12-01"), None)))
        self.assertTrue(any("is not a" in p for p in self.found(listing(1, "demo/v1.0.0"), None)))

    def test_shape(self):
        self.assertTrue(self.found(None, None))
        self.assertTrue(self.found(dict(listing(1), extra=1), None))
        self.assertTrue(self.found(listing(1, schema="x"), None))
        self.assertTrue(self.found(listing(1, workload="other"), None))
        self.assertTrue(self.found(listing(True), None))
        self.assertTrue(self.found(listing(1, "demo/2026-12-02", "demo/2026-12-01"), None))
        self.assertTrue(self.found(listing(1, "demo/2026-12-01", "demo/2026-12-01"), None))


class Repository(unittest.TestCase):
    def test_this_checkout_passes_against_itself(self):
        self.assertEqual(accepted.check(), [])


if __name__ == "__main__":
    unittest.main()
