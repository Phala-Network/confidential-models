"""Offline checks of accepted.py. Run: python3 -m unittest discover -s tools"""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import accepted

ONE, TWO = "1" * 40, "2" * 40
HASHES = {"demo/2026-12-01": [{"kms": "phala", "app_id": ONE, "compose_hash": "a" * 64}],
          "demo/2026-12-02": [{"kms": "base", "app_id": TWO, "compose_hash": "c" * 64},
                              {"kms": "phala", "app_id": ONE, "compose_hash": "b" * 64}]}
MODELS = {"demo": ["demo/model"], "other": ["other/model"]}


def listing(sequence, *tags, enforce=False, **changes):
    releases = [{"release": tag, "apps": copy.deepcopy(HASHES.get(tag, []))} for tag in tags]
    workloads = {"demo": {"models": ["demo/model"], "enforce": enforce, "releases": releases}}
    return dict({"schema": accepted.SCHEMA, "sequence": sequence, "workloads": workloads}, **changes)


class Rules(unittest.TestCase):
    def found(self, current, base):
        return accepted.problems(current, base, set(HASHES), HASHES.get, MODELS.get)

    def test_a_new_list_starts_at_one(self):
        self.assertEqual(self.found(listing(1), None), [])
        self.assertTrue(self.found(listing(2), None))

    def test_unchanged_is_fine(self):
        self.assertEqual(self.found(listing(3, "demo/2026-12-01"), listing(3, "demo/2026-12-01")), [])

    def test_any_change_raises_the_sequence_by_one(self):
        base = listing(3, "demo/2026-12-01")
        self.assertEqual(self.found(listing(4, "demo/2026-12-01", "demo/2026-12-02"), base), [])
        self.assertEqual(self.found(listing(4), base), [], "a revocation is a change like any other")
        self.assertEqual(self.found(listing(4, "demo/2026-12-01", enforce=True), base), [], "so is turning enforce on")
        for sequence in (3, 5, 2):
            with self.subTest(sequence):
                self.assertTrue(self.found(listing(sequence, "demo/2026-12-01", "demo/2026-12-02"), base))

    def test_the_sequence_does_not_move_alone(self):
        self.assertTrue(self.found(listing(4, "demo/2026-12-01"), listing(3, "demo/2026-12-01")))

    def test_tags_must_exist_and_belong_to_the_workload(self):
        self.assertTrue(any("does not exist" in p for p in self.found(listing(1, "demo/2026-12-09"), None)))
        self.assertTrue(any("is not a" in p for p in self.found(listing(1, "other/2026-12-01"), None)))
        self.assertTrue(any("is not a" in p for p in self.found(listing(1, "demo/v1.0.0"), None)))

    def test_a_hash_no_release_renders_cannot_be_accepted(self):
        changes = (lambda apps: apps[0].update(compose_hash="f" * 64),
                   lambda apps: apps.append({"kms": "phala", "app_id": "9" * 40, "compose_hash": "f" * 64}),
                   lambda apps: apps[0].update(kms="eth"),
                   lambda apps: apps.clear())
        for change in changes:
            current = listing(1, "demo/2026-12-01")
            change(current["workloads"]["demo"]["releases"][0]["apps"])
            with self.subTest(current["workloads"]["demo"]["releases"][0]["apps"]):
                self.assertTrue(any("not the ones the tagged source renders" in p for p in self.found(current, None)))

    def test_apps_are_sorted_distinct_and_exact(self):
        current = listing(1, "demo/2026-12-02")
        current["workloads"]["demo"]["releases"][0]["apps"].reverse()
        self.assertTrue(any("sorted by (kms, app_id)" in p for p in self.found(current, None)))
        current = listing(1, "demo/2026-12-01")
        current["workloads"]["demo"]["releases"][0]["apps"][0]["note"] = "x"
        self.assertTrue(any("must have exactly" in p for p in self.found(current, None)))
        current = listing(1, "demo/2026-12-01")
        current["workloads"]["demo"]["releases"][0]["compose_hashes"] = {}
        self.assertTrue(any("exactly `release` and `apps`" in p for p in self.found(current, None)))

    def test_models_come_from_the_workload_and_the_workload_must_exist(self):
        current = listing(1)
        current["workloads"]["demo"]["models"] = ["someone/else"]
        self.assertTrue(any("models must be those" in p for p in self.found(current, None)))
        current = listing(1)
        current["workloads"]["ghost"] = copy.deepcopy(current["workloads"]["demo"])
        self.assertTrue(any("no workload of that name" in p for p in self.found(current, None)))

    def test_enforce_needs_something_to_enforce(self):
        self.assertTrue(any("would refuse every CVM" in p for p in self.found(listing(1, enforce=True), None)))
        self.assertEqual(self.found(listing(1, "demo/2026-12-01", enforce=True), None), [])
        self.assertTrue(self.found(listing(1, "demo/2026-12-01", enforce="yes"), None))

    def test_shape(self):
        self.assertTrue(self.found(None, None))
        self.assertTrue(self.found(dict(listing(1), extra=1), None))
        self.assertTrue(self.found(listing(1, schema="x"), None))
        self.assertTrue(self.found(listing(True), None))
        self.assertTrue(self.found(listing(1, "demo/2026-12-02", "demo/2026-12-01"), None))
        self.assertTrue(self.found(listing(1, "demo/2026-12-01", "demo/2026-12-01"), None))
        current = listing(1)
        current["workloads"]["demo"]["note"] = "x"
        self.assertTrue(self.found(current, None))
        current = listing(1)
        current["workloads"] = {"other": {"models": ["other/model"], "enforce": False, "releases": []}, **current["workloads"]}
        self.assertTrue(any("sorted by name" in p for p in self.found(current, None)))


class Repository(unittest.TestCase):
    def test_this_checkout_passes_against_itself(self):
        self.assertEqual(accepted.check(), [])


if __name__ == "__main__":
    unittest.main()
