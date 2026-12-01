"""Offline checks of provenance.py. Run: python3 -m unittest discover -s tools"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import provenance

ROOT = Path(__file__).resolve().parent.parent
POLICY = {"images": {
    "ghcr.io/up/required": {"built_by": "upstream", "provenance": {
        "repository": "Up/source", "workflow": ".github/workflows/release.yml", "required": True}},
    "ghcr.io/us/optional": {"built_by": "phala", "provenance": {"repository": "Us/optional", "required": False}},
    "docker.io/library/plain": {"built_by": "upstream", "provenance": None},
}}
IMAGES = [{"repository": name, "tag": "v1", "digest": "sha256:" + "a" * 64} for name in POLICY["images"]]


def certificate(repository, workflow=".github/workflows/release.yml", ref="refs/tags/v1", runner="github-hosted"):
    return {"subjectAlternativeName": f"https://github.com/{repository}/{workflow}@{ref}",
            "sourceRepositoryDigest": "c" * 40, "runnerEnvironment": runner}


def verifier(answers):
    return lambda reference, repository: answers.get(reference.split("@")[0], [])


class Check(unittest.TestCase):
    def test_records_what_is_verified_and_skips_what_is_not_checked(self):
        found, problems, notices = provenance.check(IMAGES, POLICY, verifier({
            "ghcr.io/up/required": [certificate("Up/source")], "ghcr.io/us/optional": [certificate("Us/optional")]}))
        self.assertEqual(problems, [])
        self.assertEqual(notices, [])
        self.assertEqual(found["ghcr.io/up/required"], {"repository": "Up/source", "workflow": ".github/workflows/release.yml",
                                                        "ref": "refs/tags/v1", "commit": "c" * 40})
        self.assertIsNone(found["docker.io/library/plain"])

    def test_a_missing_required_attestation_is_a_problem_and_an_optional_one_a_notice(self):
        found, problems, notices = provenance.check(IMAGES, POLICY, verifier({}))
        self.assertEqual(len(problems), 1)
        self.assertIn("ghcr.io/up/required", problems[0])
        self.assertEqual(len(notices), 1)
        self.assertIn("ghcr.io/us/optional", notices[0])
        self.assertEqual(set(found.values()), {None})

    def test_the_wrong_signer_does_not_count(self):
        for wrong in (certificate("Someone/else"), certificate("Up/source", workflow=".github/workflows/other.yml"),
                      certificate("Up/source", runner="self-hosted"), certificate("Up/source-fork")):
            with self.subTest(wrong["subjectAlternativeName"]):
                _, problems, _ = provenance.check(IMAGES[:1], POLICY, verifier({"ghcr.io/up/required": [wrong]}))
                self.assertEqual(len(problems), 1)

    def test_an_image_outside_the_policy_is_refused(self):
        with self.assertRaises(provenance.ProvenanceError):
            provenance.check([{"repository": "ghcr.io/x/y", "tag": "v1", "digest": "sha256:" + "a" * 64}], POLICY, verifier({}))


class Policy(unittest.TestCase):
    def test_every_rule_is_well_formed(self):
        policy = json.loads((ROOT / "tools" / "policy.json").read_text())
        for repository, rule in policy["images"].items():
            with self.subTest(repository):
                self.assertIn(rule["built_by"], ("phala", "upstream"))
                wanted = rule["provenance"]
                if wanted is not None:
                    self.assertRegex(wanted["repository"], r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
                    self.assertIsInstance(wanted["required"], bool)
                if rule["built_by"] == "phala":
                    self.assertIsNotNone(wanted, "an image we build must name the repository that builds it")


if __name__ == "__main__":
    unittest.main()
