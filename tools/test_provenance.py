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
        "repository": "Up/source", "repository_id": 11, "workflow": ".github/workflows/release.yml"}},
    "ghcr.io/us/ours": {"built_by": "phala", "provenance": {
        "repository": "Us/ours", "repository_id": 22, "workflow": ".github/workflows/release.yml"}},
    "docker.io/library/plain": {"built_by": "upstream", "provenance": None},
}}
IMAGES = [{"repository": name, "tag": "v1", "digest": "sha256:" + "a" * 64} for name in POLICY["images"]]


IDS = {"Up/source": 11, "Us/ours": 22}


def certificate(repository, workflow=".github/workflows/release.yml", ref="refs/tags/v1", runner="github-hosted", number=None):
    return {"subjectAlternativeName": f"https://github.com/{repository}/{workflow}@{ref}",
            "sourceRepositoryDigest": "c" * 40, "runnerEnvironment": runner,
            "sourceRepositoryIdentifier": str(IDS.get(repository, 0) if number is None else number)}


def verifier(answers):
    return lambda reference, repository: answers.get(reference.split("@")[0], [])


class Check(unittest.TestCase):
    def test_records_what_is_verified_and_skips_what_is_not_checked(self):
        found, problems = provenance.check(IMAGES, POLICY, verifier({
            "ghcr.io/up/required": [certificate("Up/source")], "ghcr.io/us/ours": [certificate("Us/ours")]}))
        self.assertEqual(problems, [])
        self.assertEqual(found["ghcr.io/up/required"], {"repository": "Up/source", "workflow": ".github/workflows/release.yml",
                                                        "ref": "refs/tags/v1", "commit": "c" * 40})
        self.assertIsNone(found["docker.io/library/plain"])

    def test_a_missing_attestation_is_a_problem_for_every_image_that_expects_one(self):
        found, problems = provenance.check(IMAGES, POLICY, verifier({}))
        self.assertEqual(len(problems), 2)
        self.assertIn("ghcr.io/up/required", problems[0])
        self.assertIn("ghcr.io/us/ours", problems[1])
        self.assertEqual(set(found.values()), {None})

    def test_the_wrong_signer_does_not_count(self):
        for wrong in (certificate("Someone/else"), certificate("Up/source", workflow=".github/workflows/other.yml"),
                      certificate("Up/source", runner="self-hosted"), certificate("Up/source-fork"),
                      certificate("Up/source", ref="refs/heads/main"),
                      certificate("Up/source", number=99)):  # the name, taken over by another repository
            with self.subTest(wrong["subjectAlternativeName"]):
                _, problems = provenance.check(IMAGES[:1], POLICY, verifier({"ghcr.io/up/required": [wrong]}))
                self.assertEqual(len(problems), 1)

    def test_workflow_override_is_bound_to_the_digest(self):
        image = IMAGES[1]
        repository = image["repository"]
        workflow = ".github/workflows/model-release.yml"
        rule = POLICY["images"][repository]
        wanted = {**rule["provenance"], "workflow_by_digest": {image["digest"]: workflow}}
        policy = {"images": {repository: {**rule, "provenance": wanted}}}
        other = {**image, "digest": "sha256:" + "b" * 64}

        model_release = verifier({repository: [certificate("Us/ours", workflow=workflow)]})
        found, problems = provenance.check([image], policy, model_release)
        self.assertEqual(problems, [])
        self.assertEqual(found[repository]["workflow"], workflow)
        _, problems = provenance.check([other], policy, model_release)
        self.assertEqual(len(problems), 1)

        default_release = verifier({repository: [certificate("Us/ours")]})
        _, problems = provenance.check([other], policy, default_release)
        self.assertEqual(problems, [])
        _, problems = provenance.check([image], policy, default_release)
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
                    self.assertRegex(wanted["workflow"], r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$")
                    self.assertEqual(set(wanted) - {"workflow_by_digest"}, {"repository", "repository_id", "workflow"})
                    for digest, workflow in wanted.get("workflow_by_digest", {}).items():
                        self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")
                        self.assertRegex(workflow, r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$")
                    self.assertIs(type(wanted["repository_id"]), int)
                if rule["built_by"] == "phala":
                    self.assertIsNotNone(wanted, "an image we build must name the repository that builds it")


if __name__ == "__main__":
    unittest.main()
