#!/usr/bin/env python3
"""Check where a workload's images were built: provenance.py check <workload> [--measurements FILE]

A digest pins which image runs. It does not say what the image was built from. Where the builder publishes a
signed build attestation, this verifies it with `gh attestation verify` and records the repository, workflow,
ref and commit it names. tools/policy.json says, per image repository, what is expected:

    provenance: null                     a third-party image that publishes none this checks; the digest pin is all
                                         there is
    provenance: {repository,             the image must carry one, signed by that workflow of that repository on a
                 repository_id,          GitHub-hosted runner at a tag. The repository is matched by its number as well
                 workflow}               as its name: a name can be taken over after a rename or a deletion, the
                                         number cannot

    workflow_by_digest (optional)       a map of full OCI digests to their required workflow paths

With --measurements, each image's `provenance` in that measurements.json is filled in and the file rewritten.
Needs the GitHub CLI (`gh`) and network access. Exits 1 when an expected attestation is missing or wrong.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render

ROOT = Path(__file__).resolve().parent.parent


class ProvenanceError(Exception):
    pass


def gh_verify(reference, repository):
    """Certificates of the verified attestations of an OCI reference signed in `repository`, or [] when none."""
    result = subprocess.run(
        ["gh", "attestation", "verify", f"oci://{reference}", "--repo", repository, "--deny-self-hosted-runners",
         "--format", "json"], capture_output=True, text=True)
    if result.returncode != 0:
        return []
    return [entry["verificationResult"]["signature"]["certificate"] for entry in json.loads(result.stdout or "[]")]


def identity(certificate, rule):
    """The recorded provenance of one certificate, or None when it is not the policy's workflow run at a tag."""
    prefix = f"https://github.com/{rule['repository']}/"
    name = certificate.get("subjectAlternativeName", "")
    if not name.startswith(prefix) or "@" not in name:
        return None
    workflow, _, ref = name[len(prefix):].partition("@")
    if workflow != rule["workflow"] or not ref.startswith("refs/tags/"):
        return None
    if certificate.get("runnerEnvironment") != "github-hosted":
        return None
    if str(certificate.get("sourceRepositoryIdentifier")) != str(rule["repository_id"]):
        return None
    return {"repository": rule["repository"], "workflow": workflow, "ref": ref,
            "commit": certificate.get("sourceRepositoryDigest")}


def check(images, policy, verify=gh_verify):
    """({image repository: provenance or None}, problems) for a measurements-style image list."""
    found, problems = {}, []
    for image in images:
        repository = image["repository"]
        rule = policy["images"].get(repository)
        if rule is None:
            raise ProvenanceError(f"{repository} is not in tools/policy.json")
        wanted = rule["provenance"]
        found[repository] = None
        if wanted is None:
            continue
        workflow = wanted.get("workflow_by_digest", {}).get(image["digest"])
        if workflow is not None:
            wanted = {**wanted, "workflow": workflow}
        certificates = verify(f"{repository}@{image['digest']}", wanted["repository"])
        matches = [match for certificate in certificates if (match := identity(certificate, wanted))]
        if matches:
            found[repository] = matches[0]
        else:
            problems.append(f"{repository}@{image['digest']} has no verified attestation from {wanted['repository']} "
                            f"({wanted['workflow']}) at a tag")
    return found, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    sub = commands.add_parser("check")
    sub.add_argument("workload")
    sub.add_argument("--measurements", type=Path, help="fill in this measurements.json's provenance fields")
    args = parser.parse_args(argv)
    policy = json.loads((ROOT / "tools" / "policy.json").read_text())
    try:
        if args.measurements:
            measured = json.loads(args.measurements.read_text())
        else:
            measured = render.measurements(args.workload, f"{args.workload}/1970-01-01", "0" * 40)
        found, problems = check(measured["images"], policy)
    except (ProvenanceError, render.RenderError, FileNotFoundError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for image in measured["images"]:
        image["provenance"] = found[image["repository"]]
        state = image["provenance"]
        if state:
            line = f"built by {state['repository']} {state['workflow']} at {state['ref']} ({state['commit']})"
        elif policy["images"][image["repository"]]["provenance"] is None:
            line = "digest pinned; no attestation is checked for this image"
        else:
            line = "no attestation found"
        print(f"{image['repository']}: {line}")
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if args.measurements and not problems:
        args.measurements.write_text(json.dumps(measured, indent=2, ensure_ascii=False) + "\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
