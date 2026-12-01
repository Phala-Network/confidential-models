#!/usr/bin/env python3
"""Check every workload's accepted-releases.json: accepted.py check [--base BASE_ROOT]

accepted-releases.json lists the releases of a workload that are accepted now. A signature shows that a release
was published; this list shows that it still stands. Removing a tag revokes that release, adding an older tag
back is a rollback, and both are ordinary reviewed changes.

`version` counts the changes to the list. It goes up by exactly one whenever the list changes and never goes
down, so a verifier that remembers the highest version it has seen cannot be handed an older list.

With --base (a checkout of the base commit) the version rule is checked against that commit's file.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "accepted-releases/v1"
KEYS = {"schema", "workload", "version", "releases"}


def tag_pattern(workload):
    return re.compile(re.escape(workload) + r"/\d{4}-\d{2}-\d{2}(-[1-9]\d*)?")


def load(root, workload):
    path = Path(root) / "workloads" / workload / "accepted-releases.json"
    return json.loads(path.read_text()) if path.exists() else None


def problems(workload, current, base, tags):
    """What is wrong with one workload's list, as sentences. `tags` is the set of tags that exist."""
    if current is None:
        return [f"{workload}: accepted-releases.json is missing"]
    found = []
    if set(current) != KEYS:
        return [f"{workload}: keys must be exactly {sorted(KEYS)}"]
    if current["schema"] != SCHEMA:
        found.append(f"{workload}: schema must be {SCHEMA!r}")
    if current["workload"] != workload:
        found.append(f"{workload}: workload must be {workload!r}")
    version, releases = current["version"], current["releases"]
    if type(version) is not int or version < 1:
        found.append(f"{workload}: version must be a whole number of at least 1")
        return found
    if not isinstance(releases, list) or not all(isinstance(tag, str) for tag in releases):
        found.append(f"{workload}: releases must be a list of tags")
        return found
    if releases != sorted(set(releases)):
        found.append(f"{workload}: releases must be sorted and distinct")
    for tag in releases:
        if not tag_pattern(workload).fullmatch(tag):
            found.append(f"{workload}: {tag!r} is not a {workload}/YYYY-MM-DD[-N] tag")
        elif tag not in tags:
            found.append(f"{workload}: tag {tag} does not exist; publish the release before accepting it")
    if base is None:
        if version != 1:
            found.append(f"{workload}: a new list starts at version 1")
    elif current == base:
        pass
    elif current["releases"] == base.get("releases"):
        found.append(f"{workload}: version changed but the releases did not")
    elif version != base.get("version", 0) + 1:
        found.append(f"{workload}: the list changed, so version must be {base.get('version', 0) + 1}, not {version}")
    return found


def existing_tags(root):
    out = subprocess.run(["git", "-C", str(root), "tag", "--list"], check=True, capture_output=True, text=True).stdout
    return set(out.split())


def check(root=ROOT, base_root=None, tags=None):
    tags = existing_tags(root) if tags is None else tags
    found = []
    for workload in sorted(path.parent.name for path in (Path(root) / "workloads").glob("*/workload.json")):
        base = load(base_root, workload) if base_root else load(root, workload)
        found += problems(workload, load(root, workload), base, tags)
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    sub = commands.add_parser("check")
    sub.add_argument("--base", type=Path, help="checkout of the base commit")
    args = parser.parse_args(argv)
    found = check(base_root=args.base)
    for problem in found:
        print(problem, file=sys.stderr)
    if not found:
        print("accepted-releases: ok")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
