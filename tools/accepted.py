#!/usr/bin/env python3
"""Check accepted-releases.json, or print what it should hold: accepted.py check [--base BASE_ROOT] | hashes TAG

accepted-releases.json, at the root of the repository, lists the releases that are accepted now, per workload,
with the compose hash each release renders for each of its apps. A signature shows that a release was published; this
list shows that it still stands. Removing a release revokes it. The list is signed on the default branch by
accepted-releases.yml, and it is what a gateway reads to decide which CVMs it may forward to.

    sequence                       counts the changes to the file: it goes up by exactly one whenever anything in
                                   it changes and never goes down, so a reader that remembers the highest
                                   sequence it has seen cannot be handed an older list
    workloads.<name>.models        the model ids the workload serves, as in its workload.json
    workloads.<name>.enforce       true once every app of the workload runs an accepted release: a gateway may
                                   then refuse a CVM of these models that does not
    workloads.<name>.releases      [{release: tag, apps: [{kms, app_id, compose_hash}]}], sorted by tag; each
                                   release's apps sorted by (kms, app_id) and distinct. An app is a dstack app,
                                   named by its KMS (tools/kms.json) and its app ID (40 lowercase hex)

Every compose hash must be the one the tagged source renders, so the list cannot accept a hash that no release
has. `check` recomputes them with each tag's own renderer. With --base (a checkout of the base commit) the
sequence rule is checked against that commit's file. `hashes TAG` prints a release's entry for the list.
"""
import argparse
import importlib.util
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import io
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = "accepted-releases/v1"
FILE = "accepted-releases.json"
KEYS = {"schema", "sequence", "workloads"}
WORKLOAD_KEYS = {"models", "enforce", "releases"}
RELEASE_KEYS = {"release", "apps"}
APP_KEYS = {"kms", "app_id", "compose_hash"}


def tag_pattern(workload):
    return re.compile(re.escape(workload) + r"/\d{4}-\d{2}-\d{2}(-[1-9]\d*)?")


def load(root):
    path = Path(root) / FILE
    return json.loads(path.read_text()) if path.exists() else None


def rendered_at(root, tag):
    """[{kms, app_id, compose_hash}] of a release, sorted by (kms, app_id), rendered from the tagged source with that
    tag's own renderer."""
    workload = tag.split("/")[0]
    archive = subprocess.run(["git", "-C", str(root), "archive", tag, "tools", "pre-launch", f"workloads/{workload}"],
                             check=True, capture_output=True).stdout
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(tmp, filter="data")
        spec = importlib.util.spec_from_file_location(f"render_at_{abs(hash(tag))}", Path(tmp) / "tools" / "render.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _, rendered = module.render(workload, tmp)
        return sorted(({"kms": app["kms"], "app_id": app["app_id"], "compose_hash": digest}
                       for app, _, _, digest in rendered), key=lambda app: (app["kms"], app["app_id"]))


def workload_models(root, workload):
    path = Path(root) / "workloads" / workload / "workload.json"
    return json.loads(path.read_text())["models"] if path.exists() else None


def problems(current, base, tags, hashes, models):
    """What is wrong with the list, as sentences.

    `tags` is the set of tags that exist; `hashes(tag)` gives a release's apps as rendered_at does; `models(workload)` gives a
    workload's model ids, or None when there is no such workload.
    """
    if current is None:
        return [f"{FILE} is missing"]
    if set(current) != KEYS:
        return [f"{FILE}: keys must be exactly {sorted(KEYS)}"]
    found = []
    if current["schema"] != SCHEMA:
        found.append(f"schema must be {SCHEMA!r}")
    sequence, workloads = current["sequence"], current["workloads"]
    if type(sequence) is not int or sequence < 1:
        return found + ["sequence must be a whole number of at least 1"]
    if not isinstance(workloads, dict):
        return found + ["workloads must be an object"]
    if list(workloads) != sorted(workloads):
        found.append("workloads must be sorted by name")
    for name, entry in workloads.items():
        if not isinstance(entry, dict) or set(entry) != WORKLOAD_KEYS:
            found.append(f"{name}: keys must be exactly {sorted(WORKLOAD_KEYS)}")
            continue
        declared = models(name)
        if declared is None:
            found.append(f"{name}: there is no workload of that name")
            continue
        if entry["models"] != declared:
            found.append(f"{name}: models must be those of its workload.json, {declared}")
        if type(entry["enforce"]) is not bool:
            found.append(f"{name}: enforce must be true or false")
        releases = entry["releases"]
        if not isinstance(releases, list) or not all(isinstance(r, dict) and set(r) == RELEASE_KEYS for r in releases):
            found.append(f"{name}: each release must have exactly `release` and `apps`")
            continue
        names = [r["release"] for r in releases]
        if names != sorted(set(names)):
            found.append(f"{name}: releases must be sorted by tag and distinct")
        if entry["enforce"] is True and not releases:
            found.append(f"{name}: enforce is on with no accepted release, which would refuse every CVM of it")
        for release in releases:
            tag = release["release"]
            apps = release["apps"]
            if not isinstance(apps, list) or not all(isinstance(a, dict) and set(a) == APP_KEYS for a in apps):
                found.append(f"{name}: each app of {tag} must have exactly {sorted(APP_KEYS)}")
                continue
            keys = [(a["kms"], a["app_id"]) for a in apps]
            if keys != sorted(set(keys)):
                found.append(f"{name}: the apps of {tag} must be sorted by (kms, app_id) and distinct")
            if not isinstance(tag, str) or not tag_pattern(name).fullmatch(tag):
                found.append(f"{name}: {tag!r} is not a {name}/YYYY-MM-DD[-N] tag")
            elif tag not in tags:
                found.append(f"{name}: tag {tag} does not exist; publish the release before accepting it")
            elif apps != hashes(tag):
                found.append(f"{name}: the apps of {tag} are not the ones the tagged source renders: run "
                             f"`python3 tools/accepted.py hashes {tag}`")
    if base is None:
        if sequence != 1:
            found.append("a new list starts at sequence 1")
    elif current == base:
        pass
    elif {key: value for key, value in current.items() if key != "sequence"} == {key: value for key, value in base.items() if key != "sequence"}:
        found.append("sequence changed but nothing else did")
    elif sequence != base.get("sequence", 0) + 1:
        found.append(f"the list changed, so sequence must be {base.get('sequence', 0) + 1}, not {sequence}")
    return found


def existing_tags(root):
    out = subprocess.run(["git", "-C", str(root), "tag", "--list"], check=True, capture_output=True, text=True).stdout
    return set(out.split())


def check(root=ROOT, base_root=None):
    base = load(base_root) if base_root else load(root)
    return problems(load(root), base, existing_tags(root), lambda tag: rendered_at(root, tag), lambda name: workload_models(root, name))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    sub = commands.add_parser("check")
    sub.add_argument("--base", type=Path, help="checkout of the base commit")
    sub = commands.add_parser("hashes")
    sub.add_argument("tag")
    args = parser.parse_args(argv)
    if args.command == "hashes":
        print(json.dumps({"release": args.tag, "apps": rendered_at(ROOT, args.tag)}, indent=2))
        return 0
    found = check(base_root=args.base)
    for problem in found:
        print(problem, file=sys.stderr)
    if not found:
        print("accepted-releases: ok")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
