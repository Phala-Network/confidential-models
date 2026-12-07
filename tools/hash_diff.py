#!/usr/bin/env python3
"""Markdown table of every app's compose hash in two checkouts: hash_diff.py BASE_ROOT HEAD_ROOT"""
import importlib.util
import sys
from pathlib import Path


def hashes(root):
    """{(workload, app ID): compose hash} using that checkout's own renderer, or {} when it has none or it fails."""
    path = Path(root) / "tools" / "render.py"
    if not path.exists():
        return {}
    spec = importlib.util.spec_from_file_location(f"render_{abs(hash(str(root)))}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    found = {}
    for workload in sorted(p.parent.name for p in (Path(root) / "workloads").glob("*/workload.json")):
        try:
            _, rendered = module.render(workload, root)
        except Exception as error:  # a broken base must not hide what the head renders
            found[(workload, "(render failed)")] = str(error)
            continue
        for app, _, _, digest in rendered:
            found[(workload, app["app_id"])] = digest
    return found


def main(argv):
    base, head = hashes(argv[1]), hashes(argv[2])
    rows = ["| Workload | App | Base | Head | |", "| --- | --- | --- | --- | --- |"]
    changed = 0
    for key in sorted(set(base) | set(head)):
        before, after = base.get(key), head.get(key)
        mark = "" if before == after else "added" if before is None else "removed" if after is None else "**changed**"
        changed += bool(mark)
        rows.append(f"| {key[0]} | {key[1]} | `{before or '—'}` | `{after or '—'}` | {mark} |")
    print(f"### Compose hashes: {changed} of {len(rows) - 2} differ from the base\n")
    print("\n".join(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
