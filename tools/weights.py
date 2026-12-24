#!/usr/bin/env python3
"""Weight manifests: build them from Hugging Face, and check the ones a workload declares.

    weights.py manifest <repository> <revision> <path> [<path> ...]   print the manifest of those files
    weights.py check <workload>                                        rebuild each declared manifest; exit 1 on a difference

A manifest is `sha256sum` output: one line per file, `<64 hex>  <path>`, sorted by path. Hugging Face states the
SHA-256 of a file it stores in LFS (`lfs.oid`); a smaller file is downloaded at the revision and hashed here. Only the
listed paths are read, so a model of hundreds of gigabytes is checked in seconds.

Standard library only, so anyone can run it from a checkout.
"""
import argparse
import hashlib
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render  # noqa: E402

HUB = "https://huggingface.co"
AGENT = {"User-Agent": "confidential-models/weights"}


class _HubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # A renamed Hub repository redirects paths-info. urllib refuses POST on 307/308.
        if req.get_method() == "POST" and code in (307, 308):
            revision = req.full_url.rsplit("/", 1)[-1]
            if re.fullmatch(rf"{re.escape(HUB)}/api/models/{render.HF_REPOSITORY.pattern}/paths-info/{re.escape(revision)}", newurl):
                return urllib.request.Request(newurl, data=req.data, headers=req.headers)
            raise render.RenderError("unexpected Hugging Face paths-info redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_HubRedirect)


def get(url, data=None, timeout=120):
    request = urllib.request.Request(url, data=data, headers=dict(AGENT, **({"Content-Type": "application/json"} if data else {})))
    with _opener.open(request, timeout=timeout) as response:
        return response.read()


def file_digests(repository, revision, paths, fetch=get):
    """{path: SHA-256} of the files at the revision, as Hugging Face holds them."""
    quoted = urllib.parse.quote(repository, safe="/")
    info = json.loads(fetch(f"{HUB}/api/models/{quoted}/paths-info/{revision}",
                            data=json.dumps({"paths": list(paths), "expand": False}).encode()))
    found = {entry["path"]: entry for entry in info if entry.get("type") == "file"}
    missing = sorted(set(paths) - set(found))
    if missing:
        raise render.RenderError(f"{repository}@{revision} has no file {missing[0]}")
    out = {}
    for path in paths:
        lfs = found[path].get("lfs")
        if lfs:
            out[path] = lfs["oid"]
        else:
            out[path] = hashlib.sha256(fetch(f"{HUB}/{quoted}/resolve/{revision}/{urllib.parse.quote(path)}")).hexdigest()
    return out


def manifest(repository, revision, paths, fetch=get):
    """The manifest text of those files: `sha256sum` lines sorted by path."""
    if len(set(paths)) != len(paths):
        raise render.RenderError("a path is listed twice")
    digests = file_digests(repository, revision, sorted(paths), fetch)
    text = "".join(f"{digests[path]}  {path}\n" for path in sorted(paths))
    render.manifest_paths(text, "the new manifest")  # the same rules the renderer and the CVM apply
    return text


def check(name, root=render.ROOT, fetch=get):
    """Problems of each manifest the workload declares: a line Hugging Face does not confirm at that revision."""
    workload, _, _ = render.load_workload(name, root)
    problems = []
    for set_name, item in render.load_weights(workload, root).items():
        rebuilt = manifest(item["repository"], item["revision"], item["paths"], fetch)
        if rebuilt != item["text"]:
            ours = dict(line.split("  ", 1)[::-1] for line in item["text"].splitlines())
            theirs = dict(line.split("  ", 1)[::-1] for line in rebuilt.splitlines())
            for path in item["paths"]:
                if ours[path] != theirs[path]:
                    problems.append(f"{name}: weights {set_name}: {path} is {ours[path][:12]}… in {item['manifest']}, "
                                    f"{theirs[path][:12]}… at {item['repository']}@{item['revision'][:12]}")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("manifest")
    build.add_argument("repository")
    build.add_argument("revision")
    build.add_argument("paths", nargs="+")
    checking = commands.add_parser("check")
    checking.add_argument("workload")
    args = parser.parse_args(argv)
    try:
        if args.command == "manifest":
            if not render.HF_REPOSITORY.fullmatch(args.repository) or len(args.revision) != 40:
                raise render.RenderError("give a Hugging Face owner/name and a 40-hex commit")
            sys.stdout.write(manifest(args.repository, args.revision, args.paths))
            return 0
        found = check(args.workload)
        for problem in found:
            print(problem, file=sys.stderr)
        if found:
            return 1
        print(f"{args.workload}: every declared manifest matches Hugging Face")
    except (render.RenderError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
