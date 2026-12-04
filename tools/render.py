#!/usr/bin/env python3
"""Render a workload's Docker Compose and dstack app-compose for each of its CVMs, and their compose hashes.

    render.py hash   <workload>                 one line per CVM: name and compose hash
    render.py render <workload> [--out DIR]     docker-compose.<cvm>.yaml and app-compose.<cvm>.json per CVM
    render.py check  <workload>                 the static policy checks; exits 1 on a problem
    render.py measurements <workload> --release TAG --commit SHA [--out FILE]
    render.py notes  <measurements.json>   release notes in Markdown

A workload is workloads/<workload>/: docker-compose.template.yaml and workload.json. The template holds what is the
same on every CVM; the placeholders are
    @CVM@                    the CVM's short name, as in workload.json's cvms[].cvm
    @CVM_UUID@               its VM UUID
    @DOMAIN@                 the sole domain of a single-origin CVM
    @LOKI_SOURCE_ID@         its public 32-hex Loki collector username
    @CONFIG_SHA256(NAME)@    SHA-256 of the rendered `configs: NAME: content`, as Docker Compose reads it

app-compose.<cvm>.json is, byte for byte, what Phala Cloud hashes for the same fields on the workload's dstack OS
image. Its SHA-256 is the compose hash dstack measures into RTMR3. Phala Cloud writes an older form for OS images
below 0.6.0 (see cloud_app_compose); the OS version comes from workload.json's os_image.name.

The output never holds a credential: secrets stay `${NAME}` references that the CVM fills from its sealed env.
Standard library only, so anyone can run it from a checkout.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MEASUREMENTS_SCHEMA = "workload-measurements/v1"

# What Phala Cloud's AppComposeV2 holds when a field is not given. test_render.py checks the dump these produce
# against Phala Cloud's own test vectors.
CLOUD_DEFAULTS = {
    "allowed_envs": [],
    "bash_script": None,
    "default_gateway_domain": None,
    "docker_compose_file": None,
    "event_log_version": None,
    "features": ["kms", "tproxy-net"],
    "gateway_enabled": True,
    "init_script": [],
    "key_provider": None,
    "key_provider_id": None,
    "kms_enabled": True,
    "local_key_provider_enabled": False,
    "manifest_version": "3",
    "no_instance_id": False,
    "port_policy": None,
    "pre_launch_script": None,
    "public_logs": True,
    "public_sysinfo": True,
    "public_tcbinfo": True,
    "requirements": None,
    "runner": "docker-compose",
    "salt": None,
    "secure_time": False,
    "snapshotter": None,
    "storage_discard": None,
    "storage_fs": "zfs",
    "swap_size": None,
    "tproxy_enabled": True,
    "verity_volumes": None,
}
CLOUD_OMITTED_IF_EMPTY = ("default_gateway_domain", "key_provider_id", "pre_launch_script", "salt")
CLOUD_OMITTED_IF_NONE = ("event_log_version", "key_provider", "port_policy", "requirements", "snapshotter",
                         "storage_discard", "swap_size", "verity_volumes")

PLACEHOLDER = re.compile(r"@(CVM|CVM_UUID|DOMAIN|LOKI_SOURCE_ID|CONFIG_SHA256)(?:\(([A-Za-z0-9_.-]+)\))?@")
ANCHOR = re.compile(r"&([A-Za-z0-9_-]+)\s+(\S+)\s*$")
IMAGE = re.compile(r"^\s*image:\s*(\S+)\s*$")
IMAGE_REFERENCE = re.compile(r"^(?P<repository>[^@:]+(?::\d+/[^@:]+)?)(?::(?P<tag>[^@]+))?@(?P<digest>sha256:[0-9a-f]{64})$")
REVISION = re.compile(r"^\s*revision:\s*(?:&[A-Za-z0-9_-]+\s+)?\"?([^\"\s]+)\"?\s*$")
ENV_REFERENCE = re.compile(r"\$\{([A-Z][A-Z0-9_]*)")


class RenderError(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def deterministic_json(value):
    """The bytes dstack's get_compose_hash hashes: sorted keys, compact, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def before_0_6(os_image_name):
    """Whether `dstack-0.5.15`, `dstack-nvidia-0.5.4` and the like name an OS image below 0.6.0."""
    match = re.search(r"-(\d+)\.(\d+)\.(\d+)", os_image_name)
    if not match:
        raise RenderError(f"os_image.name {os_image_name!r} holds no x.y.z version")
    return tuple(int(part) for part in match.groups()) < (0, 6, 0)


def cloud_app_compose(fields, legacy=False):
    """Phala Cloud's AppComposeV2.dump_string: the bytes it hashes.

    `legacy` is the form for an OS image below 0.6.0: the integer manifest_version 2 and no empty init_script.
    Phala Cloud's public test vectors cover only the current form. The legacy one reproduced the compose hash
    of a running dstack-0.5.15 CVM when it was written (2026-12-03), from that CVM's own app-compose.
    """
    unknown = set(fields) - set(CLOUD_DEFAULTS) - {"name"}
    if unknown or "name" not in fields:
        raise RenderError(f"not an app compose: unknown fields {sorted(unknown)}, or no name")
    dump = dict(CLOUD_DEFAULTS, **fields)
    if dump["runner"] == "bash":
        del dump["docker_compose_file"]
    elif dump["runner"] == "docker-compose":
        del dump["bash_script"]
    for name in CLOUD_OMITTED_IF_EMPTY:
        if not dump[name]:
            del dump[name]
    for name in CLOUD_OMITTED_IF_NONE:
        if dump[name] is None:
            del dump[name]
    scripts = dump["init_script"]
    dump["init_script"] = [scripts] if scripts and isinstance(scripts, str) else list(scripts or [])
    dump["manifest_version"] = 2 if legacy else "3"
    if legacy and not dump["init_script"]:
        del dump["init_script"]
    return deterministic_json(dump)


def compose_hash(app_compose_bytes):
    """Recompute from an app-compose.json. Its bytes are already Cloud's dump, so this also equals `sha256sum`."""
    fields = json.loads(app_compose_bytes)
    return sha256(cloud_app_compose(fields, legacy=fields.get("manifest_version") == 2))


def config_content(compose, name):
    """`configs: NAME: content: |` as Docker Compose reads the literal block: the lines, one trailing newline."""
    lines = compose.split("\n")
    try:
        start = lines.index("configs:")
        entry = lines.index(f"  {name}:", start)
    except ValueError:
        raise RenderError(f"no config {name!r} under a top-level `configs:`") from None
    if entry + 1 >= len(lines) or lines[entry + 1] != "    content: |":
        raise RenderError(f"config {name!r} must start with `content: |`")
    body = []
    for line in lines[entry + 2:]:
        if line.startswith("      "):
            body.append(line[6:])
        elif not line.strip():
            body.append("")
        else:
            break
    while body and not body[-1]:
        body.pop()
    if not body:
        raise RenderError(f"config {name!r} is empty")
    return "\n".join(body) + "\n"


def render_compose(template, cvm):
    """The CVM's Docker Compose text. Fails on a placeholder it does not know or cannot fill."""
    def plain(match):
        kind, argument = match.groups()
        if kind == "CONFIG_SHA256":
            return match.group(0)
        if argument:
            raise RenderError(f"{match.group(0)} takes no argument")
        if kind == "DOMAIN":
            domains = cvm.get("domains", [])
            if not isinstance(domains, list) or len(domains) != 1 or not isinstance(domains[0], str):
                raise RenderError("@DOMAIN@ needs exactly one CVM domain")
            domain = domains[0]
            label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
            if len(domain) > 253 or not re.fullmatch(rf"(?:{label}\.)+{label}", domain):
                raise RenderError("@DOMAIN@ needs a lowercase DNS name")
            return domain
        if kind == "LOKI_SOURCE_ID":
            source = cvm.get("loki_source_id")
            if not isinstance(source, str) or not re.fullmatch(r"[0-9a-f]{32}", source):
                raise RenderError("@LOKI_SOURCE_ID@ needs a 32-hex cvms[].loki_source_id")
            return source
        return cvm["cvm"] if kind == "CVM" else cvm["vm_uuid"]

    compose = PLACEHOLDER.sub(plain, template)

    def derived(match):
        if not match.group(2):
            raise RenderError("@CONFIG_SHA256(NAME)@ needs the config's name")
        return sha256(config_content(compose, match.group(2)))

    compose = PLACEHOLDER.sub(derived, compose)
    left = sorted({line.strip() for line in compose.split("\n") if re.search(r"@[A-Z][A-Z0-9_]*(\([^)]*\))?@", line)})
    if left:
        raise RenderError(f"unknown placeholder in: {left[:3]}")
    return compose


def load_workload(name, root=ROOT):
    directory = Path(root) / "workloads" / name
    try:
        workload = json.loads((directory / "workload.json").read_bytes())
        template = (directory / "docker-compose.template.yaml").read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise RenderError(f"{error.filename}: not found") from None
    if workload.get("workload") != name:
        raise RenderError(f"workload.json names {workload.get('workload')!r}, the directory is {name!r}")
    cvms = [cvm["cvm"] for cvm in workload["cvms"]]
    if len(set(cvms)) != len(cvms) or not cvms:
        raise RenderError("cvms[].cvm must be present and distinct")
    script = workload.get("pre_launch_script")
    text = None
    if script:
        text = (Path(root) / script["file"]).read_text(encoding="utf-8")
        if sha256(text) != script["sha256"]:
            raise RenderError(f"{script['file']} is not the script workload.json pins ({script['sha256'][:12]}…)")
    return workload, template, text


def app_compose_fields(workload, cvm, compose, pre_launch_script):
    fields = dict(workload["app_compose"])
    for reserved in ("name", "docker_compose_file", "pre_launch_script", "allowed_envs"):
        if reserved in fields:
            raise RenderError(f"app_compose.{reserved} is set per CVM or by the renderer, not in app_compose")
    fields.update(name=cvm["name"], allowed_envs=list(cvm["allowed_envs"]), docker_compose_file=compose,
                  pre_launch_script=pre_launch_script)
    return fields


def render(name, root=ROOT):
    """[(cvm, compose text, app-compose bytes, compose hash)] for every CVM of the workload."""
    workload, template, pre_launch_script = load_workload(name, root)
    out = []
    for cvm in workload["cvms"]:
        compose = render_compose(template, cvm)
        app_compose = cloud_app_compose(app_compose_fields(workload, cvm, compose, pre_launch_script),
                                        legacy=before_0_6(workload["os_image"]["name"]))
        out.append((cvm, compose, app_compose, sha256(app_compose)))
    return workload, out


def images(compose):
    """{service image value: resolved reference} for every `image:` line; aliases resolved from their anchors."""
    anchors = {}
    for line in compose.split("\n"):
        match = ANCHOR.search(line)
        if match and not line.lstrip().startswith("#"):
            anchors[match.group(1)] = match.group(2).strip("\"'")
    found = []
    for line in compose.split("\n"):
        match = IMAGE.match(line)
        if not match:
            continue
        value = match.group(1).strip("\"'")
        if value.startswith("*"):
            if value[1:] not in anchors:
                raise RenderError(f"image alias {value} has no anchor")
            value = anchors[value[1:]]
        if value not in found:
            found.append(value)
    return found


def normalized_repository(repository):
    """Docker Hub's short names in full, so one allowlist entry covers `haproxy` and `docker.io/library/haproxy`."""
    first = repository.split("/", 1)[0]
    if "." in first or ":" in first or first == "localhost":
        return repository
    return "docker.io/" + (repository if "/" in repository else "library/" + repository)


def revisions(compose):
    return [match.group(1) for line in compose.split("\n") if (match := REVISION.match(line))]


def problems(workload, rendered, policy):
    """What the static policy refuses, as sentences. Empty when the workload passes."""
    found = []
    allowed_repositories = set(policy["images"])
    for key, want in policy["required_app_compose"].items():
        if workload["app_compose"].get(key, CLOUD_DEFAULTS.get(key)) != want:
            found.append(f"app_compose.{key} must be {json.dumps(want)}")
    if not workload.get("pre_launch_script"):
        found.append("pre_launch_script is not pinned")
    for cvm, compose, _, _ in rendered:
        label = cvm["cvm"]
        references = images(compose)
        if not references:
            found.append(f"{label}: no image found")
        for reference in references:
            match = IMAGE_REFERENCE.match(reference)
            if not match:
                found.append(f"{label}: image {reference} is not pinned by sha256 digest")
            elif normalized_repository(match["repository"]) not in allowed_repositories:
                found.append(f"{label}: image repository {normalized_repository(match['repository'])} is not allowed")
        pins = revisions(compose)
        if not pins:
            found.append(f"{label}: no model revision is pinned")
        for revision in pins:
            if not re.fullmatch(r"[0-9a-f]{40}", revision):
                found.append(f"{label}: model revision {revision!r} is not a 40-hex commit")
        referenced = set(ENV_REFERENCE.findall(compose))
        allowed = cvm["allowed_envs"]
        # The order is part of the measured document: it is the order of the CVM's sealed environment, which an
        # update that keeps that environment cannot change.
        if len(allowed) != len(set(allowed)):
            found.append(f"{label}: allowed_envs must be distinct")
        for env in allowed:
            if env in policy["forbidden_envs"]:
                found.append(f"{label}: allowed_envs must not hold {env}")
            elif env not in referenced:
                found.append(f"{label}: allowed_envs holds {env}, which the compose never reads")
        for domain in cvm["domains"]:
            if domain not in compose:
                found.append(f"{label}: domain {domain} does not appear in its compose")
    return found


def measurements(name, release, commit, root=ROOT):
    workload, rendered = render(name, root)
    first = rendered[0][1]
    for cvm, compose, _, _ in rendered[1:]:
        if images(compose) != images(first) or revisions(compose) != revisions(first):
            raise RenderError(f"{cvm['cvm']} does not use the images and model revisions of {rendered[0][0]['cvm']}")
    listed = []
    for reference in images(first):
        match = IMAGE_REFERENCE.match(reference)
        if not match:
            raise RenderError(f"image {reference} is not pinned by sha256 digest")
        listed.append({"repository": normalized_repository(match["repository"]), "tag": match["tag"],
                       "digest": match["digest"], "provenance": None})
    return {
        "schema": MEASUREMENTS_SCHEMA,
        "workload": workload["workload"],
        "release": release,
        "source_commit": commit,
        "models": workload["models"],
        "os": workload["os_image"],
        "kms": {"key_provider": workload["app_compose"].get("key_provider"),
                "key_provider_id": workload["app_compose"].get("key_provider_id")},
        "pre_launch_script_sha256": (workload.get("pre_launch_script") or {}).get("sha256"),
        "images": listed,
        "model_revisions": revisions(first),
        "cvms": [{"cvm": cvm["cvm"], "name": cvm["name"], "app_id": cvm["app_id"], "domains": cvm["domains"],
                  "allowed_envs": cvm["allowed_envs"], "compose_hash": digest}
                 for cvm, _, _, digest in rendered],
    }


def release_notes(measured):
    lines = [f"Workload `{measured['workload']}` at commit `{measured['source_commit']}`, serving "
             + ", ".join(f"`{model}`" for model in measured["models"]) + ".", ""]
    lines += ["| CVM | Domain | Compose hash |", "| --- | --- | --- |"]
    lines += [f"| {cvm['cvm']} | {', '.join(cvm['domains'])} | `{cvm['compose_hash']}` |" for cvm in measured["cvms"]]
    lines += ["", f"OS image: {measured['os']['name']} (`{measured['os']['os_image_hash']}`)", "",
              "| Image | Tag | Digest | Built by |", "| --- | --- | --- | --- |"]
    for image in measured["images"]:
        built = image.get("provenance")
        source = f"{built['repository']} at `{built['ref']}`, attested" if built else "digest pinned only"
        lines.append(f"| {image['repository']} | {image['tag']} | `{image['digest']}` | {source} |")
    lines += ["", "Model revisions: " + ", ".join(f"`{revision}`" for revision in measured["model_revisions"]), "",
              "Each `app-compose.<cvm>.json` asset is the exact document dstack hashes: its SHA-256 is the compose hash "
              "above. `python3 tools/render.py hash " + measured["workload"] + "` at this tag gives the same values."]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    notes = commands.add_parser("notes")
    notes.add_argument("measurements", type=Path)
    for command in ("hash", "render", "check", "measurements"):
        sub = commands.add_parser(command)
        sub.add_argument("workload")
        if command == "render":
            sub.add_argument("--out", type=Path, default=Path("rendered"))
        if command == "measurements":
            sub.add_argument("--release", required=True)
            sub.add_argument("--commit", required=True)
            sub.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "notes":
            sys.stdout.write(release_notes(json.loads(args.measurements.read_text())))
            return 0
        if args.command == "measurements":
            if not re.fullmatch(re.escape(args.workload) + r"/\d{4}-\d{2}-\d{2}(-[1-9]\d*)?", args.release):
                raise RenderError(f"--release must be {args.workload}/YYYY-MM-DD[-N]")
            if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
                raise RenderError("--commit must be a 40-hex commit")
            text = json.dumps(measurements(args.workload, args.release, args.commit), indent=2, ensure_ascii=False) + "\n"
            if args.out:
                args.out.write_bytes(text.encode("utf-8"))
            else:
                sys.stdout.write(text)
            return 0
        workload, rendered = render(args.workload)
        if args.command == "hash":
            for cvm, _, _, digest in rendered:
                print(f"{cvm['cvm']}\t{digest}")
        elif args.command == "render":
            out = args.out / args.workload
            out.mkdir(parents=True, exist_ok=True)
            for cvm, compose, app_compose, digest in rendered:
                (out / f"docker-compose.{cvm['cvm']}.yaml").write_bytes(compose.encode("utf-8"))
                (out / f"app-compose.{cvm['cvm']}.json").write_bytes(app_compose)
                print(f"{cvm['cvm']}\t{digest}")
        else:
            policy = json.loads((ROOT / "tools" / "policy.json").read_text())
            found = problems(workload, rendered, policy)
            for problem in found:
                print(problem, file=sys.stderr)
            if found:
                return 1
            print(f"{args.workload}: {len(rendered)} CVMs pass")
    except RenderError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
