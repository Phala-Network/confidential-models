#!/usr/bin/env python3
"""Render a workload's Docker Compose and dstack app-compose for each of its apps, and their compose hashes.

    render.py hash   <workload>                 one line per app: app ID and compose hash
    render.py render <workload> [--out DIR]     docker-compose.<app_id>.yaml and app-compose.<app_id>.json per app
    render.py check  <workload>                 the static policy checks; exits 1 on a problem
    render.py measurements <workload> --release TAG --commit SHA [--out FILE]
    render.py notes  <measurements.json>   release notes in Markdown

A workload is workloads/<workload>/: docker-compose.template.yaml and workload.json (schema workload/v1). Its
`apps` are dstack apps, each named by its KMS (one of tools/kms.json) and its app ID; each has its own compose hash.
The workload's `app_compose` holds the app-compose fields every app shares; an app's own `app_compose` replaces
single fields of it (a shallow merge). An app on an on-chain KMS gets that KMS in its app-compose (`key_provider`,
`key_provider_id`) and no pre-launch script; its app contract allows a compose hash only after the KMS's `app_owner`
adds it. An app on the Phala KMS gets the workload's pinned pre-launch script, if any. The template holds what is
the same for every app; the placeholders are
    @DOMAIN@                 the app's domain (an app with this placeholder has exactly one in `domains`)
    @DOMAIN(LABEL)@          the app's domain whose first DNS label is LABEL, which must match exactly once
    @REGION@                 the app's CVM region, independent of its gateway
    @DS_SWITCH(NAME)@        a DeepSeek optimization, enabled unless the app disables it
    @DS_PREFILL_CEILING@     prefill capture limit in tokens for the selected DeepSeek profile
    @DS_REPLAY_FLAG@         explicit decoder SWA bounded replay setting for that profile
    @DS_PREFILL_TIMING@      graph timing for the isolated usw17 b diagnostic only
    @DS_OPT_IN(GROUP)@       opt-in settings for max and single-group canaries
    @GATEWAY_DOMAIN@         the base domain of the dstack gateway its node serves the app through
    @HICACHE_RATIO@          the app's host cache size as a multiple of its GPU cache (hicache_ratio, 2.0 if unset)
    @LOKI_SOURCE_ID@, @LOKI_CVM_NAME@   the app's dedicated Loki source ID and log label
    @CONFIG_SHA256(NAME)@    SHA-256 of the rendered `configs: NAME: content`, as Docker Compose reads it
    @WEIGHTS(NAME)@          /hub/models--<owner>--<name>/snapshots/<revision>: weight set NAME's Hugging Face cache
                             snapshot, with the cache mounted at /hub
    @WEIGHTS_REPOSITORY(NAME)@, @WEIGHTS_REVISION(NAME)@   the set's Hugging Face repository and commit
and, each alone on a line inside a config's `content: |`, expanded to the file with the line's indentation:
    @WEIGHTS_MANIFEST(NAME)@ the set's manifest
    @WEIGHTS_SCRIPT(NAME)@   the script named in WEIGHTS_SCRIPTS ($ as $$)

A workload may declare `weights`: per set, a Hugging Face repository, a commit and a manifest (`sha256sum` lines of
the files the engine loads). The files live in a Hugging Face cache on the persistent disk (WEIGHTS_HOST), so an
engine reads them as it reads any cache. Its template then pins weights only through these placeholders: a prepare
service `prepare-weights-NAME` assembles the snapshot, and every service that loads it verifies its files before its
engine (see weights_problems()).

app-compose.<app_id>.json is, byte for byte, what Phala Cloud hashes for the same fields on the workload's dstack OS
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
WORKLOAD_SCHEMA = "workload/v1"
KMS = json.loads((ROOT / "tools" / "kms.json").read_text())["kms"]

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

PLACEHOLDER = re.compile(r"@(DOMAIN|REGION|DS_SWITCH|DS_OPT_IN|DS_PREFILL_CEILING|DS_REPLAY_FLAG|DS_PREFILL_TIMING|"
                         r"GATEWAY_DOMAIN|HICACHE_RATIO|LOKI_SOURCE_ID|LOKI_CVM_NAME|CONFIG_SHA256|"
                         r"WEIGHTS|WEIGHTS_REPOSITORY|WEIGHTS_REVISION)(?:\(([A-Za-z0-9_.-]+)\))?@")
BLOCK = re.compile(r"^(?P<indent> +)@(?P<kind>WEIGHTS_MANIFEST|WEIGHTS_SCRIPT)\((?P<name>[A-Za-z0-9_.-]+)\)@[ ]*$")
ANCHOR = re.compile(r"&([A-Za-z0-9_-]+)\s+(\S+)\s*$")
IMAGE = re.compile(r"^\s*image:\s*(\S+)\s*$")
IMAGE_REFERENCE = re.compile(r"^(?P<repository>[^@:]+(?::\d+/[^@:]+)?)(?::(?P<tag>[^@]+))?@(?P<digest>sha256:[0-9a-f]{64})$")
REVISION = re.compile(r"^\s*revision:\s*(?:&[A-Za-z0-9_-]+\s+)?\"?([^\"\s]+)\"?\s*$")
ENV_REFERENCE = re.compile(r"\$\{([A-Z][A-Z0-9_]*)")
APP_ID = re.compile(r"[0-9a-f]{40}")
WORKLOAD_KEYS = {"schema", "workload", "models", "os_image", "app_compose", "apps"}
WORKLOAD_OPTIONAL_KEYS = {"pre_launch_script", "weights", "served_models", "ds_fast_profile"}
WEIGHTS_KEYS = {"repository", "revision", "manifest"}
WEIGHTS_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
HF_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
MANIFEST_LINE = re.compile(r"([0-9a-f]{64})  (\S+)")
WEIGHTS_HOST = "/var/volatile/dstack/persistent/.cache/huggingface/hub"
PERSISTENT_MOUNT = re.compile(r"(/var/volatile/dstack/persistent[^\s:\"',\]]*):(/[^\s:\"',\]]*)(:ro)?")
WEIGHTS_SCRIPTS = {"check": "check-weights.sh", "prepare": "prepare-weights.sh",
                   "import-shared-blobs": "import-shared-blobs.sh"}
APP_KEYS = {"app_id", "kms", "domains"}
APP_OPTIONAL_KEYS = {"gateway_domain", "region", "disabled_optimizations", "app_compose", "loki", "hicache_ratio"}
DS_TIMING_APP = "d5ed1b4ea77ffd014bdb67dd3df473c77bfb4a32"  # usw17 b, routes 454 and 455 inactive
DS_MAX_PROFILES = {"max", "max-replay"}
DS_MAX_APPS = {DS_TIMING_APP, "b8a4e3ed9324782a1327184c47049609ba4a6cd6"}  # b and usw16
DS_CANARY_GROUPS = ("transfers", "decode", "prefill")
DS_B_ONLY = {"timing-max", *DS_CANARY_GROUPS}
# One capture ceiling and replay setting for all apps selected by a release.
DS_PROFILES = {
    "normal-8k": (8192, False),
    "fast-32k": (32768, False),
    "timing-max": (32768, False),
    "max": (32768, False),
    "max-replay": (32768, True),
    **{name: (32768, False) for name in DS_CANARY_GROUPS},
}
# Each pair gives the enabled and recovery values for the measured template.
DS_SWITCHES = {
    "prefill_graph": ("breakable", "disabled"),
    "dual_graph": ("1", "0"),
    "lora_v2": ("triton_v2", "triton"),
    "mhc_mix": ("1", "0"),
    "fp8_small_m_w8a16": ("1", "0"),
    "early_pdl": ("1", "0"),
    "async_readback": ("1", "0"),
    "skip_prefilled_inputs": ("1", "0"),
    "engram_cache": ("auto", "always"),
    "engram_native_staging": ("1", "0"),
    "parallel_prefault": ("4", "1"),
}
LOKI_FIELDS = {
    "source_id": re.compile(r"[0-9a-f]{32}"),
    "cvm_name": re.compile(r"[a-z0-9][a-z0-9-]{0,62}"),
}
# app-compose fields the renderer sets: never written in workload.json.
RENDERER_FIELDS = ("docker_compose_file", "pre_launch_script", "key_provider", "key_provider_id")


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


def config_names(compose):
    """The names under a top-level `configs:`."""
    lines = compose.split("\n")
    if "configs:" not in lines:
        return []
    names = []
    for line in lines[lines.index("configs:") + 1:]:
        if line and not line.startswith(" "):
            break
        found = re.fullmatch(r"  ([A-Za-z0-9_.-]+):", line)
        if found:
            names.append(found.group(1))
    return names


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


def label(app):
    """How messages name an app: its KMS and app ID."""
    return f"{app['kms']}:{app['app_id']}"


def manifest_paths(text, where):
    """The paths of a weights manifest, after refusing one tools/check-weights.sh would refuse: each line 64 lowercase
    hex, two spaces and a relative path without whitespace or . or .. components; paths distinct and sorted."""
    if not text or not text.endswith("\n"):
        raise RenderError(f"{where}: a manifest is non-empty and ends with a newline")
    paths = []
    for line in text[:-1].split("\n"):
        match = MANIFEST_LINE.fullmatch(line)
        if not match:
            raise RenderError(f"{where}: {line[:80]!r} is not `<64 hex>  <path>`")
        path = match.group(2)
        if path.startswith("/") or any(part in (".", "..", "") for part in path.split("/")):
            raise RenderError(f"{where}: {path!r} is not a plain relative path")
        paths.append(path)
    if paths != sorted(set(paths)):
        raise RenderError(f"{where}: paths must be distinct and sorted")
    return paths


def snapshot_path(item):
    """Where a weight set's snapshot is in a container that mounts WEIGHTS_HOST at /hub."""
    return f"/hub/models--{item['repository'].replace('/', '--')}/snapshots/{item['revision']}"


def expand_blocks(template, weights, root=ROOT):
    """The template with each line holding only @WEIGHTS_MANIFEST(NAME)@ or @WEIGHTS_SCRIPT(KIND)@ replaced by that
    file, indented like the line. A script's `$` is written `$$`, which Docker Compose reads back as `$`."""
    out = []
    for line in template.split("\n"):
        match = BLOCK.match(line)
        if not match:
            out.append(line)
            continue
        kind, name = match["kind"], match["name"]
        if kind == "WEIGHTS_MANIFEST":
            if name not in weights:
                raise RenderError(f"@WEIGHTS_MANIFEST({name})@: no weight set {name!r} in workload.json")
            text = weights[name]["text"]
        else:
            if name not in WEIGHTS_SCRIPTS:
                raise RenderError(f"@WEIGHTS_SCRIPT({name})@: one of {sorted(WEIGHTS_SCRIPTS)}")
            text = (Path(root) / "tools" / WEIGHTS_SCRIPTS[name]).read_text().replace("$", "$$")
        out += [(match["indent"] + body) if body else "" for body in text.rstrip("\n").split("\n")]
    return "\n".join(out)


def render_compose(template, app, weights=None, root=ROOT, *, ds_fast_profile=None):
    """The app's Docker Compose text. Fails on a placeholder it does not know or cannot fill. `weights` is
    {name: {repository, revision, digest, text}} from workload.json and its manifests."""
    weights = weights or {}
    template = expand_blocks(template, weights, root)
    disabled = app.get("disabled_optimizations", [])
    profile = "normal-8k"
    if ds_fast_profile and app["app_id"] in ds_fast_profile["apps"]:
        if disabled or "@DS_PREFILL_CEILING@" not in template or "@DS_REPLAY_FLAG@" not in template:
            raise RenderError(f"{label(app)}: fast profiles require both DS flags and no disabled optimizations")
        profile = ds_fast_profile["name"]
        if profile in DS_B_ONLY and app["app_id"] != DS_TIMING_APP:
            raise RenderError(f"{profile} is restricted to usw17 b")
        if profile in DS_MAX_PROFILES and app["app_id"] not in DS_MAX_APPS:
            raise RenderError("max profiles are restricted to usw17 b and usw16")
        if profile == "timing-max" and "@DS_PREFILL_TIMING@" not in template:
            raise RenderError("missing prefill timing setting")
    ceiling, replay = DS_PROFILES[profile]
    if (not isinstance(disabled, list) or any(not isinstance(name, str) or name not in DS_SWITCHES for name in disabled)
            or len(set(disabled)) != len(disabled)):
        raise RenderError(f"{label(app)}: disabled_optimizations must be distinct names from {sorted(DS_SWITCHES)}")
    for name in disabled:
        if f"@DS_SWITCH({name})@" not in template:
            raise RenderError(f"{label(app)}: disabled optimization {name} is absent from the template")

    def plain(match):
        kind, argument = match.groups()
        if kind == "CONFIG_SHA256":
            return match.group(0)
        if kind.startswith("WEIGHTS"):
            if argument not in weights:
                raise RenderError(f"{match.group(0)}: no weight set {argument!r} in workload.json")
            item = weights[argument]
            return {"WEIGHTS": snapshot_path(item), "WEIGHTS_REPOSITORY": item["repository"],
                    "WEIGHTS_REVISION": item["revision"]}[kind]
        if kind == "DOMAIN":
            domains = app.get("domains") or []
            selector = "@DOMAIN@"
            requirement = "exactly one domain"
            if argument:
                domains = [domain for domain in domains if domain.partition(".")[0] == argument]
                selector = f"@DOMAIN({argument})@"
                requirement = f"exactly one domain with first label {argument!r}"
            if len(domains) != 1:
                raise RenderError(f"{selector} needs {requirement}; {label(app)} matches {len(domains)}")
            return domains[0]
        if kind == "DS_OPT_IN":
            if argument not in DS_CANARY_GROUPS:
                raise RenderError(f"unknown DeepSeek opt-in {argument!r}")
            return "1" if profile in DS_MAX_PROFILES or profile in ("timing-max", argument) else "0"
        if kind == "DS_SWITCH":
            if argument not in DS_SWITCHES:
                raise RenderError(f"unknown DeepSeek switch {argument!r}")
            enabled, recovery = DS_SWITCHES[argument]
            # The dual graph requires the v2 backend.
            if argument == "dual_graph" and "lora_v2" in disabled:
                return recovery
            return recovery if argument in disabled else enabled
        if argument:
            raise RenderError(f"{match.group(0)} takes no argument")
        if kind == "DS_PREFILL_CEILING":
            return str(ceiling)
        if kind == "DS_PREFILL_TIMING":
            return "1" if profile == "timing-max" else "0"
        if kind == "DS_REPLAY_FLAG":
            return "--enable-decoder-swa-bounded-replay" if replay else "--no-enable-decoder-swa-bounded-replay"
        if kind.startswith("LOKI_"):
            field = kind.removeprefix("LOKI_").lower()
            loki = app.get("loki")
            value = loki.get(field) if isinstance(loki, dict) else None
            if not isinstance(value, str) or not LOKI_FIELDS[field].fullmatch(value):
                raise RenderError(f"@{kind}@ needs a valid {label(app)} loki.{field}")
            return value
        if kind == "HICACHE_RATIO":
            ratio = app.get("hicache_ratio", 2.0)
            if type(ratio) is not float or not 1.0 < ratio <= 8.0:
                raise RenderError(f"@HICACHE_RATIO@ needs {label(app)} hicache_ratio to be a float above 1 and up to 8")
            return str(ratio)
        if kind == "REGION":
            region = app.get("region")
            if not isinstance(region, str) or not re.fullmatch(r"[a-z]+[0-9]+", region):
                raise RenderError(f"@REGION@ needs a valid region for {label(app)}")
            return region
        value = app.get("gateway_domain")
        if not value:
            raise RenderError(f"{match.group(0)} needs the app's gateway_domain, which {label(app)} does not have")
        return value

    compose = PLACEHOLDER.sub(plain, template)
    for name in config_names(compose):
        # Docker Compose does not recreate a container when only a config's content changes, and a CVM's containers
        # outlive its restarts: without a label that changes with the content, an update keeps the old config.
        if f"@CONFIG_SHA256({name})@" not in compose:
            raise RenderError(f"config {name!r} is not in a label: give each service that mounts it "
                              f"`labels: {{config-sha256-{name}: \"@CONFIG_SHA256({name})@\"}}`")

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
        workload = json.loads((directory / "workload.json").read_text())
        template = (directory / "docker-compose.template.yaml").read_text()
    except FileNotFoundError as error:
        raise RenderError(f"{error.filename}: not found") from None
    if workload.get("workload") != name:
        raise RenderError(f"workload.json names {workload.get('workload')!r}, the directory is {name!r}")
    check_workload(workload)
    script = workload.get("pre_launch_script")
    text = None
    if script:
        text = (Path(root) / script["file"]).read_text()
        if sha256(text) != script["sha256"]:
            raise RenderError(f"{script['file']} is not the script workload.json pins ({script['sha256'][:12]}…)")
    return workload, template, text


def load_weights(workload, root=ROOT):
    """{name: {repository, revision, manifest, text, digest, paths}} of the workload's weight sets."""
    out = {}
    for name, item in (workload.get("weights") or {}).items():
        path = Path(root) / "workloads" / workload["workload"] / item["manifest"]
        try:
            text = path.read_text()
        except FileNotFoundError:
            raise RenderError(f"weights {name}: {item['manifest']} not found") from None
        out[name] = dict(item, text=text, digest=sha256(text), paths=manifest_paths(text, f"weights {name}"))
    return out


def check_workload(workload):
    """Refuse a workload.json that is not workload/v1: unknown or missing keys, and apps that are not distinct."""
    if workload.get("schema") != WORKLOAD_SCHEMA:
        raise RenderError(f"workload.json schema must be {WORKLOAD_SCHEMA!r}, not {workload.get('schema')!r}")
    keys = set(workload)
    if not WORKLOAD_KEYS <= keys or keys - WORKLOAD_KEYS - WORKLOAD_OPTIONAL_KEYS:
        raise RenderError(f"workload.json keys must be {sorted(WORKLOAD_KEYS)}, optionally "
                          f"{sorted(WORKLOAD_OPTIONAL_KEYS)}; it has {sorted(keys)}")
    if not isinstance(workload["app_compose"], dict):
        raise RenderError("app_compose must be an object")
    weights = workload.get("weights", {})
    if "weights" in workload and (not isinstance(weights, dict) or not weights):
        raise RenderError("weights must be a non-empty object")
    for name, item in weights.items():
        if not WEIGHTS_NAME.fullmatch(name):
            raise RenderError(f"weights {name!r}: names are lowercase letters, digits and -")
        if not isinstance(item, dict) or set(item) != WEIGHTS_KEYS:
            raise RenderError(f"weights {name}: keys must be {sorted(WEIGHTS_KEYS)}")
        if not HF_REPOSITORY.fullmatch(item["repository"]):
            raise RenderError(f"weights {name}: repository must be a Hugging Face owner/name")
        if not re.fullmatch(r"[0-9a-f]{40}", item["revision"]):
            raise RenderError(f"weights {name}: revision must be a 40-hex commit")
        if item["manifest"] != f"weights/{name}.sha256":
            raise RenderError(f"weights {name}: manifest must be weights/{name}.sha256")
    served = workload.get("served_models", {})
    if not isinstance(served, dict) or bool(served) != bool(weights):
        raise RenderError("served_models is required with weights and not allowed without them")
    for model, entry in served.items():
        if set(entry) not in ({"base"}, {"base", "adapter"}) or not set(entry.values()) <= set(weights):
            raise RenderError(f"served_models {model}: needs base and optionally adapter, each a declared weight set")
    apps = workload["apps"]
    if not isinstance(apps, list) or not apps:
        raise RenderError("apps must be a non-empty list")
    seen = set()
    log_sources = set()
    for app in apps:
        keys = set(app) if isinstance(app, dict) else set()
        if not APP_KEYS <= keys or keys - APP_KEYS - APP_OPTIONAL_KEYS:
            raise RenderError(f"each app's keys must be {sorted(APP_KEYS)}, optionally {sorted(APP_OPTIONAL_KEYS)}; "
                              f"one has {sorted(keys)}")
        if not isinstance(app["app_id"], str) or not APP_ID.fullmatch(app["app_id"]):
            raise RenderError(f"app_id {app['app_id']!r} must be 40 lowercase hex characters, without 0x")
        if app["kms"] not in KMS:
            raise RenderError(f"{app['app_id']}: kms must be one of {sorted(KMS)}, not {app['kms']!r}")
        domains = app["domains"]
        if not isinstance(domains, list) or not domains or not all(isinstance(d, str) and d for d in domains):
            raise RenderError(f"{label(app)}: domains must be a non-empty list of names")
        if not isinstance(app.get("app_compose", {}), dict):
            raise RenderError(f"{label(app)}: app_compose must be an object")
        if "loki" in app:
            loki = app["loki"]
            if (not isinstance(loki, dict) or loki.keys() != LOKI_FIELDS.keys()
                    or any(not isinstance(loki[key], str) or not pattern.fullmatch(loki[key])
                           for key, pattern in LOKI_FIELDS.items())):
                raise RenderError(f"{label(app)}: loki needs a 32-lowercase-hex source_id and a CVM name")
            if loki["source_id"] in log_sources:
                raise RenderError(f"{label(app)}: loki.source_id is already used by another app")
            log_sources.add(loki["source_id"])
        # Release files are named by app ID alone, so it is distinct within the workload, whatever the KMS.
        if app["app_id"] in seen:
            raise RenderError(f"app {app['app_id']} is listed twice")
        seen.add(app["app_id"])
    if "ds_fast_profile" in workload:
        profile = workload["ds_fast_profile"]
        if not isinstance(profile, dict) or set(profile) != {"name", "apps"}:
            raise RenderError("ds_fast_profile requires name and apps")
        if not isinstance(profile["name"], str) or profile["name"] not in DS_PROFILES.keys() - {"normal-8k"}:
            raise RenderError("unknown ds_fast_profile name")
        targets = profile["apps"]
        if profile["name"] in DS_B_ONLY and targets != [DS_TIMING_APP]:
            raise RenderError(f"{profile['name']} is restricted to usw17 b")
        if (not isinstance(targets, list) or not targets or not all(isinstance(t, str) for t in targets)
                or len(set(targets)) != len(targets) or not set(targets) <= seen):
            raise RenderError("ds_fast_profile apps must be distinct app IDs in this workload")
        if profile["name"] in DS_MAX_PROFILES and not set(targets) <= DS_MAX_APPS:
            raise RenderError("max profiles are restricted to usw17 b and usw16")


def merged_app_compose(workload, app):
    """The app's app-compose fields as written: the workload's, with the app's own replacing single fields."""
    fields = dict(workload["app_compose"], **app.get("app_compose", {}))
    for where, written in (("app_compose", workload["app_compose"]), (f"{label(app)} app_compose", app.get("app_compose", {}))):
        for reserved in RENDERER_FIELDS:
            if reserved in written:
                raise RenderError(f"{where}.{reserved} is set by the renderer, not in workload.json")
    return fields


def app_compose_fields(workload, app, compose, pre_launch_script):
    fields = merged_app_compose(workload, app)
    kms = KMS[app["kms"]]
    fields.update(docker_compose_file=compose)
    if kms["on_chain"] or not before_0_6(workload["os_image"]["name"]):
        # Cloud measures the KMS identity for v3 app-compose manifests.
        fields.update(key_provider="kms", key_provider_id=kms["root_ca_public_key"])
    if not kms["on_chain"]:
        fields.update(pre_launch_script=pre_launch_script)
    return fields


def render(name, root=ROOT):
    """[(app, compose text, app-compose bytes, compose hash)] for every app of the workload."""
    workload, template, pre_launch_script = load_workload(name, root)
    weights = load_weights(workload, root)
    out = []
    for app in workload["apps"]:
        compose = render_compose(template, app, weights, root, ds_fast_profile=workload.get("ds_fast_profile"))
        app_compose = cloud_app_compose(app_compose_fields(workload, app, compose, pre_launch_script),
                                        legacy=before_0_6(workload["os_image"]["name"]))
        out.append((app, compose, app_compose, sha256(app_compose)))
    return workload, out


def service_blocks(compose):
    """{service name: its lines as text} under the top-level `services:`."""
    blocks, name, lines = {}, None, compose.split("\n")
    if "services:" not in lines:
        return blocks
    for line in lines[lines.index("services:") + 1:]:
        if line and not line.startswith(" "):
            break
        found = re.fullmatch(r"  ([A-Za-z0-9_.-]+):", line)
        if found:
            name = found.group(1)
            blocks[name] = ""
        elif name:
            blocks[name] += line + "\n"
    return blocks


def config_problems(name, compose, service, text, configs):
    """What is missing for SERVICE to read each (config, target) in CONFIGS: the mount, and the label that puts
    the config's SHA-256 in the measured compose, with that SHA-256 as its value."""
    found = []
    for source, target in configs:
        if not re.search(rf"^ +- source: {re.escape(source)}\n +target: {re.escape(target)}$", text, re.M):
            found.append(f"{name}: {service} must mount config {source} at {target}")
        label_value = re.search(rf"^ +config-sha256-{re.escape(source)}: \"?([0-9a-f]*)\"?$", text, re.M)
        try:
            want = sha256(config_content(compose, source))
        except RenderError:
            want = None
        if not label_value or label_value.group(1) != want:
            found.append(f"{name}: {service} must carry the label config-sha256-{source} with that config's SHA-256")
    return found


def weights_problems(name, compose, weights, root=ROOT):
    """What breaks the weights rules in one app's compose, as sentences: only prepare-weights-<set> may write the
    weight cache; everything else reads it, and a service that writes a directory above it must cover the cache
    with a read-only mount; every service that loads a set checks it in its entrypoint before its engine starts,
    with the manifest and check script from this repository mounted where the entrypoint reads them."""
    found = []
    for config, script in (("weights-check", "check"), ("weights-prepare", "prepare")):
        expected = (Path(root) / "tools" / WEIGHTS_SCRIPTS[script]).read_text().replace("$", "$$")
        try:
            if config_content(compose, config) != expected:
                found.append(f"{name}: config {config} is not tools/{WEIGHTS_SCRIPTS[script]}")
        except RenderError:
            found.append(f"{name}: no config {config} holding @WEIGHTS_SCRIPT({script})@")
    services = service_blocks(compose)
    for service, text in services.items():
        mounts = [(host, target, bool(ro)) for host, target, ro in PERSISTENT_MOUNT.findall(text)]
        prepares = service.startswith("prepare-weights-") and service.removeprefix("prepare-weights-") in weights
        for host, target, ro in mounts:
            inside = host == WEIGHTS_HOST or host.startswith(WEIGHTS_HOST + "/")
            above = WEIGHTS_HOST.startswith(host.rstrip("/") + "/")
            if prepares:
                if (inside or above) and (host, target) != (WEIGHTS_HOST, "/hub"):
                    found.append(f"{name}: {service} must mount {WEIGHTS_HOST}:/hub and nothing else of it")
            elif inside and not ro:
                found.append(f"{name}: {service} mounts {host} writable; only prepare-weights-<set> may")
            elif above and not ro:
                cover = target.rstrip("/") + WEIGHTS_HOST[len(host.rstrip("/")):]
                if (WEIGHTS_HOST, cover, True) not in mounts:
                    found.append(f"{name}: {service} mounts {host} writable without {WEIGHTS_HOST}:{cover}:ro over it")
    for set_name, item in weights.items():
        directory = snapshot_path(item)
        prepare = services.get(f"prepare-weights-{set_name}")
        if prepare is None:
            found.append(f"{name}: weights {set_name} has no prepare-weights-{set_name} service")
        elif ("/etc/weights/prepare.sh" not in prepare or f"/etc/weights/{set_name}.sha256" not in prepare
              or f"{WEIGHTS_HOST}:/hub" not in prepare):
            found.append(f"{name}: prepare-weights-{set_name} must run /etc/weights/prepare.sh on "
                         f"/etc/weights/{set_name}.sha256 with {WEIGHTS_HOST}:/hub")
        if prepare is not None:
            found += config_problems(name, compose, f"prepare-weights-{set_name}", prepare, [
                (f"weights-{set_name}", f"/etc/weights/{set_name}.sha256"),
                ("weights-check", "/etc/weights/check.sh"), ("weights-prepare", "/etc/weights/prepare.sh")])
        try:
            if config_content(compose, f"weights-{set_name}") != item["text"]:
                found.append(f"{name}: config weights-{set_name} is not the manifest {item['manifest']}")
        except RenderError:
            found.append(f"{name}: no config weights-{set_name} holding @WEIGHTS_MANIFEST({set_name})@")
        users = [service for service, text in services.items()
                 if directory in text and not service.startswith("prepare-weights-")]
        if not users:
            found.append(f"{name}: no service loads weights {set_name} ({directory})")
        check = f"sh /etc/weights/check.sh /etc/weights/{set_name}.sha256 {directory} &&"
        for service in users:
            text = services[service]
            if check not in text or "exec " not in text.split(check, 1)[1].split("\n", 1)[0]:
                found.append(f"{name}: {service} loads {directory} without `{check} exec …` in its entrypoint")
            if f"{WEIGHTS_HOST}:/hub:ro" not in text:
                found.append(f"{name}: {service} must mount {WEIGHTS_HOST}:/hub:ro")
            if "HF_HUB_OFFLINE" not in text:
                found.append(f"{name}: {service} must set HF_HUB_OFFLINE")
            found += config_problems(name, compose, service, text, [
                (f"weights-{set_name}", f"/etc/weights/{set_name}.sha256"), ("weights-check", "/etc/weights/check.sh")])
    return found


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


def problems(workload, rendered, policy, root=ROOT):
    """What the static policy refuses, as sentences. Empty when the workload passes."""
    found = []
    weights = load_weights(workload, root)
    allowed_repositories = set(policy["images"])
    for app, compose, _, _ in rendered:
        name = label(app)
        fields = merged_app_compose(workload, app)
        for key, want in policy["required_app_compose"].items():
            if fields.get(key, CLOUD_DEFAULTS.get(key)) != want:
                found.append(f"{name}: app_compose.{key} must be {json.dumps(want)}")
        allowed = list(fields.get("allowed_envs", []))
        kms = KMS[app["kms"]]
        if kms["on_chain"]:
            if not kms["app_owner"]:
                found.append(f"{name}: kms {app['kms']} has no app_owner in tools/kms.json to approve its compose hashes")
            # Without a pre-launch script nothing outside the sealed env sets a variable, so a variable the compose
            # reads but cannot be given is a default that only looks configurable.
            stray = sorted(set(ENV_REFERENCE.findall(compose)) - set(allowed))
            if stray:
                found.append(f"{name}: the compose reads {', '.join(stray)}, which an on-chain app's env cannot hold")
        references = images(compose)
        if not references:
            found.append(f"{name}: no image found")
        for reference in references:
            match = IMAGE_REFERENCE.match(reference)
            if not match:
                found.append(f"{name}: image {reference} is not pinned by sha256 digest")
            elif normalized_repository(match["repository"]) not in allowed_repositories:
                found.append(f"{name}: image repository {normalized_repository(match['repository'])} is not allowed")
        pins = revisions(compose)
        if weights:
            # A workload that declares its weights pins revisions there, once.
            if pins:
                found.append(f"{name}: `revision:` lines in a workload that declares weights; use @WEIGHTS_REVISION(set)@")
            found += weights_problems(name, compose, weights, root)
        elif not pins:
            found.append(f"{name}: no model revision is pinned")
        for revision in pins:
            if not re.fullmatch(r"[0-9a-f]{40}", revision):
                found.append(f"{name}: model revision {revision!r} is not a 40-hex commit")
        referenced = set(ENV_REFERENCE.findall(compose))
        # The order is part of the measured document: it is the order of the app's sealed environment, which an
        # update that keeps that environment cannot change.
        if len(allowed) != len(set(allowed)):
            found.append(f"{name}: allowed_envs must be distinct")
        for env in allowed:
            if env in policy["forbidden_envs"]:
                found.append(f"{name}: allowed_envs must not hold {env}")
            elif env not in referenced:
                found.append(f"{name}: allowed_envs holds {env}, which the compose never reads")
        for domain in app["domains"]:
            if domain not in compose:
                found.append(f"{name}: domain {domain} does not appear in its compose")
    return found


def measurements(name, release, commit, root=ROOT):
    workload, rendered = render(name, root)
    first = rendered[0][1]
    for app, compose, _, _ in rendered[1:]:
        if images(compose) != images(first) or revisions(compose) != revisions(first):
            raise RenderError(f"{label(app)} does not use the images and model revisions of {label(rendered[0][0])}")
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
        "pre_launch_script_sha256": (workload.get("pre_launch_script") or {}).get("sha256"),
        "images": listed,
        **weights_record(workload, rendered, root),
        "apps": [{"app_id": app["app_id"], "domains": app["domains"],
                  "allowed_envs": list(merged_app_compose(workload, app).get("allowed_envs", [])),
                  "kms": kms_record(app["kms"]), "compose_hash": digest}
                 for app, _, _, digest in rendered],
    }


def weights_record(workload, rendered, root=ROOT):
    """`weights` and `served_models` for a workload that declares weights, after checking every app's compose embeds
    each manifest as written; otherwise `model_revisions` as the template pins them."""
    weights = load_weights(workload, root)
    if not weights:
        return {"model_revisions": revisions(rendered[0][1])}
    for app, compose, _, _ in rendered:
        for name, item in weights.items():
            if config_content(compose, f"weights-{name}") != item["text"]:
                raise RenderError(f"{label(app)}: config weights-{name} is not the manifest {item['manifest']}")
    return {"weights": {name: {"repository": item["repository"], "revision": item["revision"],
                               "manifest": f"weights.{name}.sha256", "manifest_sha256": item["digest"]}
                        for name, item in sorted(weights.items())},
            "served_models": dict(sorted(workload["served_models"].items()))}


def check_release(directory, measured):
    """Refuse a release directory whose manifest assets, or the manifests embedded in its app-compose files, differ
    from what measurements.json states."""
    for name, item in (measured.get("weights") or {}).items():
        asset = Path(directory) / item["manifest"]
        data = asset.read_bytes()  # the bytes a verifier downloads and hashes, without newline translation
        if sha256(data) != item["manifest_sha256"]:
            raise RenderError(f"{asset.name} does not have the SHA-256 measurements.json states")
        for app in measured["apps"]:
            document = json.loads((Path(directory) / f"app-compose.{app['app_id']}.json").read_text())
            if config_content(document["docker_compose_file"], f"weights-{name}").encode() != data:
                raise RenderError(f"app-compose.{app['app_id']}.json does not embed {asset.name}")


def kms_record(name):
    """What a release states about an app's KMS: its name, and for an on-chain one the chain, the KMS contract, the
    block the KMS reads allowed hashes at, and the app owner."""
    kms = KMS[name]
    if not kms["on_chain"]:
        return {"name": name, "on_chain": False}
    return {"name": name, "on_chain": True, "chain_id": kms["chain_id"], "kms_contract": kms["kms_contract"],
            "block_tag": kms["block_tag"], "app_owner": kms["app_owner"]}


def release_notes(measured):
    lines = [f"Workload `{measured['workload']}` at commit `{measured['source_commit']}`, serving "
             + ", ".join(f"`{model}`" for model in measured["models"]) + ".", ""]
    lines += ["| App ID | Domain | KMS | Compose hash |", "| --- | --- | --- | --- |"]
    lines += [f"| `{app['app_id']}` | {', '.join(app['domains'])} | {app['kms']['name']} | `{app['compose_hash']}` |"
              for app in measured["apps"]]
    lines += ["", f"OS image: {measured['os']['name']} (`{measured['os']['os_image_hash']}`)", "",
              "| Image | Tag | Digest | Built by |", "| --- | --- | --- | --- |"]
    for image in measured["images"]:
        built = image.get("provenance")
        source = f"{built['repository']} at `{built['ref']}`, attested" if built else "digest pinned only"
        lines.append(f"| {image['repository']} | {image['tag']} | `{image['digest']}` | {source} |")
    if measured.get("weights"):
        lines += ["", "| Weights | Repository | Revision | Manifest | Manifest SHA-256 |", "| --- | --- | --- | --- | --- |"]
        lines += [f"| {name} | {item['repository']} | `{item['revision']}` | {item['manifest']} | `{item['manifest_sha256']}` |"
                  for name, item in measured["weights"].items()]
        lines += ["", "Each manifest lists the SHA-256 of every weight file; the serving container checks the model "
                  "directory against it on every start, before the engine runs. This release lists `weights` in place of "
                  "`model_revisions`.", ""]
    else:
        lines += ["", "Model revisions: " + ", ".join(f"`{revision}`" for revision in measured["model_revisions"]), ""]
    owners = sorted({(app["kms"]["name"], app["kms"]["app_owner"]) for app in measured["apps"] if app["kms"]["on_chain"]})
    if owners:
        lines += ["On an on-chain KMS an app's CVM boots with a compose hash only after the app owner allows it on the "
                  "app contract (the app ID): " + ", ".join(f"{name} by `{owner}`" for name, owner in owners) + ".", ""]
    lines += [
              "Each `app-compose.<app_id>.json` asset is the exact document dstack hashes: its SHA-256 is the compose hash "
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
            measured = measurements(args.workload, args.release, args.commit)
            text = json.dumps(measured, indent=2, ensure_ascii=False) + "\n"
            if args.out:
                # Next to the assets `render --out` wrote: the three copies of each manifest must agree.
                check_release(args.out.parent, measured)
                args.out.write_text(text)
            else:
                sys.stdout.write(text)
            return 0
        workload, rendered = render(args.workload)
        if args.command == "hash":
            for app, _, _, digest in rendered:
                print(f"{app['app_id']}\t{digest}")
        elif args.command == "render":
            out = args.out / args.workload
            out.mkdir(parents=True, exist_ok=True)
            for app, compose, app_compose, digest in rendered:
                (out / f"docker-compose.{app['app_id']}.yaml").write_text(compose)
                (out / f"app-compose.{app['app_id']}.json").write_bytes(app_compose)
                print(f"{app['app_id']}\t{digest}")
            for name, item in load_weights(workload).items():
                (out / f"weights.{name}.sha256").write_text(item["text"])
        else:
            policy = json.loads((ROOT / "tools" / "policy.json").read_text())
            found = problems(workload, rendered, policy)
            for problem in found:
                print(problem, file=sys.stderr)
            if found:
                return 1
            print(f"{args.workload}: {len(rendered)} apps pass")
    except RenderError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
