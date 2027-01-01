"""Offline checks of render.py. Run: python3 -m unittest discover -s tools"""
import copy
import hashlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render

ROOT = Path(__file__).resolve().parent.parent
TESTDATA = Path(__file__).resolve().parent / "testdata"
# Phala Cloud's own test vectors, unedited: input fields, the bytes it hashes, the hash.
VECTORS = json.loads((TESTDATA / "app_compose_hash.json").read_text())["cases"]
# The compose hash each app must render to at this commit. A change to a compose changes them in the same pull
# request, so a hash never moves without someone writing the new value down.
EXPECTED = json.loads((TESTDATA / "expected_compose_hashes.json").read_text())
POLICY = json.loads((ROOT / "tools" / "policy.json").read_text())

APP = {"app_id": "00" * 20, "kms": "phala", "domains": ["demo.usw9-aa.example.com"]}
PORT_POLICY = {"ports": [{"port": 443, "pp": False}], "restrict_mode": True}
ON_CHAIN = dict(APP, app_id="11" * 20, kms="base", domains=["demo.use1-bb.example.com"],
                app_compose={"port_policy": PORT_POLICY})
TEMPLATE = """# @DOMAIN@ demo
x-image: &image ghcr.io/phala-network/sglang:v1@sha256:%s
x-model:
  revision: &revision "%s"
services:
  app:
    image: *image
    labels:
      config-sha256: @CONFIG_SHA256(app-config)@
    environment:
      DOMAIN: @DOMAIN@
      TOKEN: ${TOKEN:?required}
configs:
  app-config:
    content: |
      domain = "@DOMAIN@"

      end = true
""" % ("a" * 64, "b" * 40)


class CloudDump(unittest.TestCase):
    def test_phala_cloud_vectors(self):
        self.assertEqual(len(VECTORS), 8)
        for case in VECTORS:
            with self.subTest(case["name"]):
                dump = render.cloud_app_compose(case["input"])
                self.assertEqual(dump.decode(), case["canonical"])
                self.assertEqual(hashlib.sha256(dump).hexdigest(), case["hash"])
                self.assertEqual(render.compose_hash(dump), case["hash"])

    def test_the_form_for_os_images_below_0_6(self):
        fields = {"name": "", "docker_compose_file": "services: {}\n"}
        legacy = json.loads(render.cloud_app_compose(fields, legacy=True))
        self.assertEqual(legacy["manifest_version"], 2)
        self.assertNotIn("init_script", legacy)
        self.assertEqual(json.loads(render.cloud_app_compose(fields))["manifest_version"], "3")
        dump = render.cloud_app_compose(fields, legacy=True)
        self.assertEqual(render.compose_hash(dump), hashlib.sha256(dump).hexdigest())
        self.assertTrue(render.before_0_6("dstack-0.5.15"))
        self.assertTrue(render.before_0_6("dstack-nvidia-0.5.4"))
        self.assertFalse(render.before_0_6("dstack-0.6.0"))
        self.assertFalse(render.before_0_6("dstack-0.10.1"))
        with self.assertRaises(render.RenderError):
            render.before_0_6("dstack")

    def test_refuses_an_unknown_field_and_a_missing_name(self):
        with self.assertRaises(render.RenderError):
            render.cloud_app_compose({"name": "x", "surprise": 1})
        with self.assertRaises(render.RenderError):
            render.cloud_app_compose({"runner": "docker-compose"})


class Placeholders(unittest.TestCase):
    def test_fills_every_placeholder(self):
        compose = render.render_compose(TEMPLATE, APP)
        self.assertIn("# demo.usw9-aa.example.com demo", compose)
        self.assertIn("DOMAIN: demo.usw9-aa.example.com", compose)
        content = 'domain = "demo.usw9-aa.example.com"\n\nend = true\n'
        self.assertEqual(render.config_content(compose, "app-config"), content)
        self.assertIn("config-sha256: " + hashlib.sha256(content.encode()).hexdigest(), compose)
        self.assertNotRegex(compose, r"@[A-Z_]+")

    def test_refuses_what_it_cannot_fill(self):
        for bad in ("@DOMAIN(x)@", "@CONFIG_SHA256@", "@CONFIG_SHA256(missing)@", "@REGION@", "@CVM@"):
            with self.subTest(bad), self.assertRaises(render.RenderError):
                render.render_compose(TEMPLATE + f"# {bad}\n", APP)

    def test_hicache_ratio_is_set_per_app(self):
        self.assertEqual(render.render_compose("@HICACHE_RATIO@", APP), "2.0")
        self.assertEqual(render.render_compose("@HICACHE_RATIO@", dict(APP, hicache_ratio=6.0)), "6.0")
        for bad in ("6.0", 6, True, 1.0, 9.0, float("nan")):
            with self.assertRaisesRegex(render.RenderError, "hicache_ratio"):
                render.render_compose("@HICACHE_RATIO@", dict(APP, hicache_ratio=bad))

    def test_region_is_independent_of_the_gateway(self):
        app = dict(APP, region="usw16", gateway_domain="dstack-pha1-usw2.phala.network")
        self.assertEqual(render.render_compose("@REGION@", app), "usw16")
        with self.assertRaisesRegex(render.RenderError, "valid region"):
            render.render_compose("@REGION@", dict(app, region="usw16\nextra: value"))

    def test_deepseek_switches_fail_closed_on_typos_and_invalid_overrides(self):
        template = "@DS_SWITCH(dual_graph)@"
        for names in (None, "dual_graph", [False], ["typo"], ["dual_graph"] * 2, ["early_pdl"]):
            with self.subTest(names), self.assertRaises(render.RenderError):
                render.render_compose(template, dict(APP, disabled_optimizations=names))
        with self.assertRaises(render.RenderError):
            render.render_compose("@DS_SWITCH(typo)@", APP)

    def test_domain_needs_exactly_one(self):
        for domains in ([], ["a.example.com", "b.example.com"]):
            with self.subTest(domains), self.assertRaisesRegex(render.RenderError, "exactly one domain"):
                render.render_compose(TEMPLATE, dict(APP, domains=domains))
        # Several domains are fine for a template that does not use @DOMAIN@.
        two = dict(APP, domains=["a.example.com", "b.example.com"])
        render.render_compose(TEMPLATE.replace("@DOMAIN@", "a.example.com b.example.com"), two)

    def test_domain_selects_a_unique_first_label(self):
        template = TEMPLATE.replace("@DOMAIN@", "@DOMAIN(api)@") + "# @DOMAIN(aux)@\n"
        domains = ["aux.example.com", "api.usw10.example.com"]
        compose = render.render_compose(template, dict(APP, domains=domains))
        self.assertIn("DOMAIN: api.usw10.example.com", compose)
        self.assertIn("# aux.example.com\n", compose)
        for other in (["aux.example.com"], [*domains, "api.usw16.example.com"]):
            with self.subTest(other), self.assertRaisesRegex(render.RenderError, "exactly one domain with first label 'api'"):
                render.render_compose(template, dict(APP, domains=other))

    def test_loki_identity_changes_the_mounted_config(self):
        template = TEMPLATE.replace('domain = "@DOMAIN@"',
                                    'source = "@LOKI_SOURCE_ID@"\n      cvm = "@LOKI_CVM_NAME@"')
        first = dict(APP, loki={"source_id": "a" * 32, "cvm_name": "demo-a"})
        second = dict(ON_CHAIN, loki={"source_id": "b" * 32, "cvm_name": "demo-b"})
        for app in (first, second):
            compose = render.render_compose(template, app)
            source_id, cvm_name = app["loki"]["source_id"], app["loki"]["cvm_name"]
            config = f'source = "{source_id}"\ncvm = "{cvm_name}"\n\nend = true\n'
            self.assertEqual(render.config_content(compose, "app-config"), config)
            self.assertIn("config-sha256: " + hashlib.sha256(config.encode()).hexdigest(), compose)
        with self.assertRaisesRegex(render.RenderError, "loki.source_id"):
            render.render_compose(template, APP)

    def test_a_config_must_be_in_a_label(self):
        # Docker Compose keeps a container whose config content alone changed; the label makes the service change.
        unlabeled = TEMPLATE.replace("@CONFIG_SHA256(app-config)@", "none")
        with self.assertRaises(render.RenderError) as raised:
            render.render_compose(unlabeled, APP)
        self.assertIn("app-config", str(raised.exception))

    def test_a_digest_is_not_a_placeholder(self):
        self.assertIn("@sha256:" + "a" * 64, render.render_compose(TEMPLATE, APP))


class Policy(unittest.TestCase):
    def setUp(self):
        self.workload = {"workload": "demo", "app_compose": dict(POLICY["required_app_compose"], allowed_envs=["TOKEN"]),
                         "pre_launch_script": {"file": "x", "sha256": "0" * 64}}

    def found(self, template=TEMPLATE, app=APP, workload=None):
        compose = render.render_compose(template, app)
        return render.problems(workload or self.workload, [(app, compose, b"", "")], POLICY)

    def test_the_demo_passes(self):
        self.assertEqual(self.found(), [])

    def test_image_rules(self):
        self.assertTrue(any("not pinned" in p for p in self.found(TEMPLATE.replace("@sha256:" + "a" * 64, ""))))
        self.assertTrue(any("not allowed" in p for p in self.found(TEMPLATE.replace("phala-network/sglang", "x/y"))))
        self.assertEqual(render.normalized_repository("haproxy"), "docker.io/library/haproxy")
        self.assertEqual(render.normalized_repository("grafana/alloy"), "docker.io/grafana/alloy")
        self.assertEqual(render.normalized_repository("ghcr.io/a/b"), "ghcr.io/a/b")

    def test_revision_rules(self):
        self.assertTrue(any("40-hex" in p for p in self.found(TEMPLATE.replace("b" * 40, "main"))))
        self.assertTrue(any("no model revision" in p for p in self.found(TEMPLATE.replace("revision:", "branch:"))))

    def test_env_rules(self):
        for envs, text in ((["DSTACK_AUTHORIZED_KEYS", "TOKEN"], "must not hold"), (["HF_TOKEN", "TOKEN"], "never reads"),
                           (["TOKEN", "TOKEN"], "must be distinct")):
            with self.subTest(envs):
                self.assertTrue(any(text in p for p in self.found(app=dict(APP, app_compose={"allowed_envs": envs}))))

    def test_the_order_of_env_names_is_kept_because_it_is_measured(self):
        fields = dict(render.CLOUD_DEFAULTS, name="demo", docker_compose_file="services: {}")
        one = render.cloud_app_compose(dict(fields, allowed_envs=["B", "A"]))
        other = render.cloud_app_compose(dict(fields, allowed_envs=["A", "B"]))
        self.assertNotEqual(render.compose_hash(one), render.compose_hash(other))

    def test_app_compose_rules(self):
        workload = copy.deepcopy(self.workload)
        workload["app_compose"]["public_logs"] = True
        del workload["pre_launch_script"]
        found = self.found(workload=workload)
        self.assertTrue(any("public_logs" in p for p in found))
        # No pre-launch script is no script run: nothing to pin.
        self.assertFalse(any("pre_launch_script" in p for p in found))
        # The rule holds for each app after its own app_compose is merged in.
        self.assertTrue(any("public_logs" in p for p in self.found(app=dict(APP, app_compose={"public_logs": True}))))

    def test_domain_must_appear(self):
        template = TEMPLATE.replace("@DOMAIN@", "fixed.example.com")
        self.assertTrue(any("does not appear" in p for p in self.found(template, app=dict(APP, domains=["other.example.com"]))))


class Kms(unittest.TestCase):
    WORKLOAD = {"app_compose": {"name": "", "public_logs": False, "secure_time": True, "allowed_envs": ["TOKEN"]}}

    def fields(self, app, os_image="dstack-0.6.7"):
        workload = dict(self.WORKLOAD, os_image={"name": os_image})
        return render.app_compose_fields(workload, app, "services: {}\n", "#!/bin/sh\n")

    def test_the_table_names_every_kms_the_cloud_offers(self):
        self.assertEqual(sorted(render.KMS), ["base", "eth", "fast-eth", "phala"])
        for name, kms in render.KMS.items():
            with self.subTest(name):
                self.assertRegex(kms["root_ca_public_key"], r"^3059[0-9a-f]+$")
                if kms["on_chain"]:
                    self.assertRegex(kms["kms_contract"], r"^0x[0-9a-fA-F]{40}$")
                    self.assertIn(kms["block_tag"], ("finalized", "latest"))

    def test_an_on_chain_app_names_its_kms_and_runs_no_pre_launch_script(self):
        fields = self.fields(ON_CHAIN)
        self.assertEqual((fields["key_provider"], fields["key_provider_id"]),
                         ("kms", render.KMS["base"]["root_ca_public_key"]))
        self.assertNotIn("pre_launch_script", fields)
        self.assertEqual(fields["port_policy"], PORT_POLICY)
        dumped = json.loads(render.cloud_app_compose(fields))
        self.assertEqual(dumped["key_provider"], "kms")
        self.assertNotIn("pre_launch_script", dumped)

    def test_a_phala_v3_manifest_measures_its_kms_and_pinned_script(self):
        dumped = json.loads(render.cloud_app_compose(self.fields(APP)))
        self.assertEqual(dumped["pre_launch_script"], "#!/bin/sh\n")
        self.assertEqual(dumped["key_provider"], "kms")
        self.assertEqual(dumped["key_provider_id"], render.KMS["phala"]["root_ca_public_key"])

    def test_a_legacy_phala_manifest_keeps_its_original_fields(self):
        dumped = json.loads(render.cloud_app_compose(self.fields(APP, "dstack-0.5.15"), legacy=True))
        self.assertEqual(dumped["pre_launch_script"], "#!/bin/sh\n")
        self.assertNotIn("key_provider", dumped)
        self.assertNotIn("key_provider_id", dumped)

    def test_the_kms_fields_are_the_renderers_to_set(self):
        for field in render.RENDERER_FIELDS:
            with self.subTest(field), self.assertRaises(render.RenderError):
                render.app_compose_fields({"app_compose": {field: "x"}}, APP, "", None)
            with self.subTest(f"app {field}"), self.assertRaises(render.RenderError):
                render.app_compose_fields(self.WORKLOAD, dict(APP, app_compose={field: "x"}), "", None)

    def test_an_app_replaces_single_fields_of_the_workloads_app_compose(self):
        app = dict(APP, app_compose={"name": "legacy-name", "allowed_envs": ["TOKEN", "OTHER"]})
        fields = self.fields(app)
        self.assertEqual((fields["name"], fields["allowed_envs"], fields["secure_time"]),
                         ("legacy-name", ["TOKEN", "OTHER"], True))
        self.assertEqual(self.fields(APP)["name"], "")

    def test_an_unknown_kms_is_refused(self):
        workload = dict(WORKLOAD_V1, apps=[dict(APP, kms="ethereum")])
        with self.assertRaisesRegex(render.RenderError, "kms must be one of"):
            render.check_workload(workload)

    def test_on_chain_policy(self):
        workload = {"workload": "demo", "app_compose": dict(POLICY["required_app_compose"])}
        workload["app_compose"]["allowed_envs"] = ["TOKEN"]
        compose = render.render_compose(TEMPLATE, ON_CHAIN)
        # No pinned script is needed when no app would run one.
        self.assertEqual(render.problems(workload, [(ON_CHAIN, compose, b"", "")], POLICY), [])
        stray = render.render_compose(TEMPLATE.replace("TOKEN: ${TOKEN:?required}",
                                                       "TOKEN: ${TOKEN:?required}\n      GATEWAY: ${DSTACK_GATEWAY_DOMAIN:-x}"), ON_CHAIN)
        self.assertTrue(any("reads DSTACK_GATEWAY_DOMAIN" in p
                            for p in render.problems(workload, [(ON_CHAIN, stray, b"", "")], POLICY)))
        without_owner = dict(ON_CHAIN, kms="eth")
        self.assertTrue(any("no app_owner" in p for p in render.problems(
            workload, [(without_owner, render.render_compose(TEMPLATE, without_owner), b"", "")], POLICY)))

    def test_measurements_record_each_apps_kms(self):
        self.assertEqual(render.kms_record("phala"), {"name": "phala", "on_chain": False})
        base = render.kms_record("base")
        self.assertEqual((base["chain_id"], base["block_tag"], base["app_owner"]),
                         (8453, "finalized", render.KMS["base"]["app_owner"]))


class Workloads(unittest.TestCase):
    def names(self):
        return sorted(path.parent.name for path in (ROOT / "workloads").glob("*/workload.json"))

    def test_every_workload_renders_and_passes_policy(self):
        self.assertTrue(self.names())
        for name in self.names():
            with self.subTest(name):
                workload, rendered = render.render(name)
                self.assertEqual(render.problems(workload, rendered, POLICY), [])
                for _, _, app_compose, digest in rendered:
                    self.assertEqual(render.compose_hash(app_compose), digest)

    def test_deepseek_fast_profiles(self):
        workload, template, _ = render.load_workload("deepseek-v4-1-flash-1214")
        weights = render.load_weights(workload)
        target, control = (dict(app, disabled_optimizations=[]) for app in workload["apps"][:2])
        targets = [target["app_id"]]
        default = render.render_compose(template, control, weights)
        self.assertIn('--cuda-graph-max-bs-prefill, "8192"', default)
        self.assertIn("--no-enable-decoder-swa-bounded-replay", default)
        profile = dict(name="fast-32k", apps=targets)
        render.check_workload(dict(workload, ds_fast_profile=profile))
        compose = render.render_compose(template, target, weights, ds_fast_profile=profile)
        self.assertIn('--cuda-graph-max-bs-prefill, "32768"', compose)
        self.assertIn("--no-enable-decoder-swa-bounded-replay", compose)
        self.assertEqual(render.render_compose(template, control, weights, ds_fast_profile=profile), default)
        with self.assertRaises(render.RenderError):
            recovery = dict(target, disabled_optimizations=["prefill_graph"])
            render.render_compose(template, recovery, weights, ds_fast_profile=profile)

        for name, apps in (("fast", targets), ("fast-replay", targets), ("fast-32k", []),
                           ("fast-32k", targets * 2), ("fast-32k", ["00" * 20])):
            with self.subTest(name=name, apps=apps), self.assertRaises(render.RenderError):
                render.check_workload(dict(workload, ds_fast_profile=dict(name=name, apps=apps)))

    def test_deepseek_max_combines_disjoint_canary_groups(self):
        workload, template, _ = render.load_workload("deepseek-v4-1-flash-1214")
        weights = render.load_weights(workload)
        app = next(a for a in workload["apps"] if a["app_id"] == render.DS_TIMING_APP)
        app = dict(app, disabled_optimizations=[])

        def settings(name):
            profile = dict(name=name, apps=[app["app_id"]])
            render.check_workload(dict(workload, ds_fast_profile=profile))
            compose = render.render_compose(template, app, weights, ds_fast_profile=profile)
            return dict(re.findall(r'^      (SGLANG_\w+): "([^"\n]+)"$', compose, re.M))

        baseline = settings("fast-32k")
        for key in ("SGLANG_OPT_DSV41_REUSE_PREFILL_COMBINED_INDICES",
                    "SGLANG_OPT_DSV41_SINGLE_PREFILL_CANDIDATE_BUILD"):
            self.assertEqual(baseline[key], "0")
            self.assertEqual(settings("prefill")[key], "1")
        combined = baseline.copy()
        for name in render.DS_CANARY_GROUPS:
            changes = settings(name).items() - baseline.items()
            self.assertTrue(changes)
            for key, value in changes:
                self.assertEqual(combined[key], "0")
                combined[key] = value
        self.assertEqual(combined, settings("max"))
        self.assertEqual(combined["SGLANG_OPT_DSV41_BLOCKWISE_REJECTION"], "0")
        self.assertEqual(combined["SGLANG_OPT_SCHEDULER_SHM_SYNC"], "0")
        self.assertEqual(settings("decode").items() - baseline.items(), {
            ("SGLANG_OPT_DSV41_DSPARK_PREPARE_INPUTS_ONCE", "1"),
            ("SGLANG_OPT_DSV41_DSPARK_MID_FOLD", "1"),
            ("SGLANG_OPT_CUDA_GRAPH_FILL_FAST_PATH", "1"),
        })
        for name in (*render.DS_MAX_PROFILES, *render.DS_CANARY_GROUPS):
            invalid = dict(name=name, apps=[a["app_id"] for a in workload["apps"]])
            with self.subTest(name=name), self.assertRaises(render.RenderError):
                render.check_workload(dict(workload, ds_fast_profile=invalid))
        self.assertEqual(combined["SGLANG_OPT_DSV41_PREFILL_GRAPH_ATTENTION_MAX_TOKENS"], "0")
        for key in ("SGLANG_ENABLE_SPEC_RELAY_FUSED_GATHER", "SGLANG_OPT_DSV41_DSPARK_POST_FOLD",
                    "SGLANG_DSPARK_ENABLE_PACKED_ACCEPT_SNAPSHOT", "SGLANG_OPT_DSV41_POST_FORWARD_CUDA_GRAPH"):
            self.assertEqual(combined[key], "0")
        profile = dict(name="max", apps=sorted(render.DS_MAX_APPS))
        for target in workload["apps"]:
            target = dict(target, disabled_optimizations=[])
            off = render.render_compose(template, target, weights, ds_fast_profile=profile)
            on = render.render_compose(template, target, weights, ds_fast_profile=dict(profile, name="max-replay"))
            if target["app_id"] in render.DS_MAX_APPS:
                self.assertIn("--no-enable-decoder-swa-bounded-replay", off)
                off = off.replace("--no-enable-decoder-swa-bounded-replay", "--enable-decoder-swa-bounded-replay")
            self.assertEqual(on, off)

    def test_deepseek_timing_is_restricted_to_usw17_b(self):
        workload, template, _ = render.load_workload("deepseek-v4-1-flash-1214")
        weights = render.load_weights(workload)
        target = next(app for app in workload["apps"] if app["app_id"] == render.DS_TIMING_APP)
        self.assertEqual(target["domains"], ["deepseek-v4-1-flash-1214-b.usw17-fast.phala.com"])
        self.assertEqual(target["app_compose"]["storage_fs"], "ext4")
        target = dict(target, disabled_optimizations=[])
        profile = dict(name="timing-max", apps=[target["app_id"]])
        render.check_workload(dict(workload, ds_fast_profile=profile))
        timing = render.render_compose(template, target, weights, ds_fast_profile=profile)
        fast = render.render_compose(template, target, weights, ds_fast_profile=dict(profile, name="max"))
        flag = 'SGLANG_LOG_PREFILL_GRAPH_TIMING: "0"'
        self.assertIn(flag, fast)
        self.assertEqual(timing, fast.replace(flag, 'SGLANG_LOG_PREFILL_GRAPH_TIMING: "1"'))
        for app in workload["apps"]:
            if app["app_id"] != target["app_id"]:
                with self.assertRaises(render.RenderError):
                    invalid = dict(profile, apps=[app["app_id"]])
                    render.check_workload(dict(workload, ds_fast_profile=invalid))

    def test_deepseek_recovery_profiles(self):
        name = "deepseek-v4-1-flash-1214"
        workload, template, _ = render.load_workload(name)
        weights = render.load_weights(workload)
        app = workload["apps"][0]

        def engine(disabled):
            compose = render.render_compose(template, dict(app, disabled_optimizations=disabled), weights)
            return render.service_blocks(compose)["sglang-dsv41"]

        normal = engine([])
        variants = {key: engine([key]) for key in render.DS_SWITCHES}
        self.assertEqual(len(set(variants.values()) | {normal}), len(variants) + 1)
        self.assertIn("--lora-backend, triton_v2,", variants["dual_graph"])
        self.assertIn("--lora-backend, triton,", variants["lora_v2"])
        self.assertIn('SGLANG_ENABLE_LORA_DUAL_GRAPH: "0"', variants["lora_v2"])
        recovery = engine(list(render.DS_SWITCHES))
        self.assertIn("--cuda-graph-backend-prefill, disabled", recovery)
        for profile in (normal, recovery):
            self.assertIn('--boundary-reduction, "rs+rsv",', profile)
            self.assertIn("--no-allow-local-media-files", profile)
            self.assertNotIn("--enable-request-time-stats-logging", profile)
            self.assertIn("--enable-metrics", profile)
        self.assertIn("--lora-backend, triton,", recovery)
        self.assertIn('--no-enable-decoder-swa-bounded-replay', recovery)
        self.assertIn('SGLANG_ENABLE_RANK_CONSENSUS_CHECKER: "1"', recovery)
        for switch, env, on, off in (
            ("dual_graph", "SGLANG_ENABLE_LORA_DUAL_GRAPH", "1", "0"),
            ("mhc_mix", "SGLANG_ENABLE_SM103_MHC_MIX", "1", "0"),
            ("fp8_small_m_w8a16", "SGLANG_ENABLE_FP8_SMALL_M_W8A16", "1", "0"),
            ("early_pdl", "SGLANG_OPT_USE_EARLY_PDL_MHC_POST", "1", "0"),
            ("async_readback", "SGLANG_DSPARK_ENABLE_ASYNC_D2H", "1", "0"),
            ("skip_prefilled_inputs", "SGLANG_OPT_DSV41_DSPARK_SKIP_PREFILLED_INPUTS", "1", "0"),
            ("engram_cache", "SGLANG_ENGRAM_DROP_PAGE_CACHE", "auto", "always"),
            ("engram_native_staging", "SGLANG_OPT_ENGRAM_PRIVATE_NATIVE_STAGING", "1", "0"),
            ("parallel_prefault", "SGLANG_ENGRAM_PREFAULT_THREADS", "4", "1"),
        ):
            with self.subTest(switch):
                self.assertIn(f'{env}: "{on}"', normal)
                self.assertIn(f'{env}: "{off}"', recovery)
                self.assertEqual(variants[switch], normal.replace(f'{env}: "{on}"', f'{env}: "{off}"'))

    def test_expected_compose_hashes(self):
        self.assertEqual(sorted(EXPECTED["workloads"]), self.names())
        for name, expected in EXPECTED["workloads"].items():
            with self.subTest(name):
                _, rendered = render.render(name)
                got = sorted(({"kms": app["kms"], "app_id": app["app_id"], "compose_hash": digest}
                              for app, _, _, digest in rendered), key=lambda a: (a["kms"], a["app_id"]))
                self.assertEqual(got, expected)

    def test_models_json_matches_the_workloads(self):
        # A model may be served by several workloads (one per GPU type, say): each model lists all of them.
        models = json.loads((ROOT / "models.json").read_text())["models"]
        served = {}
        for name in self.names():
            for model in json.loads((ROOT / "workloads" / name / "workload.json").read_text())["models"]:
                served.setdefault(model, []).append(name)
        self.assertEqual(models, served)

    def test_measurements(self):
        name = self.names()[0]
        tag = f"{name}/2026-12-01"
        got = render.measurements(name, tag, "c" * 40)
        self.assertEqual((got["schema"], got["release"], got["source_commit"]), (render.MEASUREMENTS_SCHEMA, tag, "c" * 40))
        self.assertTrue(all(image["digest"].startswith("sha256:") for image in got["images"]))
        self.assertEqual([app["compose_hash"] for app in got["apps"]], [digest for *_, digest in render.render(name)[1]])
        self.assertNotIn("kms", got)
        for app in got["apps"]:
            self.assertEqual(set(app), {"app_id", "domains", "allowed_envs", "kms", "compose_hash"})
            self.assertIn(app["kms"]["name"], render.KMS)

    def test_release_notes(self):
        name = self.names()[0]
        measured = render.measurements(name, f"{name}/2026-12-01", "c" * 40)
        notes = render.release_notes(measured)
        for app in measured["apps"]:
            self.assertIn(app["compose_hash"], notes)
            self.assertIn(app["app_id"], notes)

    def test_a_changed_pre_launch_script_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            name = self.names()[0]
            manifests = [str(path.relative_to(ROOT)) for path in (ROOT / "workloads" / name).glob("weights/*.sha256")]
            for relative in (f"workloads/{name}/workload.json", f"workloads/{name}/docker-compose.template.yaml",
                             "tools/check-weights.sh", "tools/prepare-weights.sh", *manifests):
                (Path(tmp) / relative).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / relative).write_text((ROOT / relative).read_text())
            # Pin a script, then change it.
            script = "pre-launch/v0.0.21.sh"
            workload = json.loads((ROOT / f"workloads/{name}/workload.json").read_text())
            workload["pre_launch_script"] = {"file": script, "sha256": render.sha256((ROOT / script).read_text())}
            (Path(tmp) / f"workloads/{name}/workload.json").write_text(json.dumps(workload))
            (Path(tmp) / script).parent.mkdir(parents=True, exist_ok=True)
            (Path(tmp) / script).write_text((ROOT / script).read_text())
            render.render(name, tmp)
            (Path(tmp) / script).write_text((ROOT / script).read_text() + "echo changed\n")
            with self.assertRaises(render.RenderError):
                render.render(name, tmp)


WORKLOAD_V1 = {"schema": "workload/v1", "workload": "demo", "models": ["demo/model"],
               "os_image": {"name": "dstack-0.6.6", "os_image_hash": "0" * 64},
               "app_compose": {"name": "", "allowed_envs": ["TOKEN"]}, "apps": [APP]}


class WorkloadShape(unittest.TestCase):
    def refused(self, workload, text):
        with self.assertRaisesRegex(render.RenderError, text):
            render.check_workload(workload)

    def test_the_demo_passes(self):
        render.check_workload(WORKLOAD_V1)
        render.check_workload(dict(WORKLOAD_V1, apps=[dict(APP, gateway_domain="g.example.com"), ON_CHAIN]))

    def test_unknown_or_missing_keys_are_refused(self):
        self.refused(dict(WORKLOAD_V1, schema="workload/v2"), "schema must be")
        self.refused(dict(WORKLOAD_V1, extra=[]), "keys must be")
        self.refused({k: v for k, v in WORKLOAD_V1.items() if k != "os_image"}, "keys must be")
        self.refused(dict(WORKLOAD_V1, apps=[dict(APP, label="x")]), "each app's keys")
        self.refused(dict(WORKLOAD_V1, apps=[dict(APP, name="")]), "each app's keys")
        self.refused(dict(WORKLOAD_V1, apps=[{k: v for k, v in APP.items() if k != "kms"}]), "each app's keys")

    def test_apps_are_named_by_a_distinct_lowercase_app_id(self):
        self.refused(dict(WORKLOAD_V1, apps=[]), "non-empty")
        for app_id in ("0x" + "00" * 20, "AB" * 20, "00" * 19):
            with self.subTest(app_id):
                self.refused(dict(WORKLOAD_V1, apps=[dict(APP, app_id=app_id)]), "40 lowercase hex")
        # File names carry the app ID alone, so the same ID on two KMSes is refused too.
        self.refused(dict(WORKLOAD_V1, apps=[APP, dict(APP, kms="base")]), "listed twice")

    def test_two_apps_cannot_share_a_loki_source(self):
        first = dict(APP, loki={"source_id": "a" * 32, "cvm_name": "demo-a"})
        second = dict(ON_CHAIN, loki={"source_id": "a" * 32, "cvm_name": "demo-b"})
        self.refused(dict(WORKLOAD_V1, apps=[first, second]), "already used by another app")

    def test_domains_are_a_non_empty_list(self):
        for domains in ([], "a.example.com", [""]):
            with self.subTest(domains):
                self.refused(dict(WORKLOAD_V1, apps=[dict(APP, domains=domains)]), "domains must be")


class CommandLine(unittest.TestCase):
    def test_measurements_refuses_a_bad_tag_or_commit(self):
        name = Workloads().names()[0]
        self.assertEqual(render.main(["measurements", name, "--release", f"{name}/v1.0.0", "--commit", "c" * 40]), 1)
        self.assertEqual(render.main(["measurements", name, "--release", f"{name}/2026-12-01", "--commit", "main"]), 1)


MANIFEST = "".join(f"{c * 64}  {path}\n" for c, path in (("1", "config.json"), ("2", "onnx/model.onnx")))
WEIGHTS_TEMPLATE = """x-image: &image ghcr.io/phala-network/sglang:v1@sha256:%s
services:
  prepare-weights-m:
    image: *image
    labels:
      config-sha256-weights-m: "@CONFIG_SHA256(weights-m)@"
      config-sha256-weights-check: "@CONFIG_SHA256(weights-check)@"
      config-sha256-weights-prepare: "@CONFIG_SHA256(weights-prepare)@"
    entrypoint: [sh, /etc/weights/prepare.sh, m, "@WEIGHTS_REPOSITORY(m)@", "@WEIGHTS_REVISION(m)@", /etc/weights/m.sha256]
    volumes:
      - /var/volatile/dstack/persistent/.cache/huggingface/hub:/hub
    configs:
      - source: weights-m
        target: /etc/weights/m.sha256
      - source: weights-check
        target: /etc/weights/check.sh
      - source: weights-prepare
        target: /etc/weights/prepare.sh
  engine:
    image: *image
    labels:
      config-sha256-weights-m: "@CONFIG_SHA256(weights-m)@"
      config-sha256-weights-check: "@CONFIG_SHA256(weights-check)@"
    entrypoint: [sh, -ec, 'sh /etc/weights/check.sh /etc/weights/m.sha256 @WEIGHTS(m)@ && exec engine "$$@"', engine]
    command: [--model, "@WEIGHTS(m)@"]
    environment:
      HF_HUB_OFFLINE: "1"
      TOKEN: ${TOKEN:?required}
    volumes:
      - /var/volatile/dstack/persistent/.cache:/root/.cache
      - /var/volatile/dstack/persistent/.cache/huggingface/hub:/root/.cache/huggingface/hub:ro
      - /var/volatile/dstack/persistent/.cache/huggingface/hub:/hub:ro
    configs:
      - source: weights-m
        target: /etc/weights/m.sha256
      - source: weights-check
        target: /etc/weights/check.sh
configs:
  weights-m:
    content: |
      @WEIGHTS_MANIFEST(m)@
  weights-check:
    content: |
      @WEIGHTS_SCRIPT(check)@
  weights-prepare:
    content: |
      @WEIGHTS_SCRIPT(prepare)@
""" % ("a" * 64)


class Weights(unittest.TestCase):
    def workload(self, tmp, template=WEIGHTS_TEMPLATE, manifest=MANIFEST):
        root = Path(tmp)
        directory = root / "workloads" / "demo"
        (directory / "weights").mkdir(parents=True)
        (root / "tools").mkdir()
        for script in ("check-weights.sh", "prepare-weights.sh", "kms.json"):
            (root / "tools" / script).write_text((ROOT / "tools" / script).read_text())
        (directory / "weights" / "m.sha256").write_text(manifest)
        (directory / "docker-compose.template.yaml").write_text(template)
        (directory / "workload.json").write_text(json.dumps(dict(
            copy.deepcopy(WORKLOAD_V1), weights={"m": {"repository": "org/model", "revision": "c" * 40,
                                                       "manifest": "weights/m.sha256"}},
            served_models={"demo/model": {"base": "m"}})))
        return root

    def test_a_manifest_follows_the_rules_the_cvm_check_applies(self):
        self.assertEqual(render.manifest_paths(MANIFEST, "m"), ["config.json", "onnx/model.onnx"])
        line = "a" * 64
        for bad in ("", f"{line}  x", f"{line}  /etc/x\n", f"{line}  ../x\n", f"{line}  a/./x\n", f"{line}  a b\n",
                    f"{line} x\n", f"{'A' * 64}  x\n", f"{line}  b\n{line}  a\n", f"{line}  a\n{line}  a\n", f"{line}  a//b\n"):
            with self.subTest(bad=bad), self.assertRaises(render.RenderError):
                render.manifest_paths(bad, "m")

    def test_a_weights_declaration_is_checked(self):
        for weights, text in (({"M": {}}, "names"), ({"m": {"repository": "org/model"}}, "keys"),
                              ({"m": {"repository": "nope", "revision": "c" * 40, "manifest": "weights/m.sha256"}}, "owner/name"),
                              ({"m": {"repository": "o/m", "revision": "main", "manifest": "weights/m.sha256"}}, "40-hex"),
                              ({"m": {"repository": "o/m", "revision": "c" * 40, "manifest": "../m"}}, "weights/m.sha256"),
                              ({}, "non-empty")):
            with self.subTest(text), self.assertRaisesRegex(render.RenderError, text):
                render.check_workload(dict(copy.deepcopy(WORKLOAD_V1), weights=weights))

    def test_a_served_models_declaration_is_checked(self):
        weights = {name: {"repository": "o/m", "revision": "c" * 40, "manifest": f"weights/{name}.sha256"}
                   for name in ("m", "a")}
        render.check_workload(dict(copy.deepcopy(WORKLOAD_V1), weights=weights,
                                   served_models={"o/m": {"base": "m"}, "o/m:a": {"base": "m", "adapter": "a"}}))
        for fields in ({"weights": weights}, {"served_models": {"o/m": {"base": "m"}}},
                       {"weights": weights, "served_models": {"o/m": {"adapter": "a"}}},
                       {"weights": weights, "served_models": {"o/m": {"base": "x"}}}):
            with self.subTest(fields), self.assertRaises(render.RenderError):
                render.check_workload(dict(copy.deepcopy(WORKLOAD_V1), **fields))

    def test_the_placeholders_fill_the_directory_the_manifest_and_the_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.workload(tmp)
            workload, rendered = render.render("demo", root)
            ((_, compose, _, _),) = rendered
            directory = "/hub/models--org--model/snapshots/" + "c" * 40
            self.assertIn(f"exec engine \"$$@\"", compose)
            self.assertIn(f"[--model, \"{directory}\"]", compose)
            self.assertIn('"org/model", "' + "c" * 40 + '"', compose)
            self.assertEqual(render.config_content(compose, "weights-m"), MANIFEST)
            # The scripts' $ reach the container as $: Compose reads $$ back as $.
            script = (ROOT / "tools" / "check-weights.sh").read_text()
            self.assertEqual(render.config_content(compose, "weights-check").replace("$$", "$"), script)
            self.assertEqual(render.weights_problems("demo", compose, render.load_weights(workload, root)), [])

    def test_only_a_changed_manifest_changes_the_compose_hash_and_keeps_the_snapshot(self):
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            _, ((_, first, _, a),) = render.render("demo", self.workload(one))
            _, ((_, second, _, b),) = render.render("demo", self.workload(two, manifest=MANIFEST.replace("1" * 64, "3" * 64)))
            self.assertNotEqual(a, b)  # the manifest is in the compose
            snapshots = r"/hub/models--[^/]+/snapshots/[0-9a-f]{40}"
            self.assertEqual(re.findall(snapshots, first), re.findall(snapshots, second))  # same revision, same snapshot

    def test_the_weights_rules_refuse_what_would_let_unchecked_files_load(self):
        cases = {
            "writable;": WEIGHTS_TEMPLATE.replace("huggingface/hub:/hub:ro", "huggingface/hub:/hub"),
            "without /var/volatile/dstack/persistent/.cache/huggingface/hub:/root/.cache/huggingface/hub:ro":
                WEIGHTS_TEMPLATE.replace("      - /var/volatile/dstack/persistent/.cache/huggingface/hub:/root/.cache/huggingface/hub:ro\n", ""),
            "must mount /var/volatile/dstack/persistent/.cache/huggingface/hub:/hub and nothing else":
                WEIGHTS_TEMPLATE.replace("      - /var/volatile/dstack/persistent/.cache/huggingface/hub:/hub\n    configs:",
                                         "      - /var/volatile/dstack/persistent/.cache:/cache\n    configs:"),
            "without `sh /etc/weights/check.sh": WEIGHTS_TEMPLATE.replace("sh /etc/weights/check.sh /etc/weights/m.sha256 @WEIGHTS(m)@ && ", ""),
            "in its entrypoint": WEIGHTS_TEMPLATE.replace("@WEIGHTS(m)@ && exec", "@WEIGHTS(m)@ --structure-only && exec"),
            "HF_HUB_OFFLINE": WEIGHTS_TEMPLATE.replace('      HF_HUB_OFFLINE: "1"\n', ""),
            "revision:": WEIGHTS_TEMPLATE.replace("services:", 'x-model:\n  revision: "' + "d" * 40 + '"\nservices:'),
            "no prepare-weights-m": WEIGHTS_TEMPLATE.replace("prepare-weights-m:", "fetch-m:"),
            "engine must mount config weights-check at /etc/weights/check.sh":
                WEIGHTS_TEMPLATE.replace("        target: /etc/weights/check.sh\nconfigs:", "        target: /tmp/check.sh\nconfigs:"),
            "engine must carry the label config-sha256-weights-m with that config's SHA-256":
                WEIGHTS_TEMPLATE.replace('weights-m: "@CONFIG_SHA256(weights-m)@"\n      config-sha256-weights-check: "@CONFIG_SHA256(weights-check)@"\n    entrypoint: [sh, -ec',
                                         'weights-m: "@CONFIG_SHA256(weights-check)@"\n      config-sha256-weights-check: "@CONFIG_SHA256(weights-check)@"\n    entrypoint: [sh, -ec'),
            "engine must carry the label config-sha256-weights-check":
                WEIGHTS_TEMPLATE.replace('      config-sha256-weights-check: "@CONFIG_SHA256(weights-check)@"\n    entrypoint: [sh, -ec', "    entrypoint: [sh, -ec"),
            "prepare-weights-m must mount config weights-prepare at /etc/weights/prepare.sh":
                WEIGHTS_TEMPLATE.replace("      - source: weights-prepare\n        target: /etc/weights/prepare.sh\n", ""),
            "config weights-check is not tools/check-weights.sh":
                WEIGHTS_TEMPLATE.replace("      @WEIGHTS_SCRIPT(check)@", "      echo ok"),
        }
        for expected, template in cases.items():
            with self.subTest(expected), tempfile.TemporaryDirectory() as tmp:
                root = self.workload(tmp, template=template)
                workload, rendered = render.render("demo", root)
                found = render.problems(workload, rendered, POLICY, root)
                self.assertTrue(any(expected in problem for problem in found), found)

    def test_a_release_lists_weights_and_its_three_manifests_agree(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out:
            root = self.workload(tmp)
            measured = render.measurements("demo", "demo/2026-12-01", "c" * 40, root)
            self.assertNotIn("model_revisions", measured)
            self.assertEqual(measured["weights"], {"m": {"repository": "org/model", "revision": "c" * 40, "manifest": "weights.m.sha256",
                                                         "manifest_sha256": hashlib.sha256(MANIFEST.encode()).hexdigest()}})
            self.assertEqual(measured["served_models"], {"demo/model": {"base": "m"}})
            self.assertIn("| m | org/model |", render.release_notes(measured))
            _, rendered = render.render("demo", root)
            for app, _, app_compose, _ in rendered:
                (Path(out) / f"app-compose.{app['app_id']}.json").write_bytes(app_compose)
            (Path(out) / "weights.m.sha256").write_text(MANIFEST)
            render.check_release(out, measured)
            for changed in (MANIFEST + MANIFEST, MANIFEST.replace("\n", "\r\n")):  # CRLF reads back the same as text
                (Path(out) / "weights.m.sha256").write_bytes(changed.encode())
                with self.subTest(changed=changed), self.assertRaisesRegex(render.RenderError, "does not have the SHA-256"):
                    render.check_release(out, measured)


if __name__ == "__main__":
    unittest.main()
