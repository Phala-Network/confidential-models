"""Offline checks of render.py. Run: python3 -m unittest discover -s tools"""
import copy
import hashlib
import json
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

    def test_domain_needs_exactly_one(self):
        for domains in ([], ["a.example.com", "b.example.com"]):
            with self.subTest(domains), self.assertRaisesRegex(render.RenderError, "exactly one domain"):
                render.render_compose(TEMPLATE, dict(APP, domains=domains))
        # Several domains are fine for a template that does not use @DOMAIN@.
        two = dict(APP, domains=["a.example.com", "b.example.com"])
        render.render_compose(TEMPLATE.replace("@DOMAIN@", "a.example.com b.example.com"), two)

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
            for relative in (f"workloads/{name}/workload.json", f"workloads/{name}/docker-compose.template.yaml"):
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

    def test_domains_are_a_non_empty_list(self):
        for domains in ([], "a.example.com", [""]):
            with self.subTest(domains):
                self.refused(dict(WORKLOAD_V1, apps=[dict(APP, domains=domains)]), "domains must be")


class CommandLine(unittest.TestCase):
    def test_measurements_refuses_a_bad_tag_or_commit(self):
        name = Workloads().names()[0]
        self.assertEqual(render.main(["measurements", name, "--release", f"{name}/v1.0.0", "--commit", "c" * 40]), 1)
        self.assertEqual(render.main(["measurements", name, "--release", f"{name}/2026-12-01", "--commit", "main"]), 1)


if __name__ == "__main__":
    unittest.main()
