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
# The compose hash each CVM must render to at this commit. A change to a compose changes them in the same pull
# request, so a hash never moves without someone writing the new value down.
EXPECTED = json.loads((TESTDATA / "expected_compose_hashes.json").read_text())
POLICY = json.loads((ROOT / "tools" / "policy.json").read_text())

CVM = {"cvm": "usw9-aa", "name": "demo-usw9-aa", "app_id": "00" * 20, "vm_uuid": "11111111-2222-3333-4444-555555555555",
       "domains": ["demo.usw9-aa.example.com"], "allowed_envs": ["TOKEN"]}
TEMPLATE = """# @CVM@ demo
x-image: &image ghcr.io/phala-network/sglang:v1@sha256:%s
x-model:
  revision: &revision "%s"
services:
  app:
    image: *image
    labels:
      config-sha256: @CONFIG_SHA256(app-config)@
    environment:
      DOMAIN: demo.@CVM@.example.com
      TOKEN: ${TOKEN:?required}
configs:
  app-config:
    content: |
      uuid = "@CVM_UUID@"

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
        compose = render.render_compose(TEMPLATE, CVM)
        self.assertIn("# usw9-aa demo", compose)
        self.assertIn("DOMAIN: demo.usw9-aa.example.com", compose)
        content = 'uuid = "11111111-2222-3333-4444-555555555555"\n\nend = true\n'
        self.assertEqual(render.config_content(compose, "app-config"), content)
        self.assertIn("config-sha256: " + hashlib.sha256(content.encode()).hexdigest(), compose)
        self.assertNotRegex(compose, r"@[A-Z_]+")

    def test_refuses_what_it_cannot_fill(self):
        for bad in ("@CVM(x)@", "@CONFIG_SHA256@", "@CONFIG_SHA256(missing)@", "@REGION@"):
            with self.subTest(bad), self.assertRaises(render.RenderError):
                render.render_compose(TEMPLATE + f"# {bad}\n", CVM)

    def test_each_origin_binds_its_own_logging_destination(self):
        template = TEMPLATE.replace('end = true', 'source = "@LOKI_SOURCE_ID@"\n      origin = "@DOMAIN@"')
        for digit, domain in (("a", "a.example.org"), ("b", "b.example.org")):
            cvm = dict(CVM, domains=[domain], loki_source_id=digit * 32)
            result = render.render_compose(template, cvm)
            content = render.config_content(result, "app-config")
            self.assertIn(f'source = "{digit * 32}"\norigin = "{domain}"', content)
            self.assertIn(render.sha256(content), result)
        for domain in ("a.example.org\nselector", "a.example.org/path"):
            with self.assertRaises(render.RenderError):
                render.render_compose("@DOMAIN@", dict(CVM, domains=[domain]))
        with self.assertRaises(render.RenderError):
            render.render_compose("@DOMAIN@", dict(CVM, domains=["a.example.org", "b.example.org"]))
        with self.assertRaises(render.RenderError):
            render.render_compose("@LOKI_SOURCE_ID@", dict(CVM, loki_source_id="https://other.example"))

    def test_a_digest_is_not_a_placeholder(self):
        self.assertIn("@sha256:" + "a" * 64, render.render_compose(TEMPLATE, CVM))


class Policy(unittest.TestCase):
    def setUp(self):
        self.workload = {"workload": "demo", "app_compose": dict(POLICY["required_app_compose"]),
                         "pre_launch_script": {"file": "x", "sha256": "0" * 64}}

    def found(self, template=TEMPLATE, cvm=CVM, workload=None):
        compose = render.render_compose(template, cvm)
        return render.problems(workload or self.workload, [(cvm, compose, b"", "")], POLICY)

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
                self.assertTrue(any(text in p for p in self.found(cvm=dict(CVM, allowed_envs=envs))))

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
        self.assertTrue(any("pre_launch_script" in p for p in found))

    def test_domain_must_appear(self):
        self.assertTrue(any("does not appear" in p for p in self.found(cvm=dict(CVM, domains=["other.example.com"]))))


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
                self.assertEqual({cvm["cvm"]: digest for cvm, _, _, digest in rendered}, expected)

    def test_models_json_matches_the_workloads(self):
        models = json.loads((ROOT / "models.json").read_text())["models"]
        served = {model: name for name in self.names()
                  for model in json.loads((ROOT / "workloads" / name / "workload.json").read_text())["models"]}
        self.assertEqual(models, served)

    def test_measurements(self):
        name = self.names()[0]
        tag = f"{name}/2026-12-01"
        got = render.measurements(name, tag, "c" * 40)
        self.assertEqual((got["schema"], got["release"], got["source_commit"]), (render.MEASUREMENTS_SCHEMA, tag, "c" * 40))
        self.assertTrue(all(image["digest"].startswith("sha256:") for image in got["images"]))
        self.assertEqual([cvm["compose_hash"] for cvm in got["cvms"]], [digest for *_, digest in render.render(name)[1]])

    def test_release_notes(self):
        name = self.names()[0]
        measured = render.measurements(name, f"{name}/2026-12-01", "c" * 40)
        notes = render.release_notes(measured)
        for cvm in measured["cvms"]:
            self.assertIn(cvm["compose_hash"], notes)

    def test_pinned_disabled_input_reproduces_cloud_omission(self):
        pin = {"file": "pre-launch/disabled", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
        workload = {"workload": "demo", "cvms": [CVM], "pre_launch_script": pin,
                    "app_compose": dict(POLICY["required_app_compose"])}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / "workloads/demo"
            directory.mkdir(parents=True)
            (directory / "workload.json").write_text(json.dumps(workload))
            (directory / "docker-compose.template.yaml").write_text(TEMPLATE)
            script = root / pin["file"]
            script.parent.mkdir()
            script.write_bytes((ROOT / pin["file"]).read_bytes())
            _, rendered = render.render("demo", root)
            self.assertNotIn("pre_launch_script", json.loads(rendered[0][2]))
            self.assertEqual(render.problems(workload, rendered, POLICY), [])
            script.write_bytes(b"\n")
            with self.assertRaises(render.RenderError):
                render.render("demo", root)

    def test_a_changed_pre_launch_script_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            name = self.names()[0]
            for relative in (f"workloads/{name}/workload.json", f"workloads/{name}/docker-compose.template.yaml"):
                (Path(tmp) / relative).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / relative).write_text((ROOT / relative).read_text())
            script = json.loads((ROOT / f"workloads/{name}/workload.json").read_text())["pre_launch_script"]["file"]
            (Path(tmp) / script).parent.mkdir(parents=True, exist_ok=True)
            (Path(tmp) / script).write_text((ROOT / script).read_text() + "echo changed\n")
            with self.assertRaises(render.RenderError):
                render.render(name, tmp)


class CommandLine(unittest.TestCase):
    def test_yaml_asset_bytes_equal_the_measured_compose_on_every_platform(self):
        name = Workloads().names()[0]
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(render.main(["render", name, "--out", tmp]), 0)
            for manifest in (Path(tmp) / name).glob("app-compose.*.json"):
                short = manifest.name[len("app-compose."):-len(".json")]
                yaml = manifest.with_name(f"docker-compose.{short}.yaml")
                self.assertEqual(yaml.read_bytes(), json.loads(manifest.read_bytes())["docker_compose_file"].encode())

    def test_measurements_refuses_a_bad_tag_or_commit(self):
        name = Workloads().names()[0]
        self.assertEqual(render.main(["measurements", name, "--release", f"{name}/v1.0.0", "--commit", "c" * 40]), 1)
        self.assertEqual(render.main(["measurements", name, "--release", f"{name}/2026-12-01", "--commit", "main"]), 1)


if __name__ == "__main__":
    unittest.main()
