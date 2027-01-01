"""Offline checks of weights.py. Run: python3 -m unittest discover -s tools"""
import hashlib
import json
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render
import weights

ROOT = Path(__file__).resolve().parent.parent
REVISION = "c" * 40
SMALL = b'{"hidden_size": 384}\n'
LARGE_SHA256 = "6" * 64


def hub(files):
    """A fetch that answers like Hugging Face for org/model at REVISION: `files` maps a path to bytes (stored in git)
    or to a SHA-256 (stored in LFS)."""
    def fetch(url, data=None, timeout=None):
        if "/paths-info/" in url:
            asked = json.loads(data)["paths"]
            return json.dumps([{"type": "file", "path": path,
                                **({"lfs": {"oid": files[path], "size": 1}} if isinstance(files[path], str) else {})}
                               for path in asked if path in files]).encode()
        path = url.split(f"/resolve/{REVISION}/", 1)[1]
        return files[path]
    return fetch


class HubRedirect(unittest.TestCase):
    def test_renamed_repository_keeps_paths_and_pinned_revision(self):
        url = f"https://huggingface.co/api/models/org/old/paths-info/{REVISION}"
        request = urllib.request.Request(url, data=b'{"paths":["config.json"]}',
                                         headers={"Content-Type": "application/json"})
        redirect = weights._HubRedirect().redirect_request
        target = url.replace("/old/", "/new/")
        for code in (307, 308):
            moved = redirect(request, None, code, "", {}, target)
            self.assertEqual((moved.full_url, moved.get_method(), moved.data), (target, "POST", request.data))
            self.assertEqual(moved.get_header("Content-type"), "application/json")
        for invalid in (target.replace(".co/", ".co.invalid/"), target.replace(REVISION, "main"),
                        target.replace("https:", "http:")):
            with self.assertRaisesRegex(render.RenderError, "paths-info redirect"):
                redirect(request, None, 307, "", {}, invalid)


class Manifest(unittest.TestCase):
    def test_lfs_files_use_the_stated_sha256_and_others_are_hashed(self):
        fetch = hub({"config.json": SMALL, "onnx/model.onnx": LARGE_SHA256})
        text = weights.manifest("org/model", REVISION, ["onnx/model.onnx", "config.json"], fetch)
        self.assertEqual(text, f"{hashlib.sha256(SMALL).hexdigest()}  config.json\n{LARGE_SHA256}  onnx/model.onnx\n")

    def test_a_path_the_revision_does_not_hold_is_refused(self):
        with self.assertRaisesRegex(render.RenderError, "has no file missing.json"):
            weights.manifest("org/model", REVISION, ["missing.json"], hub({}))

    def test_a_path_twice_is_refused(self):
        with self.assertRaisesRegex(render.RenderError, "twice"):
            weights.manifest("org/model", REVISION, ["a", "a"], hub({"a": SMALL}))


class Check(unittest.TestCase):
    def workload(self, tmp, manifest):
        root = Path(tmp)
        directory = root / "workloads" / "demo"
        (directory / "weights").mkdir(parents=True)
        (directory / "weights" / "m.sha256").write_text(manifest)
        (directory / "docker-compose.template.yaml").write_text("services: {}\n")
        (directory / "workload.json").write_text(json.dumps({
            "schema": "workload/v1", "workload": "demo", "models": ["demo/m"],
            "os_image": {"name": "dstack-0.6.7", "os_image_hash": "0" * 64}, "app_compose": {"name": ""},
            "apps": [{"app_id": "0" * 40, "kms": "phala", "domains": ["d.example.com"]}],
            "weights": {"m": {"repository": "org/model", "revision": REVISION, "manifest": "weights/m.sha256"}},
            "served_models": {"demo/m": {"base": "m"}}}))
        return root

    def test_a_manifest_that_matches_passes_and_one_that_does_not_names_the_file(self):
        fetch = hub({"config.json": SMALL, "onnx/model.onnx": LARGE_SHA256})
        good = f"{hashlib.sha256(SMALL).hexdigest()}  config.json\n{LARGE_SHA256}  onnx/model.onnx\n"
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(weights.check("demo", self.workload(tmp, good), fetch), [])
        with tempfile.TemporaryDirectory() as tmp:
            found = weights.check("demo", self.workload(tmp, good.replace(LARGE_SHA256, "7" * 64)), fetch)
            self.assertEqual(len(found), 1)
            self.assertIn("onnx/model.onnx is 777777777777", found[0])

    def test_every_declared_manifest_in_the_repository_is_well_formed(self):
        for path in (ROOT / "workloads").glob("*/weights/*.sha256"):
            with self.subTest(str(path.relative_to(ROOT))):
                render.manifest_paths(path.read_text(), path.name)


if __name__ == "__main__":
    unittest.main()
