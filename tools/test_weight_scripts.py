"""Run tools/prepare-weights.sh and tools/check-weights.sh on a cache in a temporary directory, with a stand-in for
curl that serves files from a local directory. Needs GNU coreutils (as in the CVM's images and on CI); skipped
where `sha256sum` is missing. Run: python3 -m unittest discover -s tools"""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
REPOSITORY = "org/model"
REVISION = "c" * 40
OTHER = "d" * 40
FILES = {"config.json": b'{"hidden_size": 384}\n', "onnx/model.onnx": b"weights" * 1000}
MANIFEST = "".join(f"{hashlib.sha256(FILES[path]).hexdigest()}  {path}\n" for path in sorted(FILES))
FAKE_CURL = """#!/bin/sh
# curl ... -o OUT URL: copy SERVE/<path after /resolve/<revision>/> to OUT; fail if absent.
echo "$*" >> "$SERVE/.options"
out= url=
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift 2;; -*) shift;; *) url=$1; shift;; esac; done
echo "$url" >> "$SERVE/.requests"
if [ -n "${SLOW-}" ]; then  # record how many downloads run at once
  mkdir -p "$SERVE/.active"; touch "$SERVE/.active/$$"; sleep 0.3
  ls "$SERVE/.active" | wc -l >> "$SERVE/.concurrency"; rm "$SERVE/.active/$$"
fi
cp "$SERVE/${url#*/resolve/*/}" "$out"
"""


@unittest.skipUnless(shutil.which("sha256sum"), "needs GNU coreutils")
class Scripts(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.hub, self.serve, self.bin = self.tmp / "hub", self.tmp / "serve", self.tmp / "bin"
        for directory in (self.hub, self.serve, self.bin):
            directory.mkdir()
        for path, data in FILES.items():
            (self.serve / path).parent.mkdir(parents=True, exist_ok=True)
            (self.serve / path).write_bytes(data)
        (self.bin / "curl").write_text(FAKE_CURL)
        (self.bin / "curl").chmod(0o755)
        self.manifest = self.tmp / "m.sha256"
        self.manifest.write_text(MANIFEST)
        self.model = self.hub / "models--org--model"
        self.snapshot = self.model / "snapshots" / REVISION

    def run_script(self, *args, **env_extra):
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", SERVE=str(self.serve), **env_extra)
        return subprocess.run(["sh", *map(str, args)], env=env, capture_output=True, text=True)

    def prepare(self, **env_extra):
        # The script as shipped, with its two fixed paths pointed at this test's cache and check script.
        text = (TOOLS / "prepare-weights.sh").read_text()
        for line, value in (("hub=/hub\n", f"hub={self.hub}\n"), ("check=/etc/weights/check.sh\n", f"check={TOOLS / 'check-weights.sh'}\n")):
            self.assertEqual(text.count(line), 1)
            text = text.replace(line, value)
        script = self.tmp / "prepare-weights.sh"
        script.write_text(text)
        return self.run_script(script, "m", REPOSITORY, REVISION, self.manifest, **env_extra)

    def check(self, **env_extra):
        return self.run_script(TOOLS / "check-weights.sh", self.manifest, self.snapshot, **env_extra)

    def requests(self):
        path = self.serve / ".requests"
        return path.read_text().split() if path.exists() else []

    def test_a_first_run_builds_a_checked_snapshot_and_its_ref(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("weights published", result.stdout)
        self.assertEqual((self.model / "refs" / REVISION).read_text(), REVISION)
        self.assertTrue((self.snapshot / "onnx" / "model.onnx").is_symlink())
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(len(self.requests()), 2)
        for options in (self.serve / ".options").read_text().splitlines():
            for flag in ("--retry 30", "--retry-all-errors", "--retry-delay 5", "--connect-timeout 30",
                         "--speed-limit 1048576", "--speed-time 120"):
                self.assertIn(f" {flag} ", f" {options} ")
        again = self.prepare()
        self.assertIn("weights ready", again.stdout)
        self.assertEqual(len(self.requests()), 2)  # nothing downloaded twice
        self.assertEqual(sorted(p.name for p in (self.model / "snapshots").iterdir()), [REVISION])

    def test_another_prepare_creates_the_model_directory_first(self):
        # A second prepare creates the directory between the first one's directory check and mkdir.
        real_mkdir = shutil.which("mkdir")
        mkdir = self.bin / "mkdir"
        mkdir.write_text(f'#!/bin/sh\n"{real_mkdir}" -p "{self.model}" || exit 1\nexec "{real_mkdir}" "$@"\n')
        mkdir.chmod(0o755)
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.check().returncode, 0)

    def test_the_check_binds_the_ref_to_the_snapshot_and_prepare_repairs_it_without_downloading(self):
        self.prepare()
        ref = self.model / "refs" / REVISION
        for broken in ("missing", OTHER, REVISION + "\n"):
            with self.subTest(ref=broken):
                ref.unlink()
                if broken != "missing":
                    ref.write_text(broken)
                result = self.check()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("refs/" + REVISION, result.stderr)
                self.assertIn("weights ready", self.prepare().stdout)  # the ref is rewritten; the snapshot kept
                self.assertEqual(self.check().returncode, 0)
        self.assertEqual(len(self.requests()), 2)

    def test_only_prepare_may_check_an_unpublished_directory(self):
        self.prepare()
        staged = self.snapshot.with_name(f".new-{REVISION}")
        self.snapshot.rename(staged)
        check = [TOOLS / "check-weights.sh", self.manifest, staged]
        self.assertNotEqual(self.run_script(*check).returncode, 0)
        self.assertEqual(self.run_script(*check, "--structure-only").returncode, 0)
        (self.model / "refs" / REVISION).write_text(OTHER)
        self.assertNotEqual(self.run_script(*check, "--structure-only").returncode, 0)
        (self.model / "refs" / REVISION).write_text(REVISION)
        self.snapshot.symlink_to(staged, target_is_directory=True)
        self.assertNotEqual(self.check().returncode, 0)

    def test_retry_removes_its_partial_download_and_preserves_other_revisions(self):
        self.prepare()
        work = self.model / f".prepare-{REVISION}"
        work.mkdir()
        (work / "file").write_bytes(b"partial download")
        others = [self.model / f".prepare-{OTHER}",
                  self.snapshot.with_name(f".new-{OTHER}"), self.snapshot.with_name(f".old-{OTHER}")]
        for directory in others:
            directory.mkdir()
            (directory / "in-progress").write_bytes(b"keep")
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(work.exists())
        self.assertEqual(len(self.requests()), 2)
        for directory in others:
            self.assertEqual((directory / "in-progress").read_bytes(), b"keep")

    def test_a_cache_hit_hashes_the_manifest_in_prepare_and_the_files_at_engine_start(self):
        self.prepare()
        calls = self.tmp / "sha-calls"
        spy = self.bin / "sha256sum"
        real_sha256sum = shutil.which("sha256sum")
        spy.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{calls}"\nexec "{real_sha256sum}" "$@"\n')
        spy.chmod(0o755)
        self.assertIn("weights ready", self.prepare().stdout)
        self.assertEqual(calls.read_text().splitlines(), [str(self.manifest)])
        self.assertEqual(self.check().returncode, 0)
        self.assertIn("--check", calls.read_text().splitlines()[1])
        self.assertEqual(len(self.requests()), 2)

    def test_parallel_check_requires_every_shard(self):
        lines = []
        for i in range(8):
            path = f"part-{i}.bin"
            data = bytes([i]) * 1024
            (self.serve / path).write_bytes(data)
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {path}\n")
        self.manifest.write_text("".join(lines))
        self.assertEqual(self.prepare().returncode, 0)
        spy = self.bin / "sha256sum"
        spy.write_text(f'''#!/bin/sh
touch "$SERVE/active-$$"
sleep 0.1
(set -- "$SERVE"/active-*; echo "$#" >> "$SERVE/.checks")
rm "$SERVE/active-$$"
exec "{shutil.which('sha256sum')}" "$@"
''')
        spy.chmod(0o755)
        # The engine's OpenMP settings must not serialize the weight check.
        result = self.check(OMP_NUM_THREADS="1", OMP_THREAD_LIMIT="1")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
        self.assertGreater(max(map(int, (self.serve / ".checks").read_text().split())), 1)
        spy.unlink()
        shard = self.snapshot / "part-3.bin"
        shard.write_bytes(b"corrupt")
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(shard.name, result.stdout + result.stderr)
        shard.unlink()
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not hold exactly the files", result.stderr)

    def test_xargs_failure_blocks_startup(self):
        self.assertEqual(self.prepare().returncode, 0)
        xargs = self.bin / "xargs"
        xargs.write_text("#!/bin/sh\nexit 1\n")
        xargs.chmod(0o755)
        self.assertNotEqual(self.check().returncode, 0)

    def test_content_corruption_blocks_the_engine_until_it_uses_a_fresh_cache(self):
        self.prepare()
        entry = self.snapshot / "config.json"
        entry.write_bytes(b"!" + FILES["config.json"][1:])  # same size, same path, different bytes
        self.assertIn("weights ready", self.prepare().stdout)
        self.assertEqual(len(self.requests()), 2)
        checked = self.check()
        self.assertNotEqual(checked.returncode, 0)
        self.assertIn("does not match", checked.stderr)
        self.hub.rename(self.tmp / "original-hub")  # a replacement CVM starts with an empty cache
        self.hub.mkdir()
        self.assertIn("weights published", self.prepare().stdout)
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(len(self.requests()), 4)

    def test_prepare_repairs_snapshot_structure_and_fetches_only_missing_blobs(self):
        self.prepare()
        (self.snapshot / "onnx" / "model.onnx").unlink()  # its blob can be reused
        (self.snapshot / "config.json").resolve().unlink()  # its blob must be fetched
        (self.snapshot / "extra").touch()
        self.assertNotEqual(self.check().returncode, 0)
        self.assertIn("weights published", self.prepare().stdout)
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(len(self.requests()), 3)
        self.assertTrue(self.requests()[-1].endswith("/config.json"))

    def test_links_must_stay_in_the_models_blobs(self):
        self.prepare()
        outside = self.tmp / "outside"
        outside.write_bytes(FILES["config.json"])
        link = self.snapshot / "config.json"
        link.unlink()
        link.symlink_to(outside)
        self.assertIn("points outside", self.check().stderr)
        link.unlink()
        link.write_bytes(FILES["config.json"])
        self.assertIn("is not a link", self.check().stderr)

    def test_the_snapshot_path_and_the_models_blobs_and_refs_may_not_be_links(self):
        self.prepare()
        (self.tmp / "via").symlink_to(self.hub, target_is_directory=True)
        via = self.tmp / "via" / self.snapshot.relative_to(self.hub)
        self.assertIn("without links", self.run_script(TOOLS / "check-weights.sh", self.manifest, via).stderr)
        for name in ("blobs", "refs"):
            with self.subTest(directory=name):
                moved = self.tmp / f"elsewhere-{name}"
                (self.model / name).rename(moved)
                (self.model / name).symlink_to(moved, target_is_directory=True)
                self.assertIn("must not be a link" if name == "refs" else "not a link", self.check().stderr)
                (self.model / name).unlink()
                moved.rename(self.model / name)
        self.assertEqual(self.check().returncode, 0)

    def test_prepare_writes_nothing_through_a_link_to_or_in_the_model_directory(self):
        self.prepare()
        elsewhere = self.tmp / "elsewhere"
        for name in ("", "refs", "snapshots", "blobs"):
            with self.subTest(directory=name or "model"):
                linked = self.model / name if name else self.model
                linked.rename(elsewhere)
                linked.symlink_to(elsewhere, target_is_directory=True)
                (elsewhere / "marker").write_bytes(b"keep")
                before = sorted(str(path) for path in elsewhere.rglob("*"))
                result = self.prepare()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("must not be a link", result.stderr)
                self.assertEqual(sorted(str(path) for path in elsewhere.rglob("*")), before)
                (elsewhere / "marker").unlink()
                linked.unlink()
                elsewhere.rename(linked)
        self.hub.rename(elsewhere)
        self.hub.symlink_to(elsewhere, target_is_directory=True)
        self.assertIn("reached without links", self.prepare().stderr)
        self.hub.unlink()
        elsewhere.rename(self.hub)
        self.assertIn("weights ready", self.prepare().stdout)
        self.assertEqual(len(self.requests()), 2)

    def test_missing_blobs_download_in_parallel_and_a_shared_blob_downloads_once(self):
        files = {f"part-{i}.bin": b"%d" % i * 100 for i in range(12)} | {"copy.bin": b"0" * 100}
        for path, data in files.items():
            (self.serve / path).write_bytes(data)
        self.manifest.write_text("".join(f"{hashlib.sha256(files[p]).hexdigest()}  {p}\n" for p in sorted(files)))
        result = self.prepare(SLOW="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.requests()), 12)  # copy.bin and part-0.bin share a blob
        self.assertGreater(max(map(int, (self.serve / ".concurrency").read_text().split())), 1)
        self.assertLessEqual(max(map(int, (self.serve / ".concurrency").read_text().split())), 8)
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual((self.snapshot / "copy.bin").read_bytes(), b"0" * 100)

    def test_a_failed_download_publishes_nothing(self):
        (self.serve / "config.json").unlink()
        result = self.prepare()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("downloading config.json", result.stderr)
        self.assertEqual(list((self.model / "snapshots").iterdir()), [])
        self.assertFalse((self.model / f".prepare-{REVISION}").exists())
        self.assertEqual([p.name for p in (self.model / "blobs").iterdir()], [hashlib.sha256(FILES["onnx/model.onnx"]).hexdigest()])

    def test_a_new_snapshot_that_fails_leaves_the_old_one_in_place(self):
        self.prepare()
        (self.snapshot / "config.json").resolve().unlink()  # the old snapshot needs a rebuild
        (self.serve / "config.json").write_bytes(b"not what the manifest says")  # and the rebuild cannot succeed
        before = sorted(str(p.relative_to(self.snapshot)) for p in self.snapshot.rglob("*"))
        result = self.prepare()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not have the SHA-256", result.stderr)
        self.assertEqual(sorted(str(p.relative_to(self.snapshot)) for p in self.snapshot.rglob("*")), before)
        self.assertEqual([p.name for p in (self.model / "snapshots").iterdir()], [REVISION])  # no leftovers
        self.assertFalse((self.model / f".prepare-{REVISION}").exists())

    def test_a_run_stopped_between_the_two_renames_is_finished_by_the_next(self):
        self.prepare()
        snapshots = self.model / "snapshots"
        self.snapshot.rename(snapshots / f".old-{REVISION}")  # as if stopped after moving the old snapshot away
        shutil.copytree(snapshots / f".old-{REVISION}", snapshots / f".new-{REVISION}", symlinks=True)
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("weights ready", result.stdout)
        self.assertEqual([p.name for p in snapshots.iterdir()], [REVISION])
        self.assertEqual(self.check().returncode, 0)
        self.assertEqual(len(self.requests()), 2)  # restored the previous snapshot without downloading

    def test_a_snapshot_written_by_hugging_face_tools_is_kept(self):
        # hf download names a small file's blob by its git SHA-1 and writes no ref for a commit revision.
        (self.model / "blobs").mkdir(parents=True)
        self.snapshot.mkdir(parents=True)
        for path, data in FILES.items():
            name = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() if path.endswith(".json") else hashlib.sha256(data).hexdigest()
            (self.model / "blobs" / name).write_bytes(data)
            target = self.snapshot / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(Path("../" * (path.count("/") + 2)) / "blobs" / name)
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("weights ready", result.stdout)
        self.assertEqual(self.requests(), [])
        self.assertEqual((self.model / "refs" / REVISION).read_text(), REVISION)
        self.assertEqual(self.check().returncode, 0)

    def test_deepseek_reuses_blobs_from_dstack_shared_cache(self):
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.serve / ".requests").unlink()
        blob = (self.snapshot / "onnx/model.onnx").resolve()
        shared_digest = "a" * 64  # The shared store uses a key separate from the manifest digest.
        shared = self.hub / "blobs" / shared_digest[:2] / shared_digest
        shared.parent.mkdir(parents=True)
        blob.rename(shared)
        blob.symlink_to(os.path.relpath(shared, blob.parent))
        outside = self.tmp / "outside"
        outside.write_bytes(b"keep")
        other = blob.parent / "other"
        other.symlink_to(outside)
        self.assertNotEqual(self.check().returncode, 0)

        script = self.tmp / "import-shared-blobs.sh"
        script.write_text((TOOLS / script.name).read_text().replace("hub=/hub\n", f"hub={self.hub}\n"))
        imported = self.run_script(script, REPOSITORY)
        self.assertEqual(imported.returncode, 0, imported.stderr)
        self.assertFalse(blob.is_symlink())
        self.assertTrue(blob.samefile(shared))
        self.assertTrue(other.is_symlink())
        self.assertEqual(other.resolve(), outside)

        prepared = self.prepare()
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        self.assertEqual(self.requests(), [])
        checked = self.check()
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
