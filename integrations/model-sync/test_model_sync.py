"""Synthetic files, in-memory HTTP responses and an isolated registry double."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote

import model_sync as sync


SHA = "a" * 40
MODEL = "org/demo"
REPO = "registry.example:8443/models/demo"
TARGET = REPO + ":" + SHA
ARGS = [MODEL, REPO, "--revision", SHA, "--allow-license", "mit",
        "--include", "*", "--exclude", "*.py"]
WEIGHT = "weights/test.safetensors"


def git_file(name, data):
    blob = f"blob {len(data)}\0".encode() + data
    return {"rfilename": name, "size": len(data),
            "blobId": hashlib.sha1(blob, usedforsecurity=False).hexdigest()}


class SyncTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.config = self.tmp / "config.json"
        self.config.write_text("{}")
        self.apply = ["--apply", "--registry-config", str(self.config)]
        self.files = {"README.md": b"readme", "LICENSE": b"terms", WEIGHT: b"fixture",
                      "config.json": b"{}", "code.py": b"raise RuntimeError()"}
        files = [git_file(name, data) for name, data in self.files.items() if name != WEIGHT]
        data = self.files[WEIGHT]
        files.append({"rfilename": WEIGHT, "size": len(data),
                      "lfs": {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}})
        self.info = {"id": MODEL, "sha": SHA, "cardData": {"license": "mit"}, "siblings": files}
        approved = sync.selection_manifest(sync.parse_args(ARGS), SHA, ["mit"],
                                           sorted((f for f in files if f["rfilename"] != "code.py"),
                                                  key=lambda f: f["rfilename"]))
        self.apply.extend(["--approve-manifest", approved["digest"]])
        self.requests = []
        self.fetch = sync.fetch
        self.enterContext(patch("model_sync.fetch", side_effect=self.hub))
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))

    def hub(self, path, _credentials):
        self.requests.append(path)
        if path.startswith("/api/"):
            return io.BytesIO(json.dumps(self.info).encode())
        prefix = f"/{MODEL}/resolve/{SHA}/"
        self.assertTrue(path.startswith(prefix))
        return io.BytesIO(self.files[unquote(path[len(prefix):])])

    def test_default_is_metadata_only_and_exclusions_win(self):
        with patch("subprocess.run") as oras:
            sync.sync(sync.parse_args(ARGS))
            oras.assert_not_called()
        self.assertEqual(self.requests, [f"/api/models/{MODEL}/revision/{SHA}?blobs=true"])
        result = json.loads(self.stdout.getvalue())
        self.assertEqual(result["target"], TARGET)
        self.assertEqual(result["files"], sorted(set(self.files) - {"code.py"}))
        self.assertEqual(result["approved_manifest"]["digest"], self.apply[-1])
        self.assertEqual(result["approved_manifest"]["files"][-1]["path"], WEIGHT)

    def test_shared_worker_and_portal_vector(self):
        # Same fixed selection and canonical digest as cpmodels/approval_test.go.
        self.info["siblings"] = [
            {"rfilename": "weights/model.gguf", "size": 123, "lfs": {"size": 123, "sha256": "c" * 64}},
            {"rfilename": "nested/path/config.json", "size": 1, "blobId": "d" * 40},
            {"rfilename": "config.json", "size": 2, "blobId": "b" * 40},
        ]
        args = sync.parse_args([MODEL, "harbor.example.org/models/demo", "--revision", SHA,
                                "--allow-license", "mit", "--include", "*.json",
                                "--include", "weights?model.gguf", "--exclude", "nested/*"])
        sync.sync(args)
        preview = json.loads(self.stdout.getvalue())["approved_manifest"]
        self.assertEqual([f["path"] for f in preview["files"]], ["config.json", "weights/model.gguf"])
        self.assertEqual(preview["digest"], "sha256:c8121aff588d4939051c8074c2ad44c0670d94603f3b8ad7645e86e83141dd36")

    def test_ambiguous_globs_fail_before_hub_access(self):
        for flag in ("--include", "--exclude"):
            for glob in ("[!a]*.json", "[^a]*.json", r"weights\*.json", "", "x" * 513):
                with self.subTest(flag=flag, glob=glob), self.assertRaisesRegex(sync.SyncError, "glob"):
                    sync.plan(sync.parse_args(ARGS + [flag, glob]))
        self.assertEqual(self.requests, [])

    def test_manifest_must_be_approved_before_apply(self):
        for approval in ([], ["--approve-manifest", "abc"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                sync.parse_args(ARGS + self.apply[:-2] + approval)
        args = sync.parse_args(ARGS + self.apply)
        with patch("subprocess.run") as oras:
            for delta in ({"blobId": "d" * 40}, {"size": 170}, {"rfilename": "file.md"}):
                with patch.dict(self.info["siblings"][0], delta), self.assertRaisesRegex(sync.SyncError, "selection changed"):
                    sync.sync(args)
            args.destination = "registry.example/models/other"
            with self.assertRaisesRegex(sync.SyncError, "selection changed"):
                sync.sync(args)
            tracking = sync.parse_args([MODEL, REPO, "--track", "main"] + ARGS[4:] + self.apply)
            with patch.dict(self.info, {"sha": "d" * 40}), self.assertRaisesRegex(sync.SyncError, "selection changed"):
                sync.sync(tracking)
            oras.assert_not_called()
        self.assertTrue(all(path.startswith("/api/") for path in self.requests))

    def test_pin_and_origin_must_match(self):
        args = sync.parse_args(ARGS)
        for key, value in (("id", "other/demo"), ("sha", "b" * 40), ("sha", "not-a-commit")):
            with self.subTest(key=key), patch.dict(self.info, {key: value}), self.assertRaises(sync.SyncError):
                sync.plan(args)
        args.revision = "main"
        with self.assertRaises(sync.SyncError):
            sync.plan(args)

    def test_license_fails_closed_and_requires_every_id(self):
        args = sync.parse_args(ARGS)
        for value in (None, "", [], "other", ["mit", "apache-2.0"]):
            with self.subTest(value=value), patch.dict(self.info["cardData"], license=value):
                with self.assertRaisesRegex(sync.SyncError, "license"):
                    sync.plan(args)
        with patch.dict(self.info, {"cardData": None}), self.assertRaisesRegex(sync.SyncError, "license"):
            sync.plan(args)
        self.info["cardData"]["license"] = ["mit", "apache-2.0"]
        args.allow_license.append("apache-2.0")
        self.assertEqual(sync.plan(args)[1], ["mit", "apache-2.0"])
        self.assertTrue(all(path.startswith("/api/") for path in self.requests))

    def test_rejects_unsafe_names_code_conflicts_and_duplicates(self):
        for name in ("../outside.json", "/tmp/x.md", "-f.txt", "sub\\escape.json",
                     "a/../b.gguf", "README.pyc", "LICENSE", "config.json/nested.md"):
            with self.subTest(name=name):
                self.info["siblings"].append(git_file(name, b""))
                with self.assertRaises(sync.SyncError):
                    sync.plan(sync.parse_args(ARGS))
                self.info["siblings"].pop()
        with self.assertRaises(sync.SyncError):
            sync.plan(sync.parse_args(ARGS[:-2]))

    def test_rejects_over_budget_empty_weights_and_bad_destination(self):
        for extra in (["--max-bytes", "1"], ["--exclude", WEIGHT]):
            with self.assertRaises(sync.SyncError):
                sync.plan(sync.parse_args(ARGS + extra))
        for repo in ("-x/y/z", "h/p/r:latest", "https://h/p/r", "user:password@h/p/r", "h/p/../r",
                     "h/p/r", "h..example/p/r", "h.example./p/r", "h.example:65536/p/r", "h.example:0/p/r",
                     "h.example/p/" + "r" * 254):
            with self.subTest(repo=repo), self.assertRaises(sync.SyncError):
                sync.plan(sync.parse_args(ARGS[2:] + ["--", MODEL, repo]))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            sync.parse_args(ARGS + ["--apply"])

    def test_verifies_all_bytes_before_publication(self):
        for name, bad in (("README.md", b"REadme"), (WEIGHT, b"short"), (WEIGHT, b"fixtureX"),
                          (WEIGHT, b"corrupt")):
            with self.subTest(name=name, bad=bad), patch.dict(self.files, {name: bad}):
                with patch("subprocess.run", side_effect=self.oras) as proc, self.assertRaises(sync.SyncError):
                    sync.sync(sync.parse_args(ARGS + self.apply))
                self.assertNotIn("cp", [call.args[0][1] for call in proc.call_args_list])

    def read_layout(self, root):
        def read(desc):
            raw = (root / "blobs/sha256" / desc["digest"].split(":")[1]).read_bytes()
            self.assertEqual(desc["size"], len(raw))
            self.assertEqual(desc["digest"], "sha256:" + hashlib.sha256(raw).hexdigest())
            return raw

        [ref] = json.loads((root / "index.json").read_bytes())["manifests"]
        self.assertEqual(ref["annotations"]["org.opencontainers.image.ref.name"], SHA)
        manifest = json.loads(read(ref))
        self.assertEqual(manifest["artifactType"], "application/vnd.cncf.model.manifest.v1+json")
        config = json.loads(read(manifest["config"]))
        self.assertEqual(config["descriptor"]["revision"], SHA)
        self.assertEqual(config["descriptor"]["licenses"], ["mit"])
        self.assertEqual(config["modelfs"]["diffIds"], [d["digest"] for d in manifest["layers"]])
        self.assertEqual(len(manifest["layers"]), 4)
        for layer in manifest["layers"]:
            name = layer["annotations"]["org.cncf.model.filepath"]
            self.assertEqual(read(layer), self.files[name])
            if name in ("README.md", "LICENSE"):
                self.assertEqual(layer["mediaType"], "application/vnd.cncf.model.doc.v1.raw")
        return ref["digest"]

    published = None

    def oras(self, cmd, **kwargs):
        if cmd == ["oras", "version"]:
            return subprocess.CompletedProcess(cmd, 0, "Version: 1.5.0")
        if cmd[1] == "resolve":
            self.assertEqual(cmd, ["oras", "resolve", "--registry-config", str(self.config), TARGET])
            if not self.published:
                return subprocess.CompletedProcess(cmd, 1, "", f"failed to resolve digest: {TARGET}: not found\n")
            return subprocess.CompletedProcess(cmd, 0, self.published)
        self.assertEqual(cmd[:5], ["oras", "cp", "--from-oci-layout", "--to-registry-config", str(self.config)])
        self.assertEqual(cmd[-1], TARGET)
        self.assertTrue(cmd[5].endswith(":" + SHA))
        self.layout = Path(cmd[5].rsplit(":", 1)[0])
        self.published = self.read_layout(self.layout)
        return subprocess.CompletedProcess(cmd, 0)

    def test_tracking_pins_every_request_and_skips_unchanged_weights(self):
        args = sync.parse_args([MODEL, REPO, "--track", "main"] + ARGS[4:] + self.apply)
        with patch("subprocess.run", side_effect=self.oras) as proc:
            sync.sync(args)
            self.assertFalse(self.layout.exists())
            self.assertTrue(self.requests[0].endswith("/main?blobs=true"))
            self.assertTrue(self.requests[-1].endswith(WEIGHT))
            self.requests.clear()
            self.info["siblings"].reverse()
            sync.sync(args)
            self.assertFalse(any(path.endswith(WEIGHT) for path in self.requests))
            self.assertEqual([c.args[0][1] for c in proc.call_args_list].count("cp"), 1)
        self.assertIn("Verified " + REPO + "@" + self.published, self.stdout.getvalue())

    def test_conflicts_and_post_copy_mismatch_fail(self):
        for responses in (["wrong"], [None, "conflict"], [None, None, "wrong"]):
            with self.subTest(responses=responses), patch("model_sync.resolve", side_effect=responses):
                with patch("subprocess.run", side_effect=self.oras) as proc, self.assertRaises(sync.SyncError):
                    sync.sync(sync.parse_args(ARGS + self.apply))
                self.assertEqual(proc.call_count, 2 if len(responses) == 3 else 1)

    def test_wrong_oras_version_and_copy_failure_stop_the_run(self):
        args = sync.parse_args(ARGS + self.apply)
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "Version: 1.4.0")):
            with self.assertRaisesRegex(sync.SyncError, "Expected ORAS"):
                sync.sync(args)
        version = subprocess.CompletedProcess([], 0, "Version: 1.5.0")
        failed = subprocess.CompletedProcess([], 1, "", "example-private-error")
        with patch("subprocess.run", side_effect=[version, failed]), patch("model_sync.resolve", return_value=None):
            with self.assertRaisesRegex(sync.SyncError, "ORAS copy failed"):
                sync.sync(args)
        self.assertNotIn("example-private-error", self.stdout.getvalue())

    def test_registry_error_is_not_a_missing_tag(self):
        error = subprocess.CompletedProcess([], 1, "", "authorization failed: credential not found")
        with patch("subprocess.run", return_value=error), self.assertRaises(sync.SyncError):
            sync.resolve(TARGET, self.config)

    def test_redirect_does_not_leak_hub_token(self):
        token = self.tmp / "credential"
        token.write_text("example")
        with patch("model_sync.build_opener") as opener:
            self.fetch("/model", token)
        req = opener.return_value.open.call_args.args[0]
        self.assertEqual(req.get_header("Authorization"), "Bearer example")
        redirect = sync.HubRedirect().redirect_request
        cdn = redirect(req, None, 302, "", {}, "https://cdn.hf.co/object")
        self.assertFalse(cdn.has_header("Authorization"))
        local = redirect(req, None, 302, "", {}, "https://huggingface.co/api/resolve-cache/x")
        self.assertEqual(local.get_header("Authorization"), "Bearer example")
        for url in ("http://huggingface.co/x", "https://cdn.hf.co.other.example/object"):
            with self.assertRaises(sync.SyncError):
                redirect(req, None, 302, "", {}, url)

    @unittest.skipUnless(os.getenv("ORAS_TEST_BIN"), "set ORAS_TEST_BIN to check a local layout copy")
    def test_real_oras_reads_layout_offline(self):
        args = sync.parse_args(ARGS)
        sha, licenses, files = sync.plan(args)
        src, dest = self.tmp / "src", self.tmp / "dest"
        digest = sync.prepare(src, args, sha, licenses, files)
        for item in files:
            if "lfs" in item:
                sync.download(src, args, sha, item)
        subprocess.run([os.environ["ORAS_TEST_BIN"], "cp", "--from-oci-layout", "--to-oci-layout",
                        f"{src}:{SHA}", f"{dest}:{SHA}"], capture_output=True, check=True)
        self.assertEqual(self.read_layout(dest), digest)
