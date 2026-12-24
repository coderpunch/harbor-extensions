# SPDX-License-Identifier: Apache-2.0
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = str(HERE / "replicate.py")


def make_image(root, revision):
    """Generate a two-platform image with a shared layer."""
    entries = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}'}

    def blob(data):
        digest = hashlib.sha256(data).hexdigest()
        entries["blobs/sha256/" + digest] = data
        return {"digest": "sha256:" + digest, "size": len(data)}

    layer = blob(b"shared-layer")
    children = []
    for arch in ("amd64", "arm64"):
        cfg = blob(json.dumps({"architecture": arch, "revision": revision}).encode())
        desc = blob(json.dumps({"schemaVersion": 2, "config": cfg, "layers": [layer]}).encode())
        children.append(dict(desc, platform={"os": "linux", "architecture": arch}))
    index = json.dumps({"schemaVersion": 2, "manifests": children}).encode()
    top = blob(index)
    digest = top["digest"]
    (root / digest).write_bytes(index)
    entries["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [top]}).encode()
    with tarfile.open(root / (digest + ".tar"), "w") as archive:
        for name, data in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return digest


class Replication(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = root = Path(private.name)
        self.remote = root / "sftp-root"
        self.remote.mkdir()
        self.snapshot = self.remote / "snapshot.json"
        for tool in ("sftp", "skopeo"):
            (root / tool).symlink_to(HERE / "tests" / "fake_client.py")
        for name in ("auth.json", "identity", "known_hosts"):
            (root / name).write_text("fake-credential-DO-NOT-LOG")
            (root / name).chmod(0o600)
        (root / "auth.json").write_text(json.dumps({"auths": {
            "registry.example.org:8443": {"auth": "fake-credential-DO-NOT-LOG"},
        }}))
        self.first = make_image(root, "one")
        self.second = make_image(root, "two")
        self.tags({"v1": self.first, "v1.0": self.first, "v2-rc": self.second, "dev": self.second})
        self.args = [
            "sync", "--source", "registry.example.org:8443/demo/base/app",
            "--authfile", str(root / "auth.json"), "--identity", str(root / "identity"),
            "--known-hosts", str(root / "known_hosts"),
            "--directory", "/vault/demo", "--user", "writer", "--host", "backup.example.org",
            "--port", "2222", "--include", "v*", "--exclude", "*-rc", "--retries", "0",
        ]

    def tags(self, refs):
        (self.root / "tags").write_text(json.dumps(refs))

    def invoke(self, args, ok=True):
        (self.root / "calls").write_text("")
        result = subprocess.run(
            [sys.executable, "-B", APP, *args], capture_output=True, text=True,
            env=dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                     FIXTURES=str(self.root)), timeout=25,
        )
        self.calls = (self.root / "calls").read_text().splitlines()
        self.assertNotIn("fake-credential-DO-NOT-LOG", result.stderr + result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        return result.stdout

    def sync(self, *args, ok=True):
        output = self.invoke(self.args + list(args), ok)
        if ok:
            return json.loads(output)

    def test_incremental_filter_alias_update_and_repair(self):
        self.assertEqual(self.sync("--dry-run")["transfers"], 1)
        self.assertNotIn("put", self.calls)
        self.assertEqual(self.sync()["tags"], 2)
        self.assertEqual(self.calls.count("copy"), 1)
        first = json.loads(self.snapshot.read_text())
        self.assertEqual(first["tags"], {"v1": self.first, "v1.0": self.first})
        self.assertFalse(self.sync()["snapshot_change"])
        self.assertNotIn("put", self.calls)
        self.assertNotIn("copy", self.calls)
        self.assertEqual(self.calls.count("get"), 1)
        self.tags({"v1": self.first, "v1.0": self.second})
        self.assertEqual(self.sync()["transfers"], 1)
        self.assertEqual(json.loads(self.snapshot.read_text())["tags"]["v1.0"], self.second)
        self.assertEqual(len(list(self.remote.glob("*.tar"))), 2)
        next(self.remote.glob("*.tar")).unlink()
        self.assertEqual(self.sync()["transfers"], 1)
        self.assertEqual(self.sync("--verify")["transfers"], 0)
        self.assertEqual(self.calls.count("get"), 3)

    def test_corrupt_readback_and_rename_preserve_snapshot(self):
        self.sync()
        prior = self.snapshot.read_bytes()
        self.tags({"v2": self.second})
        for problem in ("corrupt", "block-publish"):
            (self.root / problem).touch()
            self.sync(ok=False)
            (self.root / problem).unlink()
            self.assertEqual(self.snapshot.read_bytes(), prior)
            self.assertFalse(list(self.remote.glob(".incoming-*")))
        self.assertTrue(self.sync()["snapshot_change"])

    def test_checks_archive_digest_and_every_referenced_blob(self):
        self.sync()
        archive = next(self.remote.glob("*.tar"))
        checksum = json.loads(self.snapshot.read_text())["objects"][self.first]
        check = ["check", str(archive), "--archive-sha256", checksum, "--digest"]
        self.invoke(check + [self.first])
        self.invoke(check + [self.second], ok=False)
        archive.write_bytes(archive.read_bytes().replace(b"shared-layer", b"broken-layer"))
        self.sync("--verify", ok=False)
        self.assertNotIn("put", self.calls)
        # A checksum of a corrupted archive cannot mask its invalid layer.
        check[3] = "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest()
        self.invoke(check + [self.first], ok=False)

    def test_unsafe_input_and_empty_selection(self):
        for args in [("--directory", "/d\n!whoami"), ("--directory", "/vault/../etc"),
                     ("--source", "user:password@registry.example/demo/app"),
                     ("--user", "-oProxyCommand=x"), ("--host", "a\nls")]:
            self.sync(*args, ok=False)
            self.assertFalse(self.calls)
        self.sync("--exclude", "*", ok=False)
        self.assertNotIn("put", self.calls)
        (self.root / "identity").chmod(0o644)
        self.sync(ok=False)
        self.assertFalse(self.calls)

    def test_mismatched_authfile_refused_before_client_invocation(self):
        (self.root / "auth.json").write_text('{"auths":{"example.invalid":{"auth":"x"}}}')
        self.sync(ok=False)
        self.assertFalse(self.calls)

    def test_retry_does_not_leak_credentials(self):
        (self.root / "retry").touch()
        self.sync("--retries", "1")
        self.assertEqual(self.calls.count("list-tags"), 2)

    def test_wrong_manifest_and_destination_refused(self):
        (self.root / (self.first + ".tar")).write_bytes(
            (self.root / (self.second + ".tar")).read_bytes())
        self.sync(ok=False)
        self.assertNotIn("put", self.calls)
        self.snapshot.write_text(json.dumps({"version": 1, "source": "different"}))
        self.sync(ok=False)
        self.assertNotIn("copy", self.calls)
        self.assertNotIn("put", self.calls)
