# SPDX-License-Identifier: Apache-2.0
"""Local CLI tests. Set PACKAGE_REVIEW_TRIVY and PACKAGE_REVIEW_CACHE for real scans."""
import base64
import hashlib
import importlib.util
import io
import json
import lzma
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


CLI = Path(__file__).resolve().with_name("review.py")
SPEC = importlib.util.spec_from_file_location("review", CLI)
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)
TRIVY = os.getenv("PACKAGE_REVIEW_TRIVY")
CACHE = os.getenv("PACKAGE_REVIEW_CACHE")
if bool(TRIVY) != bool(CACHE):
    raise RuntimeError("set both PACKAGE_REVIEW_TRIVY and PACKAGE_REVIEW_CACHE")


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def archive(files, zipped=False):
    stream = io.BytesIO()
    if zipped:
        with zipfile.ZipFile(stream, "w") as tree:
            for name, data in files.items():
                tree.writestr(name, data)
    else:
        with tarfile.open(fileobj=stream, mode="w:gz") as tree:
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                tree.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


def nar(data):
    values = ("nix-archive-1", "(", "type", "directory", "entry", "(", "name", "package.json",
              "node", "(", "type", "regular", "contents", data, ")", ")", ")")
    out = bytearray()
    for value in values:
        raw = value.encode() if isinstance(value, str) else value
        out += len(raw).to_bytes(8, "little") + raw + bytes(-len(raw) % 8)
    return lzma.compress(bytes(out))


def inventory(data):
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": "demo", "version": "1.0",
                                   "hashes": [{"alg": "SHA-256", "content": sha(data)[7:]}]}},
        "components": [{"type": "library", "name": "demo", "version": "1.0",
                        "group": "org.example", "purl": "pkg:maven/org.example/demo@1.0",
                        "bom-ref": "pkg:maven/org.example/demo@1.0"}],
    }).encode()


NODE = b'{"name":"demo","version":"1.0.0"}'
NPM = "demo/-/demo-1.0.0.tgz"
JAR = "org/example/demo/1.0/demo-1.0.jar"
MODULE = "example.org/demo/@v/v1.0.0"
MANIFEST = b"module example.org/demo\n\ngo 1.24\n\nrequire example.org/dep v1.0.0\n"


def fixtures():
    yield "npm", {NPM: archive({"package/package.json": NODE})}
    yield "pypi", {"packages/demo/demo-1.0-py3-none-any.whl": archive({
        "demo-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n\n",
    }, True)}
    yield "cargo", {"crates/demo/1.0.0/download": archive({
        "demo-1.0.0/Cargo.toml": b'[package]\nname="demo"\nversion="1.0.0"\n',
        "demo-1.0.0/Cargo.lock": b'version = 3\n[[package]]\nname = "demo"\nversion = "1.0.0"\n',
    })}
    jar = archive({"META-INF/maven/org.example/demo/pom.properties":
                   b"groupId=org.example\nartifactId=demo\nversion=1.0\n"}, True)
    yield "maven", {JAR: jar, JAR + ".sha256": sha(jar)[7:].encode()}
    yield "nix", {"nar/abc123.nar.xz": nar(NODE)}
    yield "go", {
        MODULE + ".zip": archive({"example.org/demo@v1.0.0/go.mod": MANIFEST}, True),
        MODULE + ".mod": MANIFEST, MODULE + ".info": b'{"Version":"v1.0.0"}',
    }
    yield "homebrew", {"bottles/demo--1.x86_64_linux.bottle.tar.gz":
                       archive({"demo/1.0/lib/node_modules/demo/package.json": NODE})}


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        for name in ("publisher", "reviewer"):
            self.cli("keygen", "--private", name + ".key", "--public", name + ".pub")
            self.assertEqual((self.work / (name + ".key")).stat().st_mode & 0o077, 0)
        self.submission = ["--submission", "submission.json"]
        self.common = self.submission + ["--publisher-public", "publisher.pub"]
        self.sbom = []
        self.policy = "sample-v1"

    def cli(self, *args, reject=""):
        proc = subprocess.run([sys.executable, "-I", "-B", CLI, *args], cwd=self.work,
                              text=True, capture_output=True, timeout=90)
        if reject:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(reject, proc.stderr)
        else:
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def sign(self, fmt, files, sbom=None, reject=""):
        self.sbom = []
        if sbom:
            (self.work / "inventory.json").write_bytes(sbom)
            self.sbom = ["--sbom", "inventory.json"]
        paths = []
        for name, data in files.items():
            path = self.work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            paths += ["--path", name]
        self.cli("sign", "--publisher-key", "publisher.key", "--project-id", "7", "--project", "demo",
                 "--format", fmt, "--origin", "https://mirror.example.org/root/",
                 "--assets-origin", "https://assets.example.org/binaries/", "--root", ".",
                 *self.submission, *self.sbom, *paths, reject=reject)

    def scan(self, reject=""):
        self.cli("scan", "--policy", self.policy, "--root", ".", "--report", self.policy,
                 "--trivy", TRIVY or sys.executable, "--cache-dir", CACHE or ".",
                 *self.common, *self.sbom, reject=reject)

    def decide(self, verdict, *extra, reject="", key="reviewer.key", report=None):
        report = report or self.policy
        self.cli("decide", *self.common, "--reviewer-key", key, "--report", report,
                 "--policy", self.policy, "--verdict", verdict, "--directory", "evidence",
                 "--confirm", sha((self.work / report).read_bytes()), *extra, reject=reject)

    def verify(self, fmt, files, verdict):
        for path, data in files.items():
            fields = ("7", "demo", fmt, "https://mirror.example.org/root/",
                      "https://assets.example.org/binaries/", path, sha(data))
            name = sha("\n".join(fields).encode())[7:] + ".json"
            evidence = json.loads((self.work / "evidence" / name).read_bytes())
            raw = base64.b64decode(evidence["subject"], validate=True)
            decision = base64.b64decode(evidence["review"], validate=True)
            for role, signed, domain in (("publisher", raw, b"harbor-package-subject-v1\n"),
                                         ("reviewer", decision, b"harbor-package-review-v1\n")):
                key = base64.b64decode((self.work / (role + ".pub")).read_bytes())
                Ed25519PublicKey.from_public_bytes(key).verify(
                    base64.b64decode(evidence[role + "_signature"], validate=True), domain + signed)
            self.assertEqual(json.loads(raw)["digest"], sha(data))
            review_data = json.loads(decision)
            self.assertEqual(review_data["subject_digest"], sha(raw))
            self.assertEqual(review_data["report_digest"], sha((self.work / self.policy).read_bytes()))
            self.assertEqual(review_data["verdict"], verdict)
            self.assertEqual(review_data["policy"], self.policy)
            self.assertGreater(review_data["expires_at"], int(time.time()))
            self.assertEqual(review_data["findings"] > 0, verdict == "quarantine")

    def test_go_evidence_name(self):
        # Public interop vector also checked by overlay/pkg/cppackages.
        subject = dict(project_id=7, project="demo", format="npm", path=NPM,
                       origin="https://harbor.example.org/", assets_origin="",
                       digest="sha256:5f41a11c4b8a1fb1ce6f215cc8029240f05d5404517ee18945de6c1db0b79aa1")
        self.assertEqual(sha(review.identity(subject).encode())[7:] + ".json",
                         "cafcc98f539895a294ea7836e85f67f60c29913f9ab6cc1611e8a8ba8483105e.json")

    def test_unsafe_inputs(self):
        staging = review.Staging(self.work)
        for zipped in (True, False):
            payload = archive({"../../leak": NODE}, zipped)
            with self.assertRaises(ValueError):
                staging.stage(0, "demo.zip" if zipped else "demo.tgz", payload, "npm")
        staging.remaining = 1
        with self.assertRaisesRegex(ValueError, "expanded bytes"):
            staging.stage(1, "archive.nar.xz", nar(NODE), "nix")
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            review.parse(b'{"verdict":"approve","verdict":"quarantine"}')
        self.sign("maven", {JAR: b"test"}, inventory(b"invalid"), reject="inventory component SHA-256")

    def test_homebrew_bottle(self):
        staging = review.Staging(self.work)
        bottle = archive({"demo/1.0/lib/package.json": NODE})
        path = "v2/homebrew/core/demo/blobs/" + sha(bottle)
        with self.assertRaisesRegex(ValueError, "bottle digest mismatch"):
            staging.stage(0, path, bottle + b"changed", "homebrew")
        staging.stage(0, path, bottle, "homebrew")
        self.assertEqual((self.work / "0/demo/1.0/lib/package.json").read_bytes(), NODE)

    def test_offline_contract(self):
        # Exercise the exact CLI for all seven layouts. Only the scanner is stubbed.
        for fmt, files in fixtures():
            with self.subTest(fmt=fmt):
                (self.work / "submission.json").unlink(missing_ok=True)
                self.sign(fmt, files, inventory(files[JAR]) if fmt == "maven" else None)
                self.policy = fmt
                args = type("Options", (), dict(
                    trivy=Path(sys.executable), cache_dir=self.work, policy=fmt, root=self.work,
                    publisher_public=self.work / "publisher.pub", submission=self.work / "submission.json",
                    report=self.work / fmt, sbom=self.work / "inventory.json" if self.sbom else None))()

                def scanner(_work, _binary, _cache, mode):
                    prefix = "2" if fmt == "go" else "0"
                    return {"ArtifactType": "cyclonedx" if mode == "sbom" else "filesystem",
                            "SchemaVersion": 2, "Trivy": {"Version": "0.77.0"},
                            "Results": [{"Target": prefix + "/fixture",
                                         "Packages": [{"Name": "demo", "Version": "1.0.0"}]}]}

                with (
                    redirect_stdout(io.StringIO()),
                    patch.object(review, "database", return_value=(int(time.time()),)),
                    patch.object(review, "run_trivy", side_effect=scanner),
                ):
                    review.scan(args)
                self.decide("approve", key="publisher.key", reject="keys must be independent")
                if fmt == "npm":
                    raw = args.report.read_bytes()
                    stale = json.loads(raw)
                    stale["scanned_at"] -= 120
                    stale["database_updated_at"] -= 120
                    args.report.write_text(json.dumps(stale))
                    self.decide("approve", "--ttl", "60", reject="scan expired")
                    stale["scans"][0]["Results"] = stale["scans"][1]["Results"] = []
                    args.report.write_text(json.dumps(stale))
                    self.decide("approve", reject="no recognized packages")
                    args.report.write_bytes(raw)
                self.decide("approve", "--minimum-database-time", str(int(time.time()) + 30),
                            reject="freshness policy")
                self.decide("approve")
                self.verify(fmt, files, "approve")
                self.decide("revoke", reject="decision exists")
                self.decide("revoke", "--replace")
                self.verify(fmt, files, "revoke")
                bundle = json.loads(args.submission.read_bytes())
                bundle["sbom_digest"] = "changed"
                args.submission.write_text(json.dumps(bundle))
                self.scan(reject="invalid publisher signature")

    @unittest.skipUnless(TRIVY, "set PACKAGE_REVIEW_TRIVY and PACKAGE_REVIEW_CACHE")
    def test_real_scans(self):
        for fmt, files in fixtures():
            with self.subTest(fmt=fmt):
                (self.work / "submission.json").unlink(missing_ok=True)
                self.policy = fmt
                self.sign(fmt, files, inventory(files[JAR]) if fmt == "maven" else None)
                self.scan()
                self.decide("approve")
                self.verify(fmt, files, "approve")
                if fmt == "npm":
                    self.policy = "advisory-v2"
                    self.decide("approve", "--replace", reject="report does not match", report=fmt)
                    self.scan()
                    self.decide("approve", "--replace")
                    self.verify(fmt, files, "approve")
                    (self.work / NPM).write_bytes(b"changed")
                    self.scan(reject="publisher digest mismatch")

    @unittest.skipUnless(TRIVY, "set PACKAGE_REVIEW_TRIVY and PACKAGE_REVIEW_CACHE")
    def test_real_unknown(self):
        self.sign("maven", {JAR: archive({"demo.txt": b"unknown"}, True)})
        self.scan(reject="no recognized packages")
        self.assertFalse((self.work / self.policy).exists())

    @unittest.skipUnless(TRIVY, "set PACKAGE_REVIEW_TRIVY and PACKAGE_REVIEW_CACHE")
    def test_real_quarantine(self):
        files = {"lodash/-/lodash-4.17.10.tgz": archive({"package/package.json":
                 b'{"name":"lodash","version":"4.17.10"}', ".trivyignore": b"CVE-2019-10744\n"})}
        self.sign("npm", files)
        self.scan()
        self.decide("approve", reject="findings prevent approval")
        self.assertFalse((self.work / "evidence").exists())
        self.decide("quarantine")
        self.verify("npm", files, "quarantine")


if __name__ == "__main__":
    unittest.main(verbosity=2)
