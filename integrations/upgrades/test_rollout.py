"""Exercise the real offline chart with fake process, registry and API boundaries."""
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import rollout as r
import backup


REAL_RUN = r.run
UID = "00000000-0000-0000-0000-000000000001"


def save(file, value):
    file.write_text(json.dumps(value))
    file.chmod(0o600)


def digest(n):
    return "sha256:" + f"{n:064x}"


def ready(receipt):
    return backup.readiness(receipt, graph_sha256="1" * 64,
                            image="sha256:" + "2" * 64, core_sha256="3" * 64, blobs=2)


class Fake:
    def __init__(self):
        self.rev, self.status = 7, "deployed"
        self.owner = None
        self.commands = []
        self.releases = {}
        self.failure = None

    def preflight(self, site):
        assert site.host == "harbor-east.example.org"
        if self.failure == "api-unavailable" and self.rev == 8:
            raise OSError("fake private error")
        return self.failure != "writable"

    def run(self, tool, sub, *args, **kwargs):
        self.commands.append((tool, sub, *args))
        if tool == "cosign":
            assert "--key" in args and "--rekor-threshold=0" in args and "--timestamp-threshold=0" in args
            if sub == self.failure:
                raise r.Refused("Bad signature")
            return b""
        if (tool, sub) == ("helm", "template"):
            raw = REAL_RUN(tool, sub, *args)
            values = r.read_json(args[-1])
            self.releases[7 if "cp.7@" in values["core"]["image"]["tag"] else 8] = (values, raw)
            return raw
        assert args[args.index("--namespace") + 1] == "harbor"
        assert args[args.index("--kubeconfig") + 1] == Path("/does/not/exist")
        flag = "--kube-context" if tool == "helm" else "--context"
        assert args[args.index(flag) + 1] == "example"
        if tool == "helm":
            return self.helm(sub, args)
        assert tool == "kubectl"
        return self.kube(sub, args)

    def helm(self, sub, args):
        if sub == "history":
            chart = "harbor-1.19.0" if self.failure == "chart" else "harbor-1.20.0"
            return json.dumps([{"revision": self.rev, "status": self.status,
                                "chart": chart, "app_version": "2.16.0"}])
        if sub == "get":
            rev = int(args[args.index("--revision") + 1])
            values, raw = self.releases[8 if rev == 8 else 7]
            if args[0] == "values":
                return json.dumps({} if self.failure == "drift" else values)
            assert args[0] == "manifest"
            return b"" if self.failure == "history" and rev == 8 else raw
        assert self.owner
        assert "--wait" in args and "--history-max" in args and "--no-hooks" in args
        if sub == "upgrade":
            assert "--reset-values" in args
            assert self.releases[8][0] == r.read_json(args[args.index("-f") + 1])
            if self.failure == "unchanged":
                raise r.Refused("Upgrade refused")
            self.rev = 8
            if self.failure in ("failed", "pending", "foreign", "rollback", "lost", "history"):
                self.status = "pending-upgrade" if self.failure == "pending" else "failed"
                if self.failure == "foreign":
                    self.rev = 9
                if self.failure == "lost":
                    self.owner = "another"
                raise r.Refused("Upgrade failed")
        else:
            assert sub == "rollback" and args[:2] == ("harbor", "7") and self.rev == 8
            if self.failure == "rollback":
                raise r.Refused("Rollback failed")
            self.rev, self.status = 9, "deployed"
        return b""

    def kube(self, sub, args):
        if sub == "rollout":
            assert args[0] == "status" and args[1].startswith("deployment/")
            return b""
        if args[0] == "namespace":
            uid = "other" if self.failure == "uid" else UID
            return json.dumps({"metadata": {"uid": uid}, "status": {"phase": "Active"}})
        if args[0] == "deployment":
            raw = self.releases[8 if self.rev == 8 else 7][1]
            dep = copy.deepcopy(r.resources(raw)["Deployment", args[1]])
            dep["metadata"]["generation"] = 4
            dep["metadata"]["annotations"] = {
                "meta.helm.sh/release-name": "other" if self.failure == "owner" else "harbor",
                "meta.helm.sh/release-namespace": "harbor"}
            dep["spec"].setdefault("strategy", {"type": "RollingUpdate"})
            dep["status"] = dict(replicas=3, readyReplicas=3, availableReplicas=3, updatedReplicas=3,
                                 observedGeneration=4)
            if self.failure == "readiness" and self.rev == 8:
                dep["status"]["readyReplicas"] = 2
            if self.failure == "image" and self.rev == 7:
                dep["spec"]["template"]["spec"]["containers"][0]["image"] = "unreviewed"
            return json.dumps(dep)
        assert args[:2] == ("configmap", r.LOCK)
        if sub == "create":
            assert self.owner is None
            self.owner = args[2].split("=")[-1]
        elif sub == "patch":
            patch_ops = json.loads(args[args.index("-p") + 1])
            assert patch_ops[:2] == [{"op": "test", "path": "/metadata/uid", "value": "lock_uid"},
                                     {"op": "test", "path": "/data/owner", "value": self.owner}]
            assert patch_ops[2]["op"] == "replace" and patch_ops[2]["path"] == "/data/owner"
            self.owner = patch_ops[2]["value"]
        else:
            assert sub == "get"
            if self.owner is None:
                assert "--ignore-not-found" in args
                return b""
        return json.dumps({"metadata": {"uid": "lock_uid"}, "data": {"owner": self.owner}})

    def actions(self):
        return [sub for tool, sub, *_ in self.commands if tool == "helm" and sub in ("upgrade", "rollback")]


class Harness(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = self.root = Path(tmp.name)
        self.args = r.parse([
            "--site", str(r.HERE.parent / "availability/site.example.json"),
            "--chart", os.environ["HARBOR_TEST_CHART"], "--official", str(d / "official"),
            "--current", str(d / "cp7"), "--target", str(d / "cp8"), "--target-tag", "v2.16.0-cp.8",
            "--revision", "7", "--context", "example", "--release", "harbor", "--namespace", "harbor",
            "--namespace-uid", UID, "--receipt", str(d / "receipt"), "--archive", str(d / "archive"),
        ])
        for n in (7, 8):
            directory = d / f"cp{n}"
            directory.mkdir()
            release = {"tag": f"v2.16.0-cp.{n}", "commit": f"{n:040x}", "upstream": "v2.16.0",
                       "images": {k: {"image": "ghcr.io/coderpunch/harbor-" + k, "digest": digest(n*10+i)}
                                  for i, k in enumerate(r.CUSTOM)}}
            save(directory / "release.json", release)
            save(directory / "release.sigstore.json", {})
        save(d / "official", {name: digest(i+1) for i, name in enumerate(r.OFFICIAL)})
        save(d / "archive", "test encrypted archive fixture")
        now = int(time.time())
        self.base_receipt = {"schema": backup.RESTORE, "created": now-120, "restored": now-90,
                             "source": "harbor-east.example.org", "revision": "7",
                             "sha256": hashlib.sha256((d / "archive").read_bytes()).hexdigest()}
        self.receipt = ready(self.base_receipt)
        save(d / "receipt", self.receipt)
        save(d / "password", "test")
        self.enterContext(patch.dict(os.environ, {"HARBOR_USER": "test", "HARBOR_PASSWORD_FILE": str(d/"password")}))
        # No live fallback exists for Helm mutations, kubectl, Cosign or Harbor requests.
        self.enterContext(patch.object(r, "run", side_effect=lambda *a, **kw: self.fake.run(*a, **kw)))
        self.enterContext(patch.object(r.Site, "connect", side_effect=AssertionError("Live API call")))
        self.enterContext(patch.object(r, "preflight", side_effect=lambda site: self.fake.preflight(site)))
        self.fences = self.enterContext(patch.object(r, "confirm_fence"))
        self.fake = Fake()

    def invoke(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            return r.execute(self.args, Path(tmp))

    def approve(self):
        self.args.apply = self.invoke()["approval"]
        self.args.kubeconfig = Path("/does/not/exist")
        self.args.rollback_compatible = True
        self.fake = Fake()


class TestRollout(Harness):
    def test_preview_offline(self):
        plan = self.invoke()
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["approval"], self.invoke()["approval"])
        self.assertEqual(5, len(plan["plan"]["target"]["deployments"]))
        self.assertEqual([("cosign", "verify-blob")] * 2 + [("helm", "template")] * 2,
                         [cmd[:2] for cmd in self.fake.commands[:4]])
        self.assertEqual(8, len(self.fake.commands))

    def test_apply(self):
        self.approve()
        self.fake.owner = ""
        self.assertEqual(8, self.invoke()["revision"])
        self.assertEqual(["upgrade"], self.fake.actions())
        self.assertEqual(2, self.fences.call_count)
        self.assertEqual("", self.fake.owner)
        cmds = [cmd[1] for cmd in self.fake.commands]
        self.assertEqual((6, 12, 5), tuple(cmds.count(s) for s in ("verify", "verify-attestation", "rollout")))

    def test_only_image_changes(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            _, _, before, after = r.build(self.args, Path(tmp))
            after.manifest["Job", "migration"] = {"kind": "Job"}
            with self.assertRaisesRegex(r.Refused, "outside"):
                r.check_delta(before, after)

    def test_reject_before_cluster_calls(self):
        self.approve()
        for failure in ("verify-blob", "verify", "verify-attestation"):
            self.fake.failure = failure
            with self.subTest(failure=failure), self.assertRaisesRegex(r.Refused, "signature"):
                self.invoke()
        self.fake.failure = None
        self.args.rollback_compatible = False
        with self.assertRaisesRegex(r.Refused, "approval"):
            self.invoke()
        self.args.rollback_compatible = True
        self.args.context = "different"
        with self.assertRaisesRegex(r.Refused, "approval"):
            self.invoke()
        self.assertFalse(any(cmd[0] == "kubectl" for cmd in self.fake.commands))

    def test_rollback_and_recheck(self):
        self.approve()
        for why in ("readiness", "failed", "api-unavailable"):
            self.fake = Fake()
            self.fake.failure = why
            with self.subTest(why=why), self.assertRaisesRegex(r.Refused, "Rolled back"):
                self.invoke()
            self.assertEqual(["upgrade", "rollback"], self.fake.actions())
            self.assertEqual((9, ""), (self.fake.rev, self.fake.owner))

    def test_uncertainty_retains_lock(self):
        self.approve()
        for why in ("pending", "foreign", "history", "lost", "rollback"):
            self.fake = Fake()
            self.fake.failure = why
            with self.subTest(why=why), self.assertRaisesRegex(r.Refused, "unconfirmed"):
                self.invoke()
            self.assertEqual(["upgrade", "rollback"] if why == "rollback" else ["upgrade"],
                             self.fake.actions())
            self.assertTrue(self.fake.owner)

    def test_unchanged(self):
        self.approve()
        self.fake.failure = "unchanged"
        with self.assertRaisesRegex(r.Refused, "No new Helm revision"):
            self.invoke()
        self.assertEqual(["upgrade"], self.fake.actions())
        self.assertEqual("", self.fake.owner)

    def test_preflight_guards(self):
        self.approve()
        self.fake.owner = "other"
        with self.assertRaisesRegex(r.Refused, "occupied"):
            self.invoke()
        self.assertEqual("other", self.fake.owner)
        for why in ("drift", "image", "chart", "uid", "writable", "owner"):
            self.fake = Fake()
            self.fake.failure = why
            with self.subTest(why=why), self.assertRaises(r.Refused):
                self.invoke()
            self.assertFalse(self.fake.actions())
            self.assertFalse(self.fake.owner)

    def test_backup_gate(self):
        save(self.args.receipt, self.base_receipt)
        with self.assertRaisesRegex(r.Refused, "private pull"):
            self.invoke()
        # Vary each field while retaining a valid evidence binding.
        for change in ({"created": 1}, {"revision": "8"}, {"source": "elsewhere.example.org"},
                       {"restored": int(time.time()) + 1000}, {"sha256": "0" * 64}):
            save(self.args.receipt, ready({**self.base_receipt, **change}))
            with self.subTest(change=change), self.assertRaises(r.Refused):
                self.invoke()
        save(self.args.receipt, self.receipt)
        self.args.archive.chmod(0o644)
        with self.assertRaisesRegex(r.Refused, "0600"):
            self.invoke()

    def test_wrong_base_tag_or_pin(self):
        file = self.args.target / "release.json"
        original = r.read_json(file)
        for key, value in (("upstream", "v2.17.0"), ("tag", "v2.16.0-cp.9")):
            save(file, {**original, key: value})
            with self.assertRaises(r.Refused):
                self.invoke()
        self.args.target_tag = "v2.16.0-cp.6"
        save(file, {**original, "tag": self.args.target_tag})
        with self.assertRaisesRegex(r.Refused, "newer"):
            self.invoke()
        original["images"]["portal"]["image"] = "external/untrusted"
        save(file, original)
        with self.assertRaisesRegex(r.Refused, "repository"):
            self.invoke()
        self.args.chart = self.args.archive
        with self.assertRaisesRegex(r.Refused, "checksum"):
            self.invoke()


if __name__ == "__main__":
    unittest.main()
