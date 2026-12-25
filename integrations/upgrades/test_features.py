"""Render real pinned Helm templates and exercise rollout with simulated cluster I/O."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import rollout as r
import test_rollout as fixture
from feature_profile import SCHEMA, chart_bytes, compile_profile


HA = r.HERE.parent / "availability"
EXAMPLE = HA / "features.example.json"
MANAGEMENT = {"schema": SCHEMA, "core": {"management": True}}


class ProfileTests(unittest.TestCase):
    def test_reject_unknown_or_unsafe_fields(self):
        for change in (
            {"schema": "unknown"}, {"core": {}}, {"core": {"management": "true"}},
            {"core": {"replicas": 4}}, {"core": {"extraEnvVars": []}},
            {"core": {"reports": True, "reportMaxAgeHours": 8761}},
            {"core": {"reportMaxAgeHours": 30}}, {"core": {"portalDefaults": {"bookmarks": True}}},
            {"core": {"management": True, "portalDefaults": {"bookmarks": True}}},
            {"core": {"management": True, "portalDefaults": {"workloadIdentity": True}},
             "portal": {"administration": True}},
            {"jobSpreadSeconds": True}, {"jobSpreadSeconds": 60},
            {"portal": {"administration": 1}}, {"portal": {"token": "unexpected"}},
            {"portal": {"saml": True}}, {"portal": {"reports": True}},
            {"secrets": {"saml": {"name": "{{ .Release.Name }}"}}},
            {"secrets": {"saml": {"name": "missing-certificate"}}},
            {"secrets": {"saml": {"name": "ha-signing", "files": ["tls.crt"]}}},
            {"secrets": {"transfers": {"name": "shared"}, "worker": {"name": "ha-signing", "files": ["tls.key"]}}},
            {"secrets": {"saml": {"name": "good", "files": ["../path"]}}},
            {"secrets": {"saml": {"name": "good", "files": ["config.json"]}}},
            {"secrets": {"workloadIdentity": {"name": "good", "credentials": {"token": "no"}}}},
            {"secrets": {"worker": {"name": "jobs", "files": ["ssh"]}}},
            {"secrets": {"transfers": {"name": "jobs"}}},
            {"secrets": {"transfers": {"name": "jobs", "files": ["secret"]},
                         "worker": {"name": "worker", "files": ["ssh"]}}},
            {"secrets": {"transfers": {"name": "jobs"}, "worker": {"name": "jobs", "files": ["ssh"]}}},
        ):
            with self.subTest(keys=list(change)), self.assertRaises(ValueError):
                compile_profile({**MANAGEMENT, **change})

    def test_no_derived_chart_for_env_only(self):
        chart = Path(os.environ["HARBOR_TEST_CHART"])
        self.assertEqual(chart.read_bytes(), chart_bytes(chart, compile_profile(MANAGEMENT)))

    def test_checksum_and_invalid_json(self):
        with self.assertRaisesRegex(ValueError, "checksum"):
            chart_bytes(EXAMPLE, compile_profile(r.read_json(EXAMPLE)))
        with self.assertRaisesRegex(ValueError, "checksum"):
            chart_bytes(Path(os.environ["HARBOR_TEST_CHART"]), compile_profile(MANAGEMENT), cp12=True)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "invalid"
            path.write_text('{"core": {"management": true, "management": false}}')
            with self.assertRaisesRegex(ValueError, "duplicate"):
                r.read_json(path)

    def test_feature_mount_cannot_select_chart_secret(self):
        profile = compile_profile({**MANAGEMENT, "secrets": {"transfers": {"name": "cp-transfer"},
                                   "worker": {"name": "harbor-core", "files": ["credential"]}}})
        chart = Path(os.environ["HARBOR_TEST_CHART"])
        with tempfile.TemporaryDirectory() as d:
            prepared = Path(d) / "derived.tgz"
            prepared.write_bytes(chart_bytes(chart, profile))
            proc = subprocess.run(["helm", "template", "harbor", prepared], capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(b"Feature Secret collides", proc.stderr)


class Cluster(fixture.Fake):
    def __init__(self, fault=None):
        super().__init__()
        self.fault = fault
        self.live = {}
        self.checked = []

    def kube(self, sub, args):
        if args[:2] == ("configmap", "harbor-cp-flags"):
            assert sub == "get"
            flags = self.live[self.rev]["ConfigMap", args[1]]
            if self.fault == "flags":
                return json.dumps({"data": {"features.json": "{}"}})
            return json.dumps(flags)
        if args[0] == "pods":
            assert sub == "get" and args[1] == "-l"
            labels = dict(item.split("=") for item in args[2].split(","))
            component = labels["component"]
            self.checked.append((self.rev, component))
            dep = self.live[self.rev]["Deployment", "harbor-" + component]
            assert dep["spec"]["selector"]["matchLabels"] == labels
            pods = [deepcopy(dep["spec"]["template"]) for _ in range(3)]
            for pod in pods:
                pod["status"] = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
                for mount in pod["spec"]["containers"][0]["volumeMounts"]:
                    if mount.get("subPath") is None:
                        mount.pop("subPath", None)
                for volume in pod["spec"]["volumes"]:
                    if volume["name"] == "ca-download":
                        del volume["secret"]
                        volume["emptyDir"] = {}
                    for kind in ("configMap", "secret"):
                        if kind in volume:
                            volume[kind].setdefault("defaultMode", 420)
            spec = pods[-1]["spec"]
            if self.fault in ("command", "args") and component == "core":
                spec["containers"][0][self.fault] = ["unexpected"]
            if self.fault in ("secret-key", "token-service-private-key", "config") and component == "core":
                volume = next(v for v in spec["volumes"] if v["name"] == self.fault)
                if self.fault == "config":
                    volume["configMap"]["name"] = "other"
                else:
                    volume["secret"]["secretName"] = "other"
            if self.fault == "secret" and component == "jobservice":
                spec["volumes"][0]["secret"]["secretName"] = "drift"
            if self.fault == "reader" and component == "core":
                spec["securityContext"].pop("fsGroup")
            if self.fault == "stale" and component == "core":
                pods[-1]["metadata"]["deletionTimestamp"] = "2026-01-01"
            if self.fault == "missing" and component == "portal":
                pods.pop()
            if self.fault == "target" and component == "core" and self.rev == 8:
                spec["containers"][0]["env"].pop()
            return json.dumps({"items": pods})
        if args[0] == "deployment":
            if self.rev not in self.live:
                self.live[self.rev] = r.resources(self.releases[8 if self.rev == 8 else 7][1])
            raw = super().kube(sub, args)
            if self.fault in ("env", "mode") and args[1] == "harbor-core":
                dep = json.loads(raw)
                spec = dep["spec"]["template"]["spec"]
                if self.fault == "mode":
                    key = next(v for v in spec["volumes"] if v["name"] == "secret-key")
                    key["secret"]["defaultMode"] = 0o666
                else:
                    spec["containers"][0]["env"][-1]["value"] = "drift"
                return json.dumps(dep)
            return raw
        return super().kube(sub, args)


class FeatureRollout(fixture.Harness):
    def setUp(self):
        super().setUp()
        self.args.features = EXAMPLE

    def test_management_only_matches_existing_site(self):
        self.args.features = self.root / "flags"
        fixture.save(self.args.features, MANAGEMENT)
        plan = self.invoke()["plan"]
        self.assertEqual(plan["preparedChartSHA256"], r.CHART)
        values = self.fake.releases[7][0]
        self.assertEqual(values["core"]["extraEnvVars"][-1], {"name": "HARBOR_FEATURE_MANAGEMENT", "value": "true"})
        self.approve()
        self.fake = Cluster()
        self.assertEqual(self.invoke()["revision"], 8)
        self.assertEqual(self.fake.actions(), ["upgrade"])
        self.fake = Cluster()
        self.fake.failure = "drift"
        with self.assertRaisesRegex(r.Refused, "values drifted"):
            self.invoke()
        self.assertFalse(self.fake.actions())

    def test_install_profile_and_reviewed_rollout_agree(self):
        planned = self.invoke()["plan"]
        values, raw = self.fake.releases[7]
        path = self.root / "prepared.tgz"
        cmd = [sys.executable, "-I", "-B", HA / "values.py", "--chart", self.args.chart,
               "--prepared-chart", path, "--features", EXAMPLE, "--site", self.args.site,
               "--release", planned["current"]["tag"], "--digests", self.root/"pins"]
        fixture.save(self.root/"pins", {**planned["current"]["images"], **r.read_json(self.args.official)})
        self.assertEqual(values, json.loads(subprocess.check_output(cmd)))
        self.assertEqual(planned["preparedChartSHA256"], hashlib.sha256(path.read_bytes()).hexdigest())
        with self.assertRaises(subprocess.CalledProcessError):
            subprocess.run(cmd, check=True, capture_output=True)
        fixture.save(self.root/"overrides", values)
        installed = fixture.REAL_RUN("helm", "template", "harbor", path, "--namespace", "harbor",
                                     "-f", self.root/"overrides")
        manifest = r.resources(installed)
        self.assertEqual(manifest, r.resources(raw))
        def pod(component):
            return manifest["Deployment", "harbor-" + component]["spec"]["template"]["spec"]
        def volumes(component):
            return {entry["name"]: entry for entry in pod(component)["volumes"] if entry["name"].startswith("cp-")}
        core, jobs, portal = map(volumes, ("core", "jobservice", "portal"))
        self.assertEqual(core["cp-transfers"], jobs["cp-transfers"])
        self.assertEqual(set(jobs), {"cp-transfers", "cp-worker"})
        self.assertNotIn("cp-worker", core)
        self.assertEqual(set(portal), {"cp-flags"})
        self.assertEqual([item["key"] for item in jobs["cp-worker"]["secret"]["items"]], ["id_ed25519", "robot.json"])
        self.assertEqual(jobs["cp-worker"]["secret"]["defaultMode"], 0o440)
        for name in r.CUSTOM:
            mounts = pod(name)["containers"][0]["volumeMounts"]
            self.assertTrue(all(m["readOnly"] for m in mounts if m["name"].startswith("cp-")))
        flags = manifest["ConfigMap", "harbor-cp-flags"]["data"]["features.json"]
        self.assertTrue(json.loads(flags)["saml"])
        self.assertNotIn("idp.pem", flags)
        self.assertEqual(pod("portal")["containers"][0]["volumeMounts"][0]["subPath"], "features.json")

    def test_apply_checks_every_replica_and_rolls_back_on_drift(self):
        self.approve()
        self.fake = Cluster()
        self.invoke()
        self.assertEqual(self.fake.actions(), ["upgrade"])
        self.assertCountEqual(self.fake.checked, [(i, c) for i in (7, 8) for c in r.CUSTOM])
        self.fake = Cluster("target")
        with self.assertRaisesRegex(r.Refused, "Rolled back"):
            self.invoke()
        self.assertEqual(self.fake.actions(), ["upgrade", "rollback"])
        self.assertIn((9, "portal"), self.fake.checked)

    def test_preflight_rejects_live_drift(self):
        self.approve()
        for fault in ("flags", "env", "secret", "stale", "missing", "reader",
                      "command", "args", "mode", "secret-key", "token-service-private-key", "config"):
            self.fake = Cluster(fault)
            with self.subTest(fault=fault), self.assertRaises(r.Refused):
                self.invoke()
            self.assertFalse(self.fake.actions())

    def test_changed_reference_invalidates_approval(self):
        self.approve()
        self.args.features = self.root / "changed"
        profile = r.read_json(EXAMPLE)
        profile["secrets"]["worker"]["name"] = "different-secret"
        fixture.save(self.args.features, profile)
        with self.assertRaisesRegex(r.Refused, "approval"):
            self.invoke()
        self.assertFalse(any(cmd[0] == "kubectl" for cmd in self.fake.commands))


if __name__ == "__main__":
    unittest.main()
