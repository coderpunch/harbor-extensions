"""Check the real chart and mock every Harbor API operation."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

import yaml

import client
import replicate
import values
import verify

HERE = Path(__file__).resolve().parent
SITE = json.loads((HERE / "site.example.json").read_text())
NAMES = ("core", "portal", "jobservice", "registry", "registryctl", "exporter")
DIGESTS = {name: "sha256:" + str(n) * 64 for n, name in enumerate(NAMES, 1)}


class Chart(unittest.TestCase):
    upstream = "v2.16.0"
    archive_var = "HARBOR_TEST_CHART"

    @classmethod
    def setUpClass(cls):
        cls.release = cls.upstream + "-cp.35.2"
        overlay = values.generate(SITE, cls.release, DIGESTS)
        cls.chart = os.environ[cls.archive_var]
        command = ["helm", "template", "harbor", cls.chart, "--namespace", "harbor", "-f", "-"]
        text = subprocess.check_output(command, input=json.dumps(overlay), text=True)
        cls.manifests = {(m["kind"], m["metadata"]["name"]): m
                         for m in yaml.safe_load_all(text) if m}
        cls.apps = {name: m["spec"] for (kind, name), m in cls.manifests.items() if kind == "Deployment"}
        cls.containers = {c["name"]: c for app in cls.apps.values()
                          for c in app["template"]["spec"]["containers"]}

    def test_ha_scheduling(self):
        self.assertEqual(set(self.apps), {"harbor-" + c for c in NAMES if c != "registryctl"})
        for name, spec in self.apps.items():
            labels = self.manifests["Deployment", name]["metadata"]["labels"]
            self.assertEqual(labels["app.kubernetes.io/version"], self.upstream[1:])
            self.assertEqual(spec["replicas"], 3)
            budget = self.manifests["PodDisruptionBudget", name]["spec"]
            self.assertEqual(budget["minAvailable"], 2)
            self.assertEqual(budget["selector"], spec["selector"])
            pod = spec["template"]["spec"]
            self.assertEqual(pod["imagePullSecrets"], [{"name": "ha-ghcr"}])
            constraints = pod["topologySpreadConstraints"]
            self.assertEqual({c["topologyKey"] for c in constraints},
                             {"topology.kubernetes.io/zone", "kubernetes.io/hostname"})
            for rule in constraints:
                self.assertEqual(rule["labelSelector"], spec["selector"])
                self.assertEqual((rule["maxSkew"], rule["whenUnsatisfiable"]), (1, "DoNotSchedule"))

    def test_exact_images(self):
        self.assertEqual(set(self.containers), set(NAMES))
        for name, container in self.containers.items():
            expected = {"registry": "docker.io/goharbor/registry-photon:" + self.upstream,
                        "registryctl": "docker.io/goharbor/harbor-registryctl:" + self.upstream,
                        "exporter": "docker.io/goharbor/harbor-exporter:" + self.upstream}
            tag = expected.get(name, "ghcr.io/coderpunch/harbor-" + name + ":" + self.release)
            self.assertEqual(container["image"], tag + "@" + DIGESTS[name])
            self.assertTrue(container["readinessProbe"])
            self.assertTrue(container["resources"]["requests"])

    def test_external_state_and_secrets(self):
        for (kind, _), doc in self.manifests.items():
            self.assertNotIn(kind, ("StatefulSet", "PersistentVolumeClaim"))
            if kind == "Secret":
                self.assertFalse(any((doc.get("data") or {}).values()))
                self.assertFalse(doc.get("stringData"))
        core = self.manifests["ConfigMap", "harbor-core"]["data"]
        self.assertEqual(core["POSTGRESQL_HOST"], SITE["postgres"])
        self.assertEqual(core["POSTGRESQL_SSLMODE"], "verify-full")
        storage = yaml.safe_load(self.manifests["ConfigMap", "harbor-registry"]["data"]["config.yml"])
        self.assertEqual(storage["storage"]["s3"]["bucket"], SITE["bucket"])
        self.assertTrue(storage["storage"]["s3"]["encrypt"])
        self.assertTrue(storage["redis"]["enableTLS"])
        self.assertEqual(storage["redis"]["password"], "")
        jobs = yaml.safe_load(self.manifests["ConfigMap", "harbor-jobservice"]["data"]["config.yml"])
        self.assertEqual([j["name"] for j in jobs["job_loggers"]], ["DB"])
        for component, variables in {
            "core": ["_REDIS_URL_CORE", "_REDIS_URL_REG"], "registry": ["REGISTRY_REDIS_PASSWORD"],
            "registryctl": ["REGISTRY_REDIS_PASSWORD"], "jobservice": ["JOB_SERVICE_POOL_REDIS_URL"],
            "exporter": ["HARBOR_REDIS_URL"],
        }.items():
            env = {v["name"]: v for v in self.containers[component]["env"]}
            for key in variables:
                self.assertEqual(env[key]["valueFrom"]["secretKeyRef"]["name"], "ha-redis")
        [ingress] = [m["spec"] for (kind, _), m in self.manifests.items() if kind == "Ingress"]
        self.assertEqual(ingress["tls"][0]["secretName"], "ha-edge-tls")
        self.assertEqual(ingress["rules"][0]["host"], SITE["host"])

    def test_no_partial_lock_or_unreviewed_site_input(self):
        for lock in ({}, DIGESTS | {"core": "latest"}, DIGESTS | {"wrong": DIGESTS["core"]}):
            with self.assertRaises(ValueError):
                values.generate(SITE, self.release, lock)
        for site in (SITE | {"redis": "x@y"}, SITE | {"password": "not-supported"}):
            with self.assertRaises(ValueError):
                values.generate(site, self.release, DIGESTS)
        for unreviewed in ("v2.15.4-cp.1", "v2.15.5-cp.0", "v2.16.1-cp.1", "v2.17.0-cp.1"):
            with self.assertRaises(ValueError):
                values.generate(SITE, unreviewed, DIGESTS)
        with self.assertRaises(subprocess.CalledProcessError):
            subprocess.run([sys.executable, HERE / "values.py", "--site", HERE / "site.example.json",
                            "--release", self.release], check=True, capture_output=True)


class MaintenanceChart(Chart):
    upstream = "v2.15.5"
    archive_var = "HARBOR_TEST_MAINTENANCE_CHART"


class Mirror(unittest.TestCase):
    def setUp(self):
        self.source = SITE["host"]
        self.target = "harbor-west.example.org"
        self.remote = {"id": 7, "url": "https://" + self.target, "type": "harbor", "status": "healthy"}
        self.policies = []
        self.writes = []
        self.runs = []

    def api(self, path, method="GET", body=None):
        if method == "GET":
            if path == "/registries/7":
                return self.remote
            if path.startswith("/replication/executions?policy_id=12"):
                return self.runs
            self.assertTrue(path.startswith("/replication/policies?q=name%3Dcp-dr-platform-r7&"))
            return self.policies
        self.writes.append((method, path))
        self.assertEqual(body["dest_registry"], {"id": 7})
        # Simulate response enrichment and omitted zero values in Harbor.
        row = {k: v for k, v in body.items() if v is not False and v != ""}
        row.update(id=12, src_registry={"id": 0}, dest_registry={"id": 7, "credential": "redacted"})
        self.policies = [row]

    def mirror(self, **kwargs):
        return replicate.reconcile(self.api, self.source, self.target, 7, "platform", **kwargs)

    def test_plan_apply_noop_pause_resume(self):
        plan = self.mirror()
        self.assertEqual(self.writes, [])
        self.assertTrue(plan["dry_run"])
        desired = plan["policy"]
        self.assertEqual(desired["filters"], [{"type": "name", "value": "platform/**"}])
        self.assertFalse(desired["replicate_deletion"] or desired["deletion"] or desired["override"])
        self.assertTrue(desired["single_active_replication"])
        self.assertEqual(desired["trigger"]["trigger_settings"]["cron"], "0 */15 * * * *")
        self.mirror(apply=True)
        self.assertEqual(self.mirror(apply=True)["action"], "unchanged")
        self.assertEqual(self.mirror(minutes=10)["action"], "update")
        self.assertNotIn("redacted", json.dumps(self.mirror()))
        self.assertEqual(self.writes, [("POST", "/replication/policies")])
        self.remote["status"] = "unhealthy"
        self.assertFalse(self.mirror(pause=True, apply=True)["policy"]["enabled"])
        self.assertEqual(self.mirror(pause=True, apply=True)["action"], "unchanged")
        self.remote["status"] = "healthy"
        self.assertTrue(self.mirror(apply=True)["policy"]["enabled"])
        self.assertEqual(self.writes[1:], [("PUT", "/replication/policies/12")] * 2)

    def test_refuse_wrong_targets_self_wildcards_and_foreign_policies(self):
        for change in ({"url": "https://other.example.org"}, {"insecure": True},
                       {"type": "docker"}, {"status": "unhealthy"}, {"id": 8}):
            with patch.dict(self.remote, change), self.assertRaises(replicate.Refused):
                self.mirror(apply=True)
        for target, project in ((self.source, "demo"), (self.target, "**"), (self.target, "other/**")):
            with self.assertRaises(replicate.Refused):
                replicate.reconcile(self.api, self.source, target, 7, project, apply=True)
        self.policies = [{"name": "cp-dr-platform-r7", "description": "another owner"}]
        with self.assertRaises(replicate.Refused):
            self.mirror(apply=True)
        self.assertEqual(self.writes, [])

    def test_reject_readback_drift_without_blind_retries(self):
        def drift(path, method="GET", body=None):
            result = self.api(path, method, body)
            if method == "POST":
                self.policies[0]["override"] = True
            return result
        with self.assertRaisesRegex(replicate.Refused, "readback"):
            replicate.reconcile(drift, self.source, self.target, 7, "platform", apply=True)
        self.assertEqual(self.writes, [("POST", "/replication/policies")])

    def test_recency_check_is_read_only_and_rejects_missing_or_stale_runs(self):
        self.mirror(apply=True)
        self.writes.clear()
        with self.assertRaises(replicate.Refused):
            self.mirror(check=30)
        now = datetime.now(timezone.utc)
        self.runs = [{"id": 15, "policy_id": 12, "status": "Succeed", "failed": 0,
                      "start_time": (now - timedelta(minutes=55)).isoformat()}]
        with self.assertRaises(replicate.Refused):
            self.mirror(check=30)
        self.runs[0]["start_time"] = (now - timedelta(minutes=10)).isoformat()
        self.assertEqual(self.mirror(check=30)["execution"], 15)
        self.assertEqual(self.writes, [])


class Recovery(unittest.TestCase):
    def test_check_tags_and_health(self):
        site = "harbor-west.example.org"
        digest = DIGESTS["core"]
        inventory = Mock()
        inventory.read_text.return_value = json.dumps({"platform/team/app:v1": digest})
        api = Mock(side_effect=[{"status": "healthy"}, {"digest": digest}])
        self.assertEqual(verify.verify(api, site, inventory)["verified_tags"], 1)
        api.assert_called_with("/projects/platform/repositories/team%252Fapp/artifacts/v1")
        for replies in ([{"status": "unhealthy"}],
                        [{"status": "healthy"}, {"digest": DIGESTS["portal"]}]):
            with self.assertRaises(client.Refused):
                verify.verify(Mock(side_effect=replies), site, inventory)
        inventory.read_text.return_value = '{"platform/app:v1": "x", "platform/app:v1": "y"}'
        with self.assertRaises(ValueError):
            verify.verify(api, site, inventory)
        inventory.read_text.return_value = "{}"
        with self.assertRaises(client.Refused):
            verify.verify(api, site, inventory)

    @patch("client.http.client.HTTPSConnection")
    def test_client_never_forwards_credentials_or_echoes_a_response(self, connection):
        response = connection.return_value.getresponse.return_value
        response.status = 302
        password = Mock()
        password.read_bytes.return_value = b"fixture"
        api = client.Harbor("harbor-east.example.org", "test", password)
        with self.assertRaisesRegex(client.Refused, "^Harbor returned HTTP 302 for GET$"):
            api("/health")
        connection.assert_called_once()
        connection.return_value.request.assert_called_once()
        response.read.assert_not_called()
        self.assertTrue(connection.call_args.kwargs["context"].check_hostname)
        with self.assertRaises(client.Refused):
            client.Harbor("http://other.example.org", "test", password)


if __name__ == "__main__":
    unittest.main()
