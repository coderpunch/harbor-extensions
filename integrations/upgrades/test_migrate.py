"""Verify both real Helm renders with simulated cluster, registry and PostgreSQL boundaries."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import migrate as m
import rollout as r
import test_rollout as fixture


class Cluster(fixture.Fake):
    def __init__(self, failure=None):
        super().__init__()
        self.failure = failure
        self.phases = []

    def run(self, tool, sub, *args, **kwargs):
        if (tool, sub) == ("helm", "template"):
            self.commands.append((tool, sub, *args))
            raw = fixture.REAL_RUN(tool, sub, *args)
            values = r.read_json(args[-1])
            n = {"current": 7, "stopped": 8, "v2.16.0-cp.8": 9}[args[-1].stem]
            self.releases[n] = (values, raw)
            return raw
        return super().run(tool, sub, *args, **kwargs)

    def helm(self, sub, args):
        if sub == "history":
            chart, app = ("harbor-1.19.5", "2.15.5") if self.rev <= 8 else ("harbor-1.20.0", "2.16.0")
            if self.failure == "wrong-version":
                app = "2.15.4"
            return json.dumps([dict(chart=chart, app_version=app, revision=self.rev, status=self.status)])
        if sub == "get":
            n = int(args[args.index("--revision") + 1])
            values, raw = self.releases[n]
            if args[0] == "values":
                return json.dumps(values)
            if self.failure == "manifest" and n == 8:
                return b""
            return raw
        assert sub == "upgrade" and self.owner
        assert "--atomic" not in args and "--rollback-on-failure" not in args
        assert {"--no-hooks", "--reset-values", "--wait"} <= set(args)
        assert args[1].name == ("source.tgz" if self.rev == 7 else "harbor.tgz")
        self.rev += 1
        assert r.read_json(args[args.index("-f") + 1]) == self.releases[self.rev][0]
        self.phases.append(self.rev)
        if self.failure == f"failed-{self.rev}":
            raise r.Refused("simulated failure")
        if self.failure == "lost" and self.rev == 8:
            self.owner = "someone else"
        return b""

    def kube(self, sub, args):
        if args[0] == "horizontalpodautoscalers":
            item = {"spec": {"scaleTargetRef": {"kind": "Deployment", "name": "harbor-core"}}}
            return json.dumps({"items": [item] if self.failure == "autoscale" else []})
        if args[0] == "pods":
            assert args[args.index("-l")+1] == "release=harbor" and self.rev == 8
            return json.dumps({"items": [{"metadata": {"deletionTimestamp": "now"}}]
                               if self.failure == "pods" else []})
        if args[0] == "deployment" and sub == "get":
            raw = self.releases[self.rev][1]
            dep = r.resources(raw)["Deployment", args[1]]
            dep["metadata"].update(generation=2, annotations={"meta.helm.sh/release-name": "harbor",
                                                           "meta.helm.sh/release-namespace": "harbor"})
            dep["status"] = {"observedGeneration": 2}
            if self.rev != 8:
                dep["status"].update(replicas=3, readyReplicas=3, availableReplicas=3, updatedReplicas=3)
            elif self.failure == "terminating":
                dep["status"].update(terminatingReplicas=1)
            elif self.failure == "resumed":
                dep["spec"]["replicas"] = 1
            return json.dumps(dep)
        return super().kube(sub, args)


class Tests(fixture.Harness):
    def setUp(self):
        super().setUp()
        self.fake = Cluster()
        a = self.args
        self.args = m.parse([
            "--source-chart", str(a.chart.parent/"source.tgz"), "--chart", str(a.chart),
            "--migration-sql", str(a.chart.parent/"190.sql"), "--site", str(a.site),
            "--target", str(a.target), "--target-tag", a.target_tag,
            "--release", a.release, "--namespace", a.namespace, "--namespace-uid", a.namespace_uid,
            "--context", a.context, "--revision", str(a.revision), "--receipt", str(a.receipt),
            "--archive", str(a.archive), "--pg-user", "schema_reader", "--pg-root-ca", str(self.root/"ca.pem"),
        ])
        self.args.pg_root_ca.write_text("Synthetic CA")
        self.enterContext(patch.object(m, "probe", side_effect=self.probe))

    def probe(self, args, work, site, version):
        assert version == (190 if self.fake.rev == 9 else 181)
        self.fake.phases.append(version)
        if self.fake.failure == f"schema-{self.fake.rev}":
            raise r.Refused("Wrong schema")

    def invoke(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            return m.execute(self.args, Path(tmp))

    def approve(self):
        self.args.apply = self.invoke()["approval"]
        self.args.kubeconfig = Path("/does/not/exist")
        self.args.pg_passfile = self.root/"password"
        self.args.migration_reviewed = self.args.traffic_isolated = True
        self.fake = Cluster()

    def test_preview(self):
        first = self.invoke()
        self.assertTrue(first["dry_run"])
        self.assertEqual(first["approval"], self.invoke()["approval"])
        self.assertEqual(first["plan"]["database"]["from"], 181)
        self.assertEqual(first["plan"]["target"]["revision"], 9)
        self.assertEqual(["verify-blob", "template", "template", "template"],
                         [cmd[1] for cmd in self.fake.commands[:4]])
        self.assertEqual([], self.fake.phases)
        self.assertEqual(8, len(self.fake.commands))

    def test_successful_outage(self):
        self.approve()
        self.assertEqual(self.invoke()["revision"], 9)
        self.assertEqual([181, 8, 181, 9, 190], self.fake.phases)
        self.assertEqual(["upgrade", "upgrade"], self.fake.actions())
        self.assertEqual("", self.fake.owner)
        self.assertEqual(2, self.fences.call_count)
        self.assertEqual(6, sum(cmd[1] == "verify-attestation" for cmd in self.fake.commands))

    def test_fail_closed(self):
        self.approve()
        for failure in ("failed-8", "schema-8", "manifest", "lost", "resumed",
                        "failed-9", "schema-9", "pods", "terminating"):
            with self.subTest(failure=failure):
                self.fake = Cluster(failure)
                with patch.object(m.time, "monotonic", side_effect=[0, 999] * 10):
                    with self.assertRaisesRegex(r.Refused, "No Helm rollback"):
                        self.invoke()
                self.assertTrue(self.fake.owner)
                upgrades = 2 if failure in ("failed-9", "schema-9") else 1
                self.assertEqual(["upgrade"] * upgrades, self.fake.actions())

    def test_reject_before_outage(self):
        self.approve()
        for failure in ("wrong-version", "autoscale", "writable", "verify-blob", "verify-attestation",
                        "schema-7"):
            with self.subTest(failure=failure):
                self.fake = Cluster(failure)
                with self.assertRaises(r.Refused):
                    self.invoke()
                self.assertFalse(self.fake.owner)
                self.assertFalse(self.fake.actions())

    def test_mandatory_approvals(self):
        self.approve()
        for key in ("migration_reviewed", "traffic_isolated", "pg_passfile", "kubeconfig"):
            with self.subTest(key=key), patch.object(self.args, key, None):
                with self.assertRaisesRegex(r.Refused, "migration approvals"):
                    self.invoke()
        self.args.pg_root_ca.write_text("Another CA")
        with self.assertRaisesRegex(r.Refused, "migration approvals"):
            self.invoke()
        self.assertFalse(any(cmd[0] == "kubectl" for cmd in self.fake.commands))

    def test_artifact_pin_checks(self):
        for key in ("source_chart", "chart", "migration_sql"):
            with self.subTest(key=key), patch.object(self.args, key, self.args.archive):
                with self.assertRaisesRegex(r.Refused, "checksum"):
                    self.invoke()
        self.assertEqual([], self.fake.commands)

    def test_structural_allowlist(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            _, _, before, idle, after = m.build(self.args, Path(tmp))
        pins = r.read_json(r.HERE / "upstream-pins.json")
        changed = copy.deepcopy(after)
        changed.manifest["Job", "migration-hook"] = {}
        with self.assertRaisesRegex(r.Refused, "allowlist"):
            m.check_transition(before, idle, changed, pins["source"])
        idle.manifest["Deployment", "harbor-core"]["spec"]["replicas"] = 1
        with self.assertRaisesRegex(r.Refused, "shutdown"):
            m.check_transition(before, idle, after, pins["source"])


class Probe(unittest.TestCase):
    def test_query_scope_and_error_redaction(self):
        args = SimpleNamespace(pg_user="schema_reader")
        with patch.dict(os.environ, {"PGHOST": "other", "PGPASSWORD": "never-forward"}), \
                patch.object(subprocess, "run") as runner:
            runner.return_value.stdout = b"t\n"
            m.probe(args, Path("/scratch"), {"postgres": "postgres.example.org"}, 181)
            env = runner.call_args.kwargs["env"]
            self.assertNotIn("PGPASSWORD", env)
            self.assertEqual("verify-full", env["PGSSLMODE"])
            self.assertEqual("postgres.example.org", env["PGHOST"])
            self.assertIn("default_transaction_read_only=on", env["PGOPTIONS"])
            runner.side_effect = subprocess.CalledProcessError(1, "psql", stderr=b"private")
            with self.assertRaisesRegex(r.Refused, "^Cannot confirm Harbor schema 190$"):
                m.probe(args, Path("/scratch"), {"postgres": "postgres.example.org"}, 190)


if __name__ == "__main__":
    unittest.main()
