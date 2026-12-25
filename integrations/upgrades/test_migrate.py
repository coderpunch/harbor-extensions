"""Verify both real Helm renders with simulated cluster, registry and PostgreSQL boundaries."""
import copy
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import migrate as m
import rollout as r
import test_rollout as fixture
import test_read_route


class Cluster(fixture.Fake):
    def __init__(self, failure=None, source=m.DEFAULT):
        super().__init__()
        self.failure = failure
        self.phases = []
        self.source = source
        self.target_revision = 8 if source == m.TARGET else 9

    def run(self, tool, sub, *args, **kwargs):
        if (tool, sub) == ("helm", "template"):
            self.commands.append((tool, sub, *args))
            raw = fixture.REAL_RUN(tool, sub, *args)
            values = r.read_json(args[-1])
            n = {"current": 7, "stopped": 8, "v2.16.0-cp.8": self.target_revision,
                 "v2.16.0-cp.14": self.target_revision}[args[-1].stem]
            self.releases[n] = (values, raw)
            return raw
        return super().run(tool, sub, *args, **kwargs)

    def helm(self, sub, args):
        if sub == "history":
            app = self.source if self.rev < self.target_revision else m.TARGET
            chart = "harbor-" + m.SOURCES[app].chart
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
        expected = "harbor.tgz" if self.rev + 1 == self.target_revision else "source.tgz"
        assert args[1].name == expected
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
        if args[0] == "pods" and self.rev != 8:
            selector = args[args.index("-l") + 1]
            raw = self.releases[self.rev][1]
            [template] = [dep["spec"]["template"] for (kind, _), dep in r.resources(raw).items()
                          if kind == "Deployment" and selector == ",".join(
                              f"{k}={v}" for k, v in sorted(dep["spec"]["selector"]["matchLabels"].items()))]
            if self.failure == "profile-drift":
                template["spec"]["containers"][0]["env"] = [{"name": "HARBOR_ORGANIZATIONS", "value": "false"}]
            template["status"] = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
            return json.dumps({"items": [template] * 3})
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
            if self.rev == 7 or self.rev == self.target_revision:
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
        installed = m.SOURCES[self.fake.source].schema
        assert version == (190 if self.fake.rev == self.fake.target_revision else installed)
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
        self.fake = Cluster(source=self.args.source_version)

    def select(self, version):
        self.fake = Cluster(source=version)
        self.args.source_version = version
        d = self.args.chart.parent
        chart = {m.DEFAULT: "source.tgz", m.TARGET: "harbor.tgz"}.get(version, version+".tgz")
        self.args.source_chart = d/chart
        schema = m.SOURCES[version].schema
        self.args.migration_sql = d/"190.sql" if schema < 190 else None
        self.args.migration_181_sql = d/"181.sql" if schema == 180 else None

    def custom(self, management=True, core=m.CP12_CORE):
        self.args.source_release = shutil.copytree(Path(__file__).parent / "fixtures/cp12", self.root / "cp12")
        self.args.management_profile = management
        target = self.args.target / "release.json"
        self.args.target_tag = "v2.16.0-cp.14"
        fixture.save(target, dict(r.read_json(target), tag=self.args.target_tag))
        receipt = {k: v for k, v in self.receipt.items() if k not in ("checks", "binding", "schema")}
        fixture.save(self.args.receipt, fixture.backup.readiness(
            dict(receipt, schema=fixture.backup.RESTORE), graph_sha256="1" * 64,
            image="sha256:" + "2" * 64, core_sha256=core, blobs=2))

    def test_custom_upgrade(self):
        self.custom()
        plan = self.invoke()["plan"]
        self.assertEqual(plan["source"]["release"]["inventorySHA256"], m.CP12_SHA256)
        self.assertEqual(plan["source"]["release"]["tag"], m.CP12)
        env = plan["source"]["values"]["core"]["extraEnvVars"]
        self.assertEqual([(x["name"], x["value"]) for x in env if x["name"].startswith("HARBOR_")],
                         [("HARBOR_FEATURE_MANAGEMENT", "true"), ("HARBOR_ORGANIZATIONS", "true")])
        for component in r.CUSTOM:
            image = plan["source"]["values"][component]["image"]
            self.assertEqual(image["repository"], "ghcr.io/coderpunch/harbor-" + component)
            self.assertTrue(image["tag"].startswith(m.CP12 + "@sha256:"))
        self.approve()
        with patch.object(m, "sql_read", return_value=b"0" * 64) as probe:
            self.assertEqual(self.invoke()["revision"], 9)
            self.assertEqual(3, probe.call_count)
        self.assertEqual([181, 8, 181, 9, 190], self.fake.phases)
        self.assertEqual(12, sum(cmd[1] == "verify-attestation" for cmd in self.fake.commands))

    def test_custom_services(self):
        self.custom(management=False)
        self.args.service_profile = Path(__file__).parent / "cp12-services.example.json"
        preview = self.invoke()["plan"]
        for side in ("source", "target"):
            self.assertNotEqual(preview[side]["chartSHA256"], preview[side]["renderedChartSHA256"])
        self.approve()
        with patch.object(m, "sql_read", return_value=b"a" * 64):
            self.assertEqual(self.invoke()["revision"], 9)
        for n in (7, 8, 9):
            objects = r.resources(self.fake.releases[n][1])
            for component, wanted in (("core", {"cp-packages-v1", "cp-transfers-v1"}),
                                      ("jobservice", {"cp-worker-v1", "cp-transfers-v1"})):
                spec = objects["Deployment", "harbor-" + component]["spec"]["template"]["spec"]
                self.assertEqual(wanted, {v["secret"]["secretName"] for v in spec["volumes"]
                                          if v["name"].startswith("cp-")})

    def test_custom_services_reject_unreviewed_features(self):
        self.custom(management=False)
        profile = r.read_json(Path(__file__).parent / "cp12-services.example.json")
        self.args.service_profile = self.root / "features"
        fixture.save(self.args.service_profile, dict(profile, portal={"organizations": True}))
        with self.assertRaisesRegex(r.Refused, "Unreviewed cp.12"):
            self.invoke()

    def test_custom_release_cannot_substitute_another_signed_source(self):
        self.custom()
        path = self.args.source_release / "release.json"
        release = r.read_json(path)
        release["images"]["core"]["digest"] = fixture.digest(2)
        fixture.save(path, release)
        with self.assertRaisesRegex(r.Refused, "Unreviewed custom"):
            self.invoke()
        self.assertFalse(self.fake.actions())

    def test_custom_checkpoint_requires_original_core(self):
        self.custom(core="3" * 64)
        with self.assertRaisesRegex(r.Refused, "restore trial"):
            self.invoke()

    def test_custom_profile_is_explicit(self):
        self.args.management_profile = True
        with self.assertRaisesRegex(r.Refused, "Management requires"):
            self.invoke()
        self.custom()
        self.select("2.15.4")
        with self.assertRaisesRegex(r.Refused, "Only the 2.15.5"):
            self.invoke()
        self.select("2.15.5")
        self.approve()
        self.args.management_profile = False
        with self.assertRaisesRegex(r.Refused, "exact plan"):
            self.invoke()

    def test_custom_source_checks_before_shutdown(self):
        self.custom()
        self.approve()
        for failure in ("verify-blob", "verify-attestation", "profile-drift", "bad-state"):
            with self.subTest(failure=failure), patch.object(m, "sql_read", return_value=b""):
                self.fake = Cluster(failure=failure)
                with self.assertRaises(r.Refused):
                    self.invoke()
                self.assertFalse(self.fake.actions())

    def test_custom_state_drift_preserves_lock(self):
        self.custom(management=False)
        self.approve()
        for stop in (1, 2):
            with self.subTest(stop=stop), patch.object(m, "sql_read", side_effect=[b"a" * 64] * stop + [b"b" * 64]):
                self.fake = Cluster()
                with self.assertRaisesRegex(r.Refused, "Keep lock and fence"):
                    self.invoke()
                self.assertEqual(["upgrade"] * stop, self.fake.actions())
                self.assertTrue(self.fake.owner)

    def test_all_reviewed_stock_sources(self):
        paths = {"2.15.0": 180, "2.15.1": 180, "2.15.2": 180,
                 "2.15.4": 181, "2.15.5": 181, "2.16.0": 190}
        self.assertEqual(set(m.SOURCES), set(paths))
        for version, schema in paths.items():
            with self.subTest(version=version):
                self.select(version)
                self.args.apply = None
                plan = self.invoke()["plan"]
                self.assertEqual(plan["source"]["version"], version)
                self.assertEqual(plan["database"]["from"], schema)
                scripts = {str(n) for n in (181, 190) if n > schema}
                self.assertEqual(set(plan["database"]["migrationsSHA256"]), scripts)
                self.assertEqual("shutdown" in plan, schema != 190)
                self.approve()
                result = self.invoke()
                self.assertEqual(result["revision"], 8 if schema == 190 else 9)
                self.assertEqual([190, 8, 190] if schema == 190 else [schema, 8, schema, 9, 190],
                                 self.fake.phases)
                self.assertEqual(self.fake.owner, "")

    def test_mixed_source_approval_or_script_rejected(self):
        self.approve()
        self.select("2.15.4")
        with self.assertRaisesRegex(r.Refused, "migration approvals"):
            self.invoke()
        self.assertFalse(self.fake.actions())
        self.select("2.15.2")
        for key, invalid, message in (("source_chart", self.args.chart, "checksum"),
                                       ("migration_181_sql", self.args.migration_sql, "checksum"),
                                       ("migration_181_sql", None, "missing SQL"),
                                       ("migration_sql", None, "missing SQL")):
            with self.subTest(key=key), patch.object(self.args, key, invalid):
                with self.assertRaisesRegex(r.Refused, message):
                    self.invoke()
        self.select("2.16.0")
        self.args.migration_sql = self.args.chart.parent/"190.sql"
        with self.assertRaisesRegex(r.Refused, "Unexpected or missing SQL"):
            self.invoke()
        self.assertFalse(self.fake.commands)

    def test_adoption_no_shutdown_or_recovery_across_uncertain_state(self):
        self.select("2.16.0")
        self.approve()
        for error in ("schema-7", "schema-8", "failed-8", "lost"):
            with self.subTest(error=error):
                self.fake = Cluster(error, source=m.TARGET)
                with self.assertRaises(r.Refused):
                    self.invoke()
                if error == "schema-7":
                    self.assertFalse(self.fake.actions())
                    self.assertFalse(self.fake.owner)
                else:
                    self.assertTrue(self.fake.owner)
                    self.assertEqual(self.fake.actions(), ["upgrade"])

    def test_adoption_forbids_extra_changes(self):
        self.select("2.16.0")
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            _, _, before, idle, after = m.build(self.args, Path(tmp))
        self.assertIsNone(idle)
        pins = r.read_json(r.HERE / "upstream-pins.json")
        after.manifest["Deployment", "harbor-core"]["spec"]["replicas"] += 1
        with self.assertRaisesRegex(r.Refused, "outside the three approved images"):
            m.check_transition(before, idle, after, pins[m.TARGET], m.TARGET)
        before.manifest["Deployment", "harbor-core"]["spec"]["template"]["spec"]["containers"][0]["image"] = "drift"
        with self.assertRaisesRegex(r.Refused, "Unexpected source images"):
            m.check_transition(before, idle, after, pins[m.TARGET], m.TARGET)

    def test_offline_preparation(self):
        # Point every download at local caches containing the already verified CI inputs.
        cache = self.root/"cache"
        cache.mkdir()
        source = self.args.chart.parent
        env = {"PATH": os.environ["PATH"], "HARBOR_CHART_TGZ": str(self.args.chart),
               "HARBOR_STOCK_CACHE": str(cache)}
        for version, profile in m.SOURCES.items():
            self.select(version)
            name = "harbor-" + profile.chart + ".tgz"
            (cache/name).write_bytes(self.args.source_chart.read_bytes())
        for version, (name, _) in m.SQL.items():
            (cache/name).write_bytes((source/f"{version}.sql").read_bytes())

        def prepare(version, dest):
            return subprocess.run([r.HERE/"prepare-migration.sh", dest, version], env=env,
                                  capture_output=True, timeout=15).returncode

        for version, profile in m.SOURCES.items():
            with self.subTest(version=version):
                dest = self.root/version
                self.assertEqual(prepare(version, dest), 0)
                scripts = {f"{n}.sql" for n in m.SQL if n > profile.schema}
                self.assertEqual({p.name for p in dest.iterdir()}, scripts | {"source.tgz", "harbor.tgz"})
                self.assertEqual((dest/"source.tgz").read_bytes(),
                                 (cache/("harbor-" + profile.chart + ".tgz")).read_bytes())
                self.assertNotEqual(prepare(version, dest), 0)
        self.assertNotEqual(prepare("2.15.3", self.root/"unknown"), 0)
        (cache/m.SQL[181][0]).write_bytes(b"changed")
        self.assertNotEqual(prepare("2.15.2", self.root/"tampered"), 0)
        self.assertFalse((self.root/"tampered").exists())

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

    def reader(self):
        reads, delay = self.enterContext(test_read_route.setup())
        self.args.read_route = self.root / "route.json"
        self.args.read_source = reads.source.host
        self.args.read_standby = reads.standby.host
        self.args.read_drain_seconds = 35
        self.args.read_access_reviewed = True
        self.enterContext(patch.object(m.read_route, "connect", return_value=reads))
        return reads, delay

    def test_reader_sequence_and_fencing(self):
        reads, delay = self.reader()
        preview = self.invoke()
        self.assertEqual("harbor-schema-upgrade-read-standby-v1", preview["plan"]["operation"])
        self.assertFalse(self.fake.actions() or reads.route.moves or delay.called)
        self.approve()
        self.assertEqual(preview["approval"], self.args.apply)
        revisions = []
        reads.route.after_change = lambda: revisions.append(self.fake.rev)
        result = self.invoke()
        self.assertEqual(revisions, [7, 9])
        self.assertEqual(result["readAliasTarget"], reads.source.host)
        self.assertTrue(result["read_only"])
        self.assertFalse(reads.source.writes or reads.standby.writes)
        self.assertEqual(2, delay.call_count)
        self.assertEqual([181, 181, 8, 181, 9, 190], self.fake.phases)
        self.assertEqual("", self.fake.owner)

    def test_reader_interruption_stays_fenced(self):
        for error in ("schema-8", "lost", "failed-9", "schema-9"):
            with self.subTest(error=error):
                self.args.apply = None
                reads, _ = self.reader()
                self.approve()
                self.fake.failure = error
                with self.assertRaisesRegex(r.Refused, "No Helm rollback"):
                    self.invoke()
                self.assertEqual(reads.route.current(), reads.standby.host)
                self.assertTrue(self.fake.owner)
                self.assertFalse(reads.source.writes or reads.standby.writes)

    def test_reader_approvals_and_drift(self):
        reads, _ = self.reader()
        self.approve()
        with patch.object(self.args, "read_source", "other.example.org"), self.assertRaisesRegex(r.Refused, "matching"):
            self.invoke()
        with patch.object(self.args, "read_access_reviewed", False), self.assertRaisesRegex(r.Refused, "approvals"):
            self.invoke()
        reads.source.role = reads.standby.role = 2
        with self.assertRaisesRegex(r.Refused, "approvals"):
            self.invoke()
        self.assertFalse(self.fake.owner or self.fake.actions() or reads.route.moves)
        self.select("2.16.0")
        with self.assertRaisesRegex(r.Refused, "schema migration"):
            self.invoke()

    def test_standby_drift_after_shutdown_blocks_schema_change(self):
        reads, _ = self.reader()
        self.approve()
        original = self.fake.helm

        def change_reader(sub, args):
            result = original(sub, args)
            if self.fake.rev == 8:
                reads.standby.role = 1
            return result

        self.fake.helm = change_reader
        with self.assertRaisesRegex(r.Refused, "Inventory or access"):
            self.invoke()
        self.assertEqual(reads.route.current(), reads.standby.host)
        self.assertEqual(["upgrade"], self.fake.actions())
        self.assertTrue(self.fake.owner)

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
            m.check_transition(before, idle, changed, pins[m.DEFAULT], m.DEFAULT)
        idle.manifest["Deployment", "harbor-core"]["spec"]["replicas"] = 1
        with self.assertRaisesRegex(r.Refused, "shutdown"):
            m.check_transition(before, idle, after, pins[m.DEFAULT], m.DEFAULT)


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
