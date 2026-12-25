"""Deterministic external recovery checks. No cluster, cloud or application credentials."""
from base64 import b64encode
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import uuid

import ha_backends as infra
import ha_controller as c


def site(side):
    return dict(host=side + ".example.test", namespace="harbor", namespaceUID=str(uuid.uuid4()),
                release="harbor", context=side, postgres="pg-" + side + ".example.test",
                redis="redis-" + side + ".example.test", binding=c.digest(side),
                s3=dict(bucket="demo-" + side, region="us-east-1", owner="123456789012",
                        prefix="docker/registry/v2/", maxObjects=10, maxBytes=200000, maxVersions=100))


class Store:
    def __init__(self, side):
        self.id = dict(database=dict(cluster=side, database="9", grants="same"),
                       redis=side, versions=side, cluster=dict(binding=c.digest(side),
                       identity="same", credentials={"ha-postgres": side}))
        self.checkpoint = dict(database="same", registry="same", keys="same", grants="same", redis="empty")
        self.lsn = 1234
        self.frozen = True

    def sample(self, *, frozen, measure=False):
        c.require(frozen == self.frozen, "Unexpected application mode")
        return deepcopy(self.id), self.lsn, deepcopy(self.checkpoint) if measure else None


class HA(unittest.TestCase):
    def setUp(self):
        self.topology = {side: site(side) for side in ("source", "target")}
        self.plan = dict(created=int(time.time()), until=int(time.time()) + 600,
                         source=self.topology["source"]["host"], target=self.topology["target"]["host"],
                         inventory="1" * 64)
        self.args = self.topology, self.plan, c.digest(self.plan)
        self.source, self.target = Store("source"), Store("target")
        self.seal = c.seal(self.source, *self.args)

    def replay(self):
        return c.replay(self.target, *self.args, self.seal, c.digest(self.seal))

    def test_topology_must_be_distinct_and_approved(self):
        c.validate(self.topology, self.plan, c.digest(self.topology))
        for key in ("host", "postgres", "redis", "context", "namespaceUID", "binding", "s3"):
            topo = deepcopy(self.topology)
            topo["target"][key] = topo["source"][key]
            with self.subTest(key=key), self.assertRaises(c.Refused):
                c.validate(topo, self.plan, c.digest(topo))
        with self.assertRaises(c.Refused):
            c.validate(self.topology, self.plan, "f" * 64)

    def test_match_final_cut_only(self):
        replica = self.replay()
        with self.assertRaises(c.Refused):
            c.witness(self.target, *self.args, replica)
        self.target.frozen = False
        records = []
        for side, record in ((self.source, self.seal), (self.target, replica)):
            result = c.witness(side, *self.args, record)
            records.append([result[k] for k in ("state", "incident", "watermark", "fenced_at", "plan")])
        self.assertEqual(records[0], records[1])

    def test_lag_or_changed_keys_rejected(self):
        for field in self.target.checkpoint:
            with self.subTest(field=field), patch.dict(self.target.checkpoint, {field: "stale"}), \
                    self.assertRaises(c.Refused):
                self.replay()
        with self.assertRaises(c.Refused):
            c.replay(self.target, *self.args, self.seal, "x" * 64)

    def test_backend_aliases_refused(self):
        for path in (("database", "cluster"), ("cluster", "credentials")):
            table, key = path
            with patch.dict(self.target.id[table], {key: self.source.id[table][key]}), self.assertRaises(c.Refused):
                self.replay()
        self.target.id["redis"] = "source"
        with self.assertRaises(c.Refused):
            self.replay()

    def test_activation_requires_same_endpoints_and_state(self):
        record = self.replay()
        self.target.frozen = False
        for k in self.target.id:
            changed = dict(self.target.id["cluster"], identity="new") if k == "cluster" else "different"
            with self.subTest(key=k), patch.dict(self.target.id, {k: changed}), self.assertRaises(c.Refused):
                c.witness(self.target, *self.args, record)
        self.target.lsn -= 1
        with self.assertRaises(c.Refused):
            c.witness(self.target, *self.args, record)

    def test_observation_deadline_and_drift(self):
        with patch("time.monotonic", side_effect=[1, 27]), self.assertRaises(c.Refused):
            c.seal(self.source, *self.args)
        with patch("time.time", return_value=self.plan["until"]), self.assertRaises(c.Refused):
            self.replay()
        captured = self.source.sample(frozen=True)
        altered = self.source.sample(frozen=True, measure=True)
        altered[0]["versions"] = "moved"
        with patch.object(self.source, "sample", side_effect=[captured, altered, captured]), self.assertRaises(c.Refused):
            c.seal(self.source, *self.args)

    def test_evidence_withdrawn(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        record, spool = root / "fence", root / "spool"
        c.save(record, self.seal)
        spool.mkdir(mode=0o700)
        result = spool / (self.args[-1] + ".json")

        def lose(_):
            self.assertTrue(result.is_file())
            self.source.frozen = False

        with patch("time.sleep", side_effect=lose), self.assertRaises(c.Refused):
            c.publish(self.source, *self.args, record, c.digest(self.seal), spool, True)
        self.assertFalse(result.exists())

    def test_s3_deny_must_be_unconditional(self):
        client = Mock()
        config = infra.s3.load_config(self.topology["source"]["s3"])
        rule = dict(Effect="Deny", Principal="*", Resource="arn:aws:s3:::demo-source/*",
                    NotAction=["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectAttributes",
                               "s3:GetObjectVersionAttributes"])
        error = RuntimeError()
        error.response = {"Error": {"Code": "NoSuchLifecycleConfiguration"}}
        client.get_bucket_lifecycle_configuration.side_effect = error
        for extra in ({}, {"Condition": {}}, {"Principal": "another"}, {"NotAction": ["s3:PutObject"]}):
            client.get_bucket_policy.return_value = dict(Policy=json.dumps({"Statement": [{**rule, **extra}]}))
            if not extra:
                infra.bucket_guard(config, client)
                client.get_bucket_lifecycle_configuration.side_effect = None
                with self.assertRaises(c.Refused):
                    infra.bucket_guard(config, client)
                client.get_bucket_lifecycle_configuration.side_effect = error
                continue
            with self.assertRaises(c.Refused):
                infra.bucket_guard(config, client)

    def test_redis_requires_live_and_persistent_fence(self):
        client = Mock()
        client.info.side_effect = dict(server=dict(redis_mode="standalone", run_id="r"),
                                       replication=dict(role="master", connected_slaves=0), keyspace={}).get
        client.config_get.return_value = dict(aclfile="/etc/redis/harbor.acl")
        client.acl_whoami.return_value = "dr"
        client.acl_users.return_value = ["default", "dr"]
        client.acl_getuser.side_effect = lambda account: {"flags": ["off"]} if account == "default" else {
            "flags": ["on"], "passwords": ["hash"]}
        client.client_list.return_value = [{"user": "dr"}]
        acl = "user default off\nuser dr on #" + "a" * 64
        self.assertEqual(infra.redis_status(client, acl, True), "r")
        for changed in ("", acl.replace("off","on"), acl + "\nuser third on"):
            with self.assertRaises(c.Refused):
                infra.redis_status(client, changed, True)
        client.client_list.return_value = [{"user":"default"}]
        with self.assertRaises(c.Refused):
            infra.redis_status(client, acl, True)


class Kubernetes(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "kubeconfig").touch(mode=0o600)
        self.site = site("source")

        def meta(name):
            return dict(name=name, uid=name, namespace="harbor", generation=1)

        def encode(data):
            return b64encode(data.encode()).decode()

        names = sorted(infra.LOCAL | infra.SHARED | {"issuer-policy"})
        secrets = [dict(metadata=meta(n), data={k: encode("test") for k in
                   ("REGISTRY_STORAGE_S3_ACCESSKEY", "REGISTRY_PASSWD", "tls.key", "password")}) for n in names]
        self.bucket = secrets[names.index("ha-s3")]
        self.bucket["data"] = {k: encode("test") for k in ("REGISTRY_STORAGE_S3_ACCESSKEY", "REGISTRY_STORAGE_S3_SECRETKEY")}
        self.secret = secrets[names.index("issuer-policy")]
        for i, field in enumerate(("core-url", "jobs-url", "registry-url")):
            tail = "" if i == 1 else "?idle_timeout_seconds=30"
            secrets[names.index("ha-redis")]["data"][field] = encode(
                f"rediss://:test@{self.site['redis']}:6379/{i}{tail}")
        volumes = [{"name": n, "secret": {"secretName": n}} for n in names]
        volumes[names.index("issuer-policy")]["name"] = "cp-workload"
        template = {"spec": {"volumes": volumes, "containers": [{}]}}
        self.deploy = [dict(metadata=meta("harbor-" + n), spec=dict(replicas=0, template=template),
                            status=dict(observedGeneration=1)) for n in infra.APPS]
        store = self.site["s3"]
        config = dict(storage=dict(s3=dict(region=store["region"], bucket=store["bucket"], secure=True,
                                           encrypt=True, v4auth=True), redirect=dict(disable=True)),
                      redis=dict(addr=self.site["redis"] + ":6379", enableTLS=True, db=2))
        self.core = dict(POSTGRESQL_HOST=self.site["postgres"], POSTGRESQL_PORT="5432",
                         POSTGRESQL_USERNAME="harbor", POSTGRESQL_DATABASE="registry",
                         POSTGRESQL_SSLMODE="verify-full", EXT_ENDPOINT="https://" + self.site["host"])
        exporter = dict(HARBOR_DATABASE_HOST=self.site["postgres"], HARBOR_DATABASE_PORT="5432",
                        HARBOR_DATABASE_USERNAME="harbor", HARBOR_DATABASE_DBNAME="registry",
                        HARBOR_DATABASE_SSLMODE="verify-full")
        maps = {"core": self.core, "exporter-env": exporter, "registry": {"config.yml": json.dumps(config)}}
        self.data = {"namespace": dict(metadata=dict(uid=self.site["namespaceUID"], name="harbor"),
                                       status=dict(phase="Active")),
                     "deployments.apps": dict(items=self.deploy),
                     "resourcequota": dict(metadata=meta(infra.QUOTA), spec=dict(hard=dict(pods="0")),
                                           status=dict(hard=dict(pods="0"), used=dict(pods="0"))),
                     "pods": dict(items=[]), "secrets": dict(items=secrets),
                     "configmaps": dict(items=[dict(metadata=meta("harbor-" + k), data=v) for k, v in maps.items()])}

        def invoke(cmd):
            self.assertIn("--context", cmd)
            self.assertIn("--kubeconfig", cmd)
            return json.dumps(self.data[cmd[cmd.index("get") + 1]])

        self.enterContext(patch("ha_backends.invoke", side_effect=invoke))

    def probe(self, frozen=True):
        return infra.k8s(self.site, self.root, frozen)

    def test_release_and_endpoint_binding(self):
        frozen = self.probe()
        for workload in self.deploy:
            workload["spec"]["replicas"] = 3
            workload["status"].update(replicas=3, readyReplicas=3, updatedReplicas=3, availableReplicas=3)
        self.assertEqual(frozen, self.probe(False))
        with self.assertRaises(c.Refused):
            self.probe()
        self.secret["data"]["password"] = "YWJj"
        self.assertNotEqual(frozen["identity"], self.probe(False)["identity"])
        self.core["POSTGRESQL_HOST"] = "other.example.test"
        with self.assertRaises(c.Refused):
            self.probe(False)

    def test_bucket_override_forbidden(self):
        self.bucket["data"]["REGISTRY_STORAGE_S3_BUCKET"] = "YWJj"
        with self.assertRaises(c.Refused):
            self.probe()

    def test_drain_quota_identity_and_termination(self):
        for value, change in ((self.data["namespace"]["metadata"], {"uid": "foreign"}),
                              (self.data["resourcequota"]["spec"], {"scopes": ["BestEffort"]}),
                              (self.data["pods"], {"items": [dict(metadata=dict(namespace="harbor", name="live"))]}),
                              (self.deploy[0]["metadata"], {"deletionTimestamp": "now"}),
                              (self.deploy[0]["status"], {"replicas": 1})):
            with self.subTest(change=change), patch.dict(value, change), self.assertRaises(c.Refused):
                self.probe()


if __name__ == "__main__":
    unittest.main()
