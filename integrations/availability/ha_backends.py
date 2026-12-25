"""Read-only probes for the narrow external-backend recovery profile."""
from base64 import b64decode
from contextlib import closing
import hashlib
from io import BytesIO
import json
import os
import re
import subprocess
import tempfile
from urllib.parse import unquote, urlsplit

import s3_export as s3
from region_controller import regular
from recover_region import digest
from switchover import require
from witness import distinct


APPS = {"core", "exporter", "jobservice", "portal", "registry"}
SHARED = {"ha-encryption"}
LOCAL = {"ha-postgres", "ha-redis", "ha-s3", "ha-signing", "ha-core", "ha-xsrf", "ha-jobs",
         "ha-http", "ha-registry-auth"}
QUOTA = "harbor-recovery-stop"


def invoke(args, env=None):
    result = subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            stdin=subprocess.DEVNULL, timeout=12, env=env)
    return result.stdout.decode("utf-8").strip()


def check_routes(site, config, cache):
    import yaml

    def settings(name):
        return config[site["release"] + "-" + name][0]

    core, exporter = settings("core"), settings("exporter-env")
    for source, prefix, database in ((core, "POSTGRESQL_", "DATABASE"), (exporter, "HARBOR_DATABASE_", "DBNAME")):
        require([source[prefix + k] for k in ("HOST", "PORT", "USERNAME", database, "SSLMODE")]
                == [site["postgres"], "5432", "harbor", "registry", "verify-full"],
                "Database configuration differs from approved backend")
    require(core["EXT_ENDPOINT"] == "https://" + site["host"], "Site identity changed")
    registry = yaml.safe_load(settings("registry")["config.yml"])
    store = site["s3"]
    require(registry["storage"]["s3"] == dict(region=store["region"], bucket=store["bucket"],
                                             secure=True, encrypt=True, v4auth=True)
            and registry["storage"]["redirect"]["disable"] is True
            and store["prefix"] == "docker/registry/v2/", "Registry S3 configuration differs")
    require(registry["redis"]["addr"] == site["redis"] + ":6379" and registry["redis"]["enableTLS"] is True
            and registry["redis"]["db"] == 2, "Registry Redis configuration differs")
    password = b64decode(cache["password"], validate=True)
    for index, field in enumerate(("core-url", "jobs-url", "registry-url")):
        url = urlsplit(b64decode(cache[field], validate=True).decode())
        require(url.scheme == "rediss" and url.hostname == site["redis"] and url.port == 6379
                and str(index) == url.path.removeprefix("/") and url.username == ""
                and url.query == ("" if index == 1 else "idle_timeout_seconds=30")
                and not url.fragment and unquote(url.password, errors="strict").encode() == password,
                "Inconsistent encrypted Redis connection URL")


def mounted_secrets(templates):
    """Resolve native Secret references. Reject unsupported external volume providers."""
    names, feature_secrets = set(), set()
    for _, template in templates.values():
        spec = template["spec"]
        for volume in spec.get("volumes", []):
            require(set(volume) <= {"name", "secret", "projected", "configMap", "emptyDir"},
                    "Unsupported external volume in recovery profile")
            if volume.get("secret") is not None:
                names.add(volume["secret"]["secretName"])
                if volume["name"].startswith("cp-"):
                    feature_secrets.add(volume["secret"]["secretName"])
            for source in volume.get("projected", {}).get("sources", []):
                if "secret" in source:
                    names.add(source["secret"]["name"])
                    if volume["name"].startswith("cp-"):
                        feature_secrets.add(source["secret"]["name"])
        for container in spec["containers"] + spec.get("initContainers", []):
            for env in container.get("envFrom", []):
                if "secretRef" in env:
                    names.add(env["secretRef"]["name"])
            for env in container.get("env", []):
                source = env.get("valueFrom", {})
                if "secretKeyRef" in source:
                    names.add(source["secretKeyRef"]["name"])
    require(all(re.fullmatch("[a-z0-9][a-z0-9.-]+", name) for name in names),
            "Invalid Secret reference")
    return names, feature_secrets


def k8s(site, access, frozen):
    """A dedicated namespace with no alternate controllers, writers or static pods."""
    ns = site["namespace"]
    cfg = access / "kubeconfig"
    with regular(cfg):
        base = ["kubectl", "--kubeconfig", str(cfg), "--context", site["context"],
                "--namespace", ns, "--request-timeout=8s", "get"]

        def fetch(*args):
            return json.loads(invoke([*base, *args, "-o", "json"]), object_pairs_hook=distinct)

        def listed(*args):
            obj = fetch(*args)
            require(not obj.get("metadata", {}).get("continue"), "Partial Kubernetes list")
            rows = {}
            for item in obj["items"]:
                meta = item["metadata"]
                require(meta["namespace"] == ns and meta["name"] not in rows
                        and not meta.get("deletionTimestamp"), "Unexpected or terminating resource")
                rows[meta["name"]] = item
            return rows

        def identity():
            obj = fetch("namespace", ns)
            require(obj["metadata"]["uid"] == site["namespaceUID"] and obj["metadata"]["name"] == ns
                    and obj["status"]["phase"] == "Active" and not obj["metadata"].get("deletionTimestamp"),
                    "Namespace identity mismatch")

        identity()
        deployments = listed("deployments.apps")
        require(set(deployments) == {site["release"] + "-" + app for app in APPS},
                "Expected the five dedicated Harbor Deployments")
        if frozen:
            quota = fetch("resourcequota", QUOTA)
            require(quota["metadata"]["name"] == QUOTA and quota["metadata"]["namespace"] == ns
                    and not quota["metadata"].get("deletionTimestamp")
                    and quota["spec"] == {"hard": {"pods": "0"}}
                    and quota["status"]["hard"]["pods"] == "0" and quota["status"]["used"]["pods"] == "0"
                    and not listed("pods"), "Require enforced zero-pod quota and drained namespace")
        templates = {}
        for name, obj in deployments.items():
            meta, spec, status = obj["metadata"], obj["spec"], obj["status"]
            count = 0 if frozen else 3
            require(meta["generation"] == status["observedGeneration"] and spec["replicas"] == count
                    and all(status.get(k, 0) == count for k in
                            ("replicas", "readyReplicas", "updatedReplicas", "availableReplicas")),
                    "Unconverged deployment or unexpected replica count")
            templates[name] = [meta["uid"], spec["template"]]
        maps = listed("configmaps")
        config = {k: [v.get("data"), v.get("binaryData")] for k, v in maps.items()
                  if k != "kube-root-ca.crt"}
        require(config, "Missing Harbor ConfigMaps")
        mounted, feature_secrets = mounted_secrets(templates)
        require(SHARED | LOCAL <= mounted, "Missing required Harbor Secret references")
        secrets = listed("secrets", *sorted(mounted))
        require(set(secrets) == mounted, "Missing mounted HA secrets")
        require(set(secrets["ha-s3"]["data"]) == {"REGISTRY_STORAGE_S3_ACCESSKEY", "REGISTRY_STORAGE_S3_SECRETKEY"},
                "Unexpected S3 credential keys or environment overrides")
        shared = SHARED | feature_secrets
        for key in shared | LOCAL:
            data = secrets[key]["data"]
            require(data and all(b64decode(v, validate=True) for v in data.values()), "Empty HA secret")
        check_routes(site, config, secrets["ha-redis"]["data"])
        identity()
        credentials = {k: digest(secrets[k]["data"]) for k in LOCAL}
        for name, key in (("ha-s3", "REGISTRY_STORAGE_S3_ACCESSKEY"), ("ha-redis", "password"),
                          ("ha-signing", "tls.key"), ("ha-registry-auth", "REGISTRY_PASSWD")):
            credentials[name + "/" + key] = digest(secrets[name]["data"][key])
        return dict(binding=digest([site["namespaceUID"], templates, config,
                                    {k: secrets[k].get("data") for k in mounted}]),
                    identity=digest({k: secrets[k]["data"] for k in shared}),
                    credentials=credentials)


# This installation dedicates a complete PostgreSQL cluster to Harbor. No role
# except the trusted witness administrator and the application may log in.
SQL = """
SELECT pg_catalog.json_build_object(
 'system', (SELECT system_identifier::text FROM pg_catalog.pg_control_system()),
 'oid', (SELECT oid::text FROM pg_catalog.pg_database WHERE datname=current_database()),
 'lsn', pg_catalog.pg_wal_lsn_diff(pg_catalog.pg_current_wal_flush_lsn(), '0/0')::bigint,
 'application', (SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname='harbor'
                  AND NOT rolsuper AND NOT rolcreaterole AND NOT rolreplication),
 'isolated', NOT pg_catalog.pg_is_in_recovery() AND current_setting('fsync')='on'
    AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolcanlogin AND rolname NOT IN (current_user,'harbor'))
    AND NOT EXISTS (SELECT FROM pg_catalog.pg_prepared_xacts)
    AND NOT EXISTS (SELECT FROM pg_catalog.pg_subscription)
    AND (SELECT count(*)=1 AND bool_and(version=190 AND NOT dirty) FROM public.schema_migrations)
    AND NOT EXISTS (SELECT FROM pg_catalog.pg_stat_activity WHERE pid<>pg_backend_pid()
                    AND backend_type <> 'logical replication launcher'
                    AND (usename IS NOT NULL OR backend_type='client backend')
                    AND (NOT :active OR usename IS DISTINCT FROM 'harbor')),
 'drained', NOT EXISTS (SELECT FROM public.task WHERE status IS NULL OR status NOT IN ('Success','Stopped','Error'))
    AND NOT EXISTS (SELECT FROM public.execution WHERE status IS NULL OR status NOT IN ('Success','Stopped','Error')),
 'extensions', (SELECT count(*) FROM pg_catalog.pg_extension WHERE extname<>'plpgsql')
);
"""
# These tables are stable while traffic is isolated. The full cold comparison
# additionally covers every other table, all sequences, DDL and permission data.
GRANTS = ("harbor_user", "project", "project_member", "role", "user_group", "robot", "project_metadata",
          "role_permission", "permission_policy")


def postgres(env, frozen):
    sql = SQL.replace(":active", "false" if frozen else "true")
    command = ["psql", "-XwqAt", "--set=ON_ERROR_STOP=1", "-c"]
    namespaces = "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname='public' " \
                 "AND tablename ~ '^cp_(org|feature)' ORDER BY tablename"
    tables = invoke(command + [namespaces], env).splitlines()
    require(all(re.fullmatch(r"cp_[a-z0-9_]+", table) for table in tables), "Unexpected authorization table")
    rights = " UNION ALL ".join(
        f"SELECT '{table}' AS name, pg_catalog.row_to_json(t)::text AS entry FROM public.{table} AS t"
        for table in (*GRANTS, *tables))
    data = json.loads(invoke(command + [sql], env))
    require(data["isolated"] is True and data["application"] is (not frozen)
            and data["drained"] is True and data["extensions"] == 0 and data["lsn"] > 0,
            "Database roles, sessions, extensions or outstanding work prevent recovery")
    grants = invoke(command + [f"SELECT name, entry FROM ({rights}) x ORDER BY name, entry COLLATE \"C\""], env)
    require(grants, "Missing Harbor authorization data")
    return dict(cluster=data["system"], database=data["oid"], grants=digest(grants)), data["lsn"]


def dump_digest(env, scratch):
    """Compare the complete database. Exclude only pg_dump's randomized psql safety delimiter."""
    with tempfile.TemporaryFile(dir=scratch) as out:
        subprocess.run(["pg_dump", "-w", "--format=plain", "--quote-all-identifiers",
                        "--lock-wait-timeout=5s"], stdout=out, stdin=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, env=env, check=True, timeout=3600)
        out.seek(0)
        checksum = hashlib.sha256()
        start = end = None
        for number, line in enumerate(out):
            if line.startswith((b"\\restrict ", b"\\unrestrict ")):
                key = line.split()
                require(len(key) == 2 and re.fullmatch(rb"[a-zA-Z0-9]+", key[1]),
                        "Unexpected database export delimiter")
                if key[0] == b"\\restrict":
                    require(start is None and number < 12, "Unexpected database export header")
                    start = key[1]
                else:
                    require(start and start == key[1] and end is None, "Invalid database export footer")
                    end = key[1]
                continue
            require(end is None or not line.strip(), "Unexpected trailing database export data")
            checksum.update(line)
        require(start and end and out.tell() > 1024, "Use a current pg_dump with restriction guards")
        return checksum.hexdigest()


def redis_status(client, acl, frozen, aclfile="/etc/redis/harbor.acl"):
    """An empty, dedicated, standalone Redis. Every session must reauthenticate after recovery."""
    info = client.info("server")
    require(info["redis_mode"] == "standalone" and client.info("replication")["role"] == "master"
            and client.info("replication")["connected_slaves"] == 0
            and client.config_get("aclfile") == {"aclfile": aclfile},
            "Unexpected Redis deployment")
    require(client.acl_whoami() == "dr" and set(client.acl_users()) == {"default", "dr"},
            "Only Redis application and controller identities may exist")
    control = client.acl_getuser("dr")
    require("on" in control["flags"] and "nopass" not in control["flags"] and control["passwords"],
            "Redis controller must require authentication")
    if frozen:
        users = [line.split() for line in acl.splitlines() if line.strip() and not line.startswith("#")]
        require(len(users) == 2 and ["user", "default", "off"] in users
                and any(u[:3] == ["user", "dr", "on"] and "nopass" not in u
                        and any(re.fullmatch(r"#[a-f0-9]{64}", k) for k in u) for u in users)
                and "off" in client.acl_getuser("default")["flags"]
                and all(c["user"] == "dr" for c in client.client_list())
                and not client.info("keyspace"), "Redis must be persistently fenced, drained and empty")
    else:
        user = client.acl_getuser("default")
        require("on" in user["flags"] and "nopass" not in user["flags"] and user["passwords"],
                "Target Redis must require authentication")
    return info["run_id"]


def bucket_guard(config, client):
    policy = json.loads(client.get_bucket_policy(**config.target)["Policy"], object_pairs_hook=distinct)
    statement = {"Effect": "Deny", "Principal": "*", "Resource": f"arn:aws:s3:::{config.bucket}/*",
                 "NotAction": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectAttributes",
                               "s3:GetObjectVersionAttributes"]}
    require(any({k: v for k, v in rule.items() if k != "Sid"} == statement
                for rule in policy["Statement"]), "Missing unconditional bucket object write denial")
    try:
        client.get_bucket_lifecycle_configuration(**config.target)
    except Exception as exc:
        require(getattr(exc, "response", {}).get("Error", {}).get("Code") == "NoSuchLifecycleConfiguration",
                "Cannot verify S3 lifecycle configuration")
    else:
        require(False, "Disable S3 lifecycle rules before recovery")


class Discard:
    def write(self, data):
        return len(data)


def objects(config, client, frozen, measure):
    if frozen:
        bucket_guard(config, client)
    versions, history = s3._inventory(config, client)
    s3._layout(config, versions)
    revision = digest([sorted((k, v.id, v.etag, v.size) for k, v in versions.items()),
                       sorted(history.items())])
    tree = {}
    if measure:
        for key, version in versions.items():
            relative = key[len(config.prefix):]
            blob = s3.BLOB.fullmatch(relative)
            stream = Discard() if blob else BytesIO()
            content = s3._download(config, client, key, version, stream)
            if blob:
                require(content == blob[2], "Registry blob content changed")
            else:
                s3._check_link(config, key, stream.getvalue().decode("ascii"), versions)
            tree[relative] = [version.size, content]
        require((versions, history) == s3._inventory(config, client), "S3 changed during verification")
        if frozen:
            bucket_guard(config, client)
    return revision, digest(tree) if measure else None


class Backends:
    def __init__(self, site, access):
        self.site, self.access = site, access
        self.s3 = s3.load_config(site["s3"])
        for name in ("pgpass", "ca.pem", "redis-password", "kubeconfig"):
            with regular(access / name):
                pass
        self.pg = dict(PATH="/usr/bin:/bin", LC_ALL="C", PGUSER="dr", PGDATABASE="registry",
                       PGHOST=site["postgres"], PGPORT="5432", PGCONNECT_TIMEOUT="5",
                       PGSSLMODE="verify-full", PGSSLROOTCERT=str(access / "ca.pem"),
                       PGPASSFILE=str(access / "pgpass"), PGOPTIONS="-c default_transaction_read_only=on")

    def redis(self, frozen):
        import redis
        with regular(self.access / "redis-password") as fd:
            password = os.read(fd, 4097).decode().rstrip("\n")
        require(0 < len(password) <= 4096, "Missing Redis credential")
        acl = ""
        if frozen:
            with regular(self.access / "redis-acl") as fd:
                acl = os.read(fd, 65537).decode()
                require(os.fstat(fd).st_size == len(acl.encode()) <= 65536, "Invalid Redis ACL length")
        with redis.Redis(host=self.site["redis"], port=6379, username="dr", password=password,
                         ssl=True, ssl_ca_certs=str(self.access / "ca.pem"), ssl_check_hostname=True,
                         socket_connect_timeout=5, socket_timeout=5, decode_responses=True) as client:
            return redis_status(client, acl, frozen)

    def kubernetes(self, frozen):
        return k8s(self.site, self.access, frozen)

    def sample(self, *, frozen, measure=False):
        cluster = self.kubernetes(frozen)
        db, lsn = postgres(self.pg, frozen)
        redis = self.redis(frozen)
        with s3._sanitize(), closing(s3._client(self.s3.region)) as client:
            version, tree = objects(self.s3, client, frozen, measure)
        identity = dict(cluster=cluster, database=db, redis=redis, versions=version)
        checkpoint = None
        if measure:
            checkpoint = dict(database=dump_digest(self.pg, self.access), registry=tree,
                              keys=cluster["identity"], grants=db["grants"], redis="empty")
        return identity, lsn, checkpoint
