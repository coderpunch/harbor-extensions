"""Optional external-backend trial. Two real PostgreSQL and Redis servers, emulated S3 and Kubernetes."""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "upgrades"))
import drill_schema as schema
import ha_backends as backend
import ha_controller as c
from recover_region import Policy, evidence
from test_evidence_server import publishers


@contextmanager
def cache(root):
    import redis
    password = secrets.token_hex(16)
    acl = root / "redis.acl"
    acl.write_text("user default off\nuser dr on #" + hashlib.sha256(password.encode()).hexdigest()
                   + " +@all ~* &*\n")
    path = str(root / "socket")
    proc = subprocess.Popen(["redis-server", "--port", "0", "--unixsocket", path, "--aclfile", acl,
                             "--dir", root, "--save", ""], stdout=subprocess.DEVNULL)
    try:
        with redis.Redis(unix_socket_path=path, username="dr", password=password, decode_responses=True) as client:
            for _ in range(150):
                if Path(path).exists():
                    break
                time.sleep(0.05)
            client.ping()
            yield client, acl
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=15)


def s3_config(bucket):
    return dict(bucket=bucket, region="us-east-1", owner="123456789012",
                prefix="docker/registry/v2/", maxObjects=100, maxBytes=16777216, maxVersions=200)


class Local(backend.Backends):
    def __init__(self, path, site, postgres, cache):
        self.access, self.site, self.pg = path, site, postgres.env
        self.client, self.acl = cache
        self.s3 = backend.s3.load_config(site["s3"])

    def kubernetes(self, frozen):
        return {"binding": self.site["binding"], "identity": c.digest("shared"),
                "credentials": {"ha-postgres": c.digest(self.site["host"])}}

    def redis(self, frozen):
        return backend.redis_status(self.client, self.acl.read_text(), frozen, str(self.acl))


def bucket_fence(storage, name):
    rule = dict(Effect="Deny", Principal="*", Resource=f"arn:aws:s3:::{name}/*",
                NotAction=["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectAttributes",
                           "s3:GetObjectVersionAttributes"])
    storage.put_bucket_policy(Bucket=name, Policy=json.dumps({"Version": "2012-10-17", "Statement": [rule]}))


def content(body):
    key = hashlib.sha256(body).hexdigest()
    return {"docker/registry/v2/blobs/sha256/" + key[:2] + "/" + key + "/data": body,
            "docker/registry/v2/repositories/demo/tool/_layers/sha256/" + key + "/link":
                ("sha256:" + key).encode()}


def denied(call, message):
    try:
        call()
    except c.Refused:
        return
    raise AssertionError(message)


def run(path, migration, stack):
    import boto3
    storage = boto3.client("s3", region_name="us-east-1")
    sites, servers, db = {}, {}, {}
    for side in ("source", "target"):
        root = path / side
        root.mkdir(mode=0o700)
        db[side] = schema.Trial(root)
        stack.enter_context(db[side].cluster("pg"))
        db[side].sql("CREATE ROLE harbor NOLOGIN;")
        name = "trial-harbor-" + side
        storage.create_bucket(Bucket=name)
        storage.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
        sites[side] = dict(host=side + ".example.test", binding=c.digest(side), s3=s3_config(name))
        servers[side] = Local(root, sites[side], db[side], stack.enter_context(cache(root)))
    source, target = servers.values()
    primary, standby = db.values()
    primary.sql("CREATE TABLE schema_migrations(version bigint PRIMARY KEY, dirty boolean NOT NULL);")
    primary.apply(schema.migrations(migration, schema.TARGET))
    primary.sql(schema.SEED + "CREATE TABLE dr_probe(id int); GRANT INSERT ON dr_probe TO harbor;")
    stale = primary.run("pg_dump", "-Fp")
    standby.run("psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-f", "-", data=stale)
    stale_object = content(b"first")
    final_object = content(os.urandom(65536))
    for member in (source, target):
        for key, body in stale_object.items():
            storage.put_object(Bucket=member.s3.bucket, Key=key, Body=body)
    primary.sql("UPDATE project_member SET role=3 WHERE entity_id=3 AND project_id=7;")
    for key, body in final_object.items():
        storage.put_object(Bucket=source.s3.bucket, Key=key, Body=body)
    endpoints, spools = stack.enter_context(publishers())
    policy = Policy(journal=path, **endpoints)
    plan = dict(source=source.site["host"], target=target.site["host"], inventory=c.digest("fixture"),
                created=int(time.time()), until=int(time.time()) + 600)
    approval = c.digest(plan)
    args = sites, plan, approval
    for member in (source, target):
        bucket_fence(storage, member.s3.bucket)
    source.client.set("queue", "pending")
    denied(lambda: c.seal(source, *args), "Accepted a nonempty Redis")
    source.client.delete("queue")
    print("PASS Redis work blocks capture")
    record = c.seal(source, *args)

    def replay():
        return c.replay(target, *args, record, c.digest(record))

    denied(replay, "Accepted a stale database and bucket")
    print("PASS rejected lagging grant and object checkpoint")
    # Replace the isolated database, preserving the new cluster's own identity.
    standby.run("dropdb", "--maintenance-db=template1", "postgres")
    standby.run("createdb", "--maintenance-db=template1", "postgres")
    standby.run("psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-f", "-", data=primary.run("pg_dump", "-Fp"))
    denied(replay, "Accepted a stale registry bucket")
    storage.delete_bucket_policy(Bucket=target.s3.bucket)
    for key in final_object:
        obj = storage.get_object(Bucket=source.s3.bucket, Key=key)
        storage.put_object(Bucket=target.s3.bucket, Key=key, Body=obj["Body"].read())
    bucket_fence(storage, target.s3.bucket)
    replica = replay()
    print("PASS full PostgreSQL restore plus versioned object copy")
    storage.delete_bucket_policy(Bucket=target.s3.bucket)
    target.client.execute_command("ACL", "SETUSER", "default", "on", ">disposable", "+set", "~dr-probe")
    standby.sql("ALTER ROLE harbor LOGIN;")
    for member, receipt in ((source, record), (target, replica)):
        file = path / (receipt["kind"] + ".json")
        c.save(file, receipt)
        c.publish(member, *args, file, c.digest(receipt), spools[receipt["kind"]], False)
    c.require(evidence(policy, plan, approval) is not None, "Witnesses disagreed")
    c.require(standby.sql("SELECT role FROM project_member WHERE project_id=7 AND entity_id=3;") == b"3",
              "Role restoration failed")
    insert = ["psql", "-XwqAt", "-U", "harbor", "-c", "INSERT INTO dr_probe VALUES (1)"]
    standby.run(*insert)
    c.require(standby.sql("SELECT count(*) FROM dr_probe;") == b"1", "Writer closed")
    try:
        primary.run(*insert)
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("Source still permits application login")
    import redis
    for member in (source, target):
        with redis.Redis(unix_socket_path=str(member.access / "socket"), password="disposable") as writer:
            try:
                writer.set("dr-probe", 1)
            except redis.exceptions.AuthenticationError:
                c.require(member is source, "Target Redis did not accept a write")
            else:
                c.require(member is target, "Retired Redis still accepts application writes")
    primary.sql("ALTER ROLE harbor LOGIN;")
    denied(lambda: c.witness(source, *args, record), "Source login re-enabled without detection")
    print("PASS independent evidence, restored project role, one PostgreSQL and Redis writer and fence withdrawal")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--migrations", required=True, type=Path)
    parser.add_argument("--report", type=Path)
    options = parser.parse_args()
    if os.geteuid() == 0 or not options.migrations.is_absolute():
        parser.error("Use an unprivileged account and absolute migration directory")
    if options.report and (not options.report.is_absolute() or os.path.lexists(options.report)):
        parser.error("Use a new absolute report path")
    from moto import mock_aws
    original = socket.socket.connect

    def local(sock, address):
        if sock.family != socket.AF_UNIX and address[0] not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError("Nonlocal connection")
        return original(sock, address)

    os.umask(0o077)
    with tempfile.TemporaryDirectory() as work, patch.object(socket.socket, "connect", local), patch.dict(
            os.environ, AWS_EC2_METADATA_DISABLED="true", AWS_ACCESS_KEY_ID="testing",
            AWS_SECRET_ACCESS_KEY="testing", AWS_CONFIG_FILE="/dev/null",
            AWS_SHARED_CREDENTIALS_FILE="/dev/null"), mock_aws(), ExitStack() as stack:
        run(Path(work), options.migrations, stack)
    if options.report:
        with options.report.open("x") as out:
            json.dump(dict(schema="external-harbor-trial-v1", success=True,
                           postgresClusters=2, redisInstances=2, emulatedS3Buckets=2,
                           kubernetes="fixture bindings", controllers="pinned loopback TLS",
                           staleReplayRejected=True, roleRestored=True, postgresWriters=1, redisWriters=1,
                           reactivationDetected=True), out, indent=2)
            out.write("\n")


if __name__ == "__main__":
    main()
