#!/usr/bin/env python3
"""Exercise the frozen cp.12 Core and Jobservice, application data, upgrade and cold restore."""
import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "regression"), str(HERE.parent / "regression/registry")]
from nodes import check as nodes
from fixture import run, registry, token, push, request
import drill_core
import drill_schema as sql
from custom_state import fingerprint_query
from stock import CP12_CORE

ORGS = "/api/cp/v1/organizations"
FEATURES = "/api/cp/v1/features"
REPO = "private/app"
MAVEN = "/api/cp/v1/pkg/maven/private/org/example/test/1.0/test-1.0.pom"
PAYLOAD = b"<project><modelVersion>4.0.0</modelVersion></project>"


@contextmanager
def worker(work, env, args, settings, binary, label):
    """Jobservice binds wildcard addresses. Run it in a guest with only explicit loopback forwards."""
    redis = settings["_REDIS_URL_CORE"]
    core = settings["CORE_LOCAL_URL"]
    ports = []
    for url in (redis, core):
        run.check(urlsplit(url).hostname == run.IP, "Remote endpoint refused")
        ports.append(urlsplit(url).port)
    folder = work / ("files-" + label)
    folder.mkdir()
    shutil.copyfile(binary, folder / "jobservice").chmod(0o500)
    shutil.copyfile(settings["HARBOR_TRANSFER_CONFIG"], folder / "transfers.json")
    loggers = [{"name": "STD_OUTPUT", "level": "ERROR"}]
    run.local_file(folder / "config.json", json.dumps({
        "protocol": "http", "port": 8080,
        "worker_pool": {"workers": 2, "backend": "redis", "redis_pool": {
            "redis_url": redis.rsplit("/", 1)[0].replace(run.IP, nodes.GATEWAY) + "/2",
            "namespace": "upgrade_test"}},
        "job_loggers": loggers, "loggers": loggers}))
    # The database endpoint comes from Core's internal configuration. Preserve
    # its loopback TLS identity and forward the stream unchanged.
    pg = int(settings["POSTGRESQL_PORT"])
    ports.append(pg)
    run.local_file(folder / "sql", f"#!/bin/sh\nexec busybox nc {nodes.GATEWAY} {pg}\n").chmod(0o500)
    wrapper = run.local_file(folder / "entry",
                             f"#!/bin/sh\nbusybox nc -ll -p {pg} -e ./migrations/sql &\n"
                             "exec ./migrations/jobservice -c ./migrations/config.json\n")
    config = dict(CORE_URL=core.replace(run.IP, nodes.GATEWAY), JOBSERVICE_SECRET=settings["JOBSERVICE_SECRET"],
                  CORE_SECRET=settings["CORE_SECRET"], PGSSLROOTCERT="/srv/ca.crt", KEY_PATH="/srv/key",
                  HARBOR_TRANSFER_CONFIG="/srv/migrations/transfers.json")
    variables = "".join(f"export {k}={shlex.quote(v)}\n" for k, v in config.items())
    inputs = SimpleNamespace(core=wrapper, assets=args.assets, migrations=folder)
    with patch.object(nodes, "guest_config", return_value=variables):
        disk = nodes.ramdisk(work, inputs, settings, label, "")
    port = urlsplit(settings["JOBSERVICE_URL"]).port
    network = ",".join(["user", "id=private", "restrict=on", "ipv6=off",
                        f"hostfwd=tcp:{run.IP}:{port}-{nodes.GUEST}:8080", *map(nodes.forward, ports)])
    with run.process(label, work, env, "qemu-system-x86_64", "-nodefaults", "-no-user-config", "-no-reboot",
                     "-accel", "tcg", "-cpu", "max", "-m", "768", "-display", "none",
                     "-serial", "stdio", "-kernel", args.assets / "vmlinuz", "-initrd", disk,
                     "-append", "console=ttyS0 quiet loglevel=3 panic=1",
                     "-device", "virtio-net-pci,netdev=private,romfile=", "-netdev", network) as vm:
        run.ready(vm, settings["JOBSERVICE_URL"] + "/api/v1/stats", True, label)
        run.loopback_only(vm.pid, label)
        yield


def trial(work, env, args, origin, admin, settings, ca, bootstrap, services):
    def api(path, body=None, expected=200):
        run.session.cookies.clear()
        return run.call(run.session, "GET" if body is None else "POST", origin + path, expected,
                        auth=("admin", admin), headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
                        json=body).json()

    def publish():
        run.session.cookies.clear()
        run.call(run.session, "PUT", origin + MAVEN, 201, auth=(writer["name"], writer["secret"]), data=PAYLOAD)

    def project(name):
        run.session.cookies.clear()
        response = run.call(run.session, "POST", origin + "/api/v2.0/projects", 201, auth=("admin", admin),
                            headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
                            json=dict(project_name=name, storage_limit=5 << 30, metadata={"public": "false"}))
        return int(response.headers["Location"].split("/")[-1])

    def robot(name, *actions):
        return api("/api/v2.0/robots", dict(name=name, level="project", duration=1, permissions=[
            dict(kind="project", namespace="private",
                 access=[dict(resource="repository", action=action) for action in actions])]), 201)

    pid = project("private")
    storage = robot("storage", "pull", "push")
    writer = robot("writer", "pull", "push")
    reader = robot("reader", "pull")
    credentials = (reader["name"], reader["secret"])
    auth = base64.b64encode((storage["name"] + ":" + storage["secret"]).encode()).decode()
    secret = run.local_file(work / "auth", "Basic " + auth)
    package = dict(project="private", project_id=pid, format="maven", url=origin + "/", storage="harbor",
                   authorization_file=str(secret), publish=True)
    settings["HARBOR_PACKAGE_REPOSITORIES_CONFIG"] = str(run.local_file(
        work / "package.json", json.dumps({"repositories": [package]})))
    org = dict(name="north", revision="0", budget_gib=2, members=[], policy=dict(require_cosign=True),
               projects=[dict(name="tools", project_id=project("tools"), quota_gib=1)])
    api(ORGS, dict(action="save", organization=org))
    pg = dict(env, PGHOST=run.IP, PGPORT=settings["POSTGRESQL_PORT"], PGDATABASE="postgres",
              PGUSER="postgres", PGPASSWORD=settings["POSTGRESQL_PASSWORD"],
              PGSSLMODE="verify-full", PGSSLROOTCERT=str(ca))

    def verify():
        run.session.cookies.clear()
        grant = token(origin, credentials, REPO)
        run.check(request(origin, grant, "GET", REPO + "/manifests/latest").content == image, "Artifact changed")
        request(origin, grant, "POST", REPO + "/blobs/uploads/", 401, b"")
        run.session.cookies.clear()
        run.check(run.call(run.session, "GET", origin + MAVEN, auth=credentials).content == PAYLOAD,
                  "Maven payload changed")
        [current] = api(ORGS)["organizations"]
        run.check(current["policy"]["require_cosign"] and current["name"] == "north" and
                  current["projects"][0]["quota_gib"] == 1, "Organization policy changed")
        [profile] = api(FEATURES)["profiles"]
        run.check(profile["schedule_id"] == task, "Transfer schedule changed")
        job = run.call(run.session, "GET", settings["JOBSERVICE_URL"] + "/api/v1/jobs/" + task,
                       headers={"Authorization": "Harbor-Secret " + settings["CORE_SECRET"]}).json()["job"]
        run.check(job["id"] == task and job["name"] == "CP_TRANSFER" and job["status"] == "Scheduled",
                  "Transfer job changed")

    bootstrap.terminate()
    bootstrap.wait(timeout=30)
    for label, core, jobs, schema in (("original", args.source_core, args.source_jobservice, 181),
                                      ("candidate", args.core, args.jobservice, 190),
                                      ("recovery", args.source_core, args.source_jobservice, 181)):
        settings["POSTGRES_MIGRATION_SCRIPTS_PATH"] = str(work / ("target" if schema == 190 else "source"))
        with run.process(label, work, settings, core) as proc:
            run.ready(proc, settings["CORE_LOCAL_URL"] + "/api/v2.0/ping", True, label)
            run.loopback_only(proc.pid, label)
            drill_core.probe(pg, schema)
            print(f"PASS {label} schema {schema}")
            with worker(work, env, args, settings, jobs, label + "-jobs"):
                print(f"PASS {label} isolated Jobservice")
                if label == "original":
                    image = push(origin, admin)
                    publish()
                    view = api(FEATURES)
                    schedule = api(FEATURES, dict(action="schedule", profile="archive",
                                                 revision=view["revision"], schedule="0 0 0 1 1 *"))
                    task = schedule["profiles"][0]["schedule_id"]
                verify()
                options = "-c default_transaction_read_only=on -c search_path=pg_catalog"
                digest = subprocess.run(["psql", "-XwAt", "-v", "ON_ERROR_STOP=1", "-c", fingerprint_query(True)],
                                        env=dict(pg, PGOPTIONS=options),
                                        check=True, capture_output=True, timeout=30).stdout.strip()
                if label == "original":
                    run.check(len(digest) == 64, "Invalid original state")
                    expected = digest
                run.check(expected == digest, "Persistent state changed")
                print(f"PASS {label} state digest, robot read, denied write, Maven POM, "
                      "organization policy and queued transfer")
                if label == "candidate":
                    # cp.12 did not bind schedules to the mounted profile. The
                    # operator must reconfirm before allowing future executions.
                    view = api(FEATURES)
                    [legacy] = view["profiles"]
                    run.check(legacy["schedule_id"] == task, "Legacy schedule missing")
                    cleared = api(FEATURES, dict(action="stop", profile="archive", revision=view["revision"]))
                    [reviewed] = cleared["profiles"]
                    scheduled = api(FEATURES, dict(action="schedule", profile="archive",
                                                  revision=cleared["revision"], schedule="0 0 0 1 1 *",
                                                  profileFingerprint=reviewed["profileFingerprint"]))
                    [replacement] = scheduled["profiles"]
                    run.check(replacement["schedule_id"] and replacement["schedule_id"] != task
                              and not replacement.get("schedule_profile_changed"), "Schedule was not rebound")
                    print("PASS legacy job stopped and replaced with reviewed profile")
                    new_image = push(origin, admin, tag="fresh", payload=b"new")
                    grant = token(origin, credentials, REPO)
                    fresh = request(origin, grant, "GET", REPO + "/manifests/fresh")
                    run.check(fresh.content == new_image, "Candidate image mismatch")
                    project("fresh")
                if label == "recovery":
                    api("/api/v2.0/projects/fresh", expected=404)
                    request(origin, token(origin, credentials, REPO), "GET", REPO + "/manifests/fresh", 404)
                    project("fresh")
        if label == "original":
            run.run("pg_dump", "-w", "-Fc", "-f", work / "pre.dump", env=pg)
            shutil.copytree(work / "data", work / "old-data")
            redis = urlsplit(settings["_REDIS_URL_CORE"])
            run.run("redis-cli", "-h", run.IP, "-p", str(redis.port), "--rdb", work / "pre.rdb",
                    env=dict(env, REDISCLI_AUTH=redis.password))
        if label == "candidate":
            run.run("createdb", "-w", "recovery", env=pg)
            pg["PGDATABASE"] = settings["POSTGRESQL_DATABASE"] = "recovery"
            run.run("pg_restore", "-w", "--single-transaction", "--exit-on-error", "-d", "recovery",
                    work / "pre.dump", env=pg)
            (work / "data").rename(work / "candidate-data")
            (work / "old-data").rename(work / "data")
            port = run.port()
            for name in ("_REDIS_URL_CORE", "_REDIS_URL_HARBOR", "_REDIS_URL_REG"):
                settings[name] = settings[name].replace(f":{redis.port}/", f":{port}/")
            config = (f'bind {run.IP}\nport {port}\nrequirepass {redis.password}\nsave ""\nappendonly no\n'
                      f'dir "{work}"\ndbfilename pre.rdb\n')
            services.enter_context(run.process("redis-recovery", work, env, "redis-server", "-", stdin=config))
    print("PASS fresh candidate writes and independent original database, queue and storage restore")


def main():
    args = run.arguments("source-core", "source-jobservice", "jobservice", "assets")
    jobs12 = "29d307e8173aac3996d0b4bfe71e33dee3e395e435912ed5ad6c63b8d5b0c948"
    for path, expected in ((args.source_core, CP12_CORE), (args.source_jobservice, jobs12)):
        run.check(hashlib.sha256(path.read_bytes()).hexdigest() == expected, "Unknown source binary")
    print("Testing Jobservice sha256", hashlib.sha256(args.jobservice.read_bytes()).hexdigest())
    with run.fixture() as (work, env, ca, key):
        new = sql.migrations(args.migrations, sql.TARGET)
        old = sql.verified({k: v for k, v in new.items() if int(k[:4]) <= 181}, sql.HISTORIES[181])
        for name, files in (("source", old), ("target", new)):
            (work / name).mkdir()
            for filename, data in files.items():
                (work / name / filename).write_bytes(data)
        handles = []
        process = run.process

        @contextmanager
        def remember(name, folder, settings, *cmd, **kwargs):
            with process(name, folder, settings, *cmd, **kwargs) as proc:
                if name == "core":
                    handles.append((proc, settings))
                yield proc

        config = dict(direction="export", repository="example.invalid/private/app", tag="latest",
                      robot_file="/run/secrets/archive.json", sftp_address="127.0.0.1:1", sftp_user="archive",
                      sftp_key_file="/run/secrets/archive-key", sftp_host_key="SHA256:" + "A" * 43,
                      directory="/archives/api")
        transfers = run.local_file(work / "transfers.json", json.dumps({"profiles": [
            dict(name="archive", kind="sftp", config=config)]}))
        source = SimpleNamespace(core=args.source_core, migrations=work / "source")
        with patch.object(run, "process", remember), registry(
                work, source, env, ca, key, HARBOR_FEATURE_MANAGEMENT="true", HARBOR_ORGANIZATIONS="true",
                JOBSERVICE_URL=f"http://{run.IP}:{run.port()}", HARBOR_TRANSFER_CONFIG=str(transfers),
                QUOTA_UPDATE_PROVIDER="db") as (origin, admin, _):
            [(proc, settings)] = handles
            with ExitStack() as services:
                trial(work, env, args, origin, admin, settings, ca, proc, services)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"Custom trial stopped ({type(exc).__name__}). Check local prerequisites and inputs.")
