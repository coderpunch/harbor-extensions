#!/usr/bin/env python3
"""Exercise one pinned Linux amd64 Core transition and cold recovery on disposable local services."""
from contextlib import contextmanager, ExitStack
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT.parent / "access/acceptance")]
import drill_schema as sql
import run as harness
from schema_checks import query
from stock import SOURCES

# SHA-256 of /harbor/harbor_core on linux/amd64 from each upstream-pins.json image.
CORES = {
    "2.15.0": "cdbce20a8958a3fb1ddf226fcfbf16c40ace811c0b611d58afa36be68fa6bb18",
    "2.15.1": "5e83143093b0b13e983b3bc04777ccd779dab04305a23154635f6166f5e65671",
    "2.15.2": "707486dd87d7dd18b6a7539d253a90618351fb60471d83a1289b5c4545348dd5",
    "2.15.4": "74026ec41e7299829f9eeaf2a18e01768538cb4604272c2df9f4d18066f31da9",
    "2.15.5": "7889b58312be0dd620e3692cf35e6c734f40dcdcafe1410f4a01af553448be5d",
    "2.16.0": "1058c73f06862fe44f55bff83f04e98202a5c562a6ef9a3d87558d2f4c6a4323",
}


def stage(args, work):
    stock = work / "stock"
    shutil.copyfile(args.stock, stock)
    with stock.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    harness.check(digest in CORES.values(), "Unknown upstream amd64 executable")
    version = next(v for v, expected in CORES.items() if expected == digest)
    stock.chmod(0o700)
    schema = SOURCES[version].schema
    new = sql.migrations(args.migrations, sql.TARGET)
    old = sql.verified({k: v for k, v in new.items() if int(k[:4]) <= schema},
                       sql.HISTORIES.get(schema, sql.TARGET))
    for name, files in (("source", old), ("target", new)):
        (work / name).mkdir()
        for filename, data in files.items():
            (work / name / filename).write_bytes(data)
    print(f"Testing upstream Harbor {version} with schema {schema}")
    return SimpleNamespace(core=stock, migrations=work / "source", schema=schema)


@contextmanager
def original(work, stock, env, ca, key):
    # Retain the exact process handle so only the original Core stops. The TLS
    # frontend, database, Redis and per-test secrets survive both restarts.
    handles = []
    process = harness.process

    @contextmanager
    def record(name, folder, settings, *cmd, **kwargs):
        with process(name, folder, settings, *cmd, **kwargs) as proc:
            if name == "core":
                handles.append((proc, settings))
            yield proc

    with ExitStack() as stack:
        with patch.object(harness, "process", record):
            origin, password, _ = stack.enter_context(harness.services(work, stock, env, ca, key))
        [(proc, settings)] = handles
        yield origin, password, proc, settings


def probe(pg, version):
    result = subprocess.run(["psql", "-XwAt", "-v", "ON_ERROR_STOP=1", "-c", query(version)],
                            env=pg, check=True, capture_output=True, timeout=30)
    harness.check(result.stdout.strip() == b"t", "Schema mismatch")


def fixture(origin, password):
    def api(path, auth, data=None):
        harness.session.cookies.clear()
        return harness.call(harness.session, "POST" if data else "GET", origin + "/api/v2.0/" + path,
                            201 if data else 200, auth=auth, json=data,
                            headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})

    admin = ("admin", password)
    user = ("drilluser", harness.random_value()[:16] + "Ab!2")
    api("users", admin, dict(username=user[0], password=user[1], realname="Tester", email="test@example.invalid"))
    api("projects", admin, dict(project_name="drill", storage_limit=1 << 30, metadata={"public": "false"}))
    uid = api("users/current", user).json()["user_id"]
    pid = api("projects/drill", admin).json()["project_id"]
    api("projects/drill/members", admin, dict(role_id=2, member_user=dict(user_id=uid, username=user[0])))

    def verify():
        harness.check(api("users/current", user).json()["user_id"] == uid, "User changed")
        project = api("projects/drill", user).json()
        harness.check(project["project_id"] == pid and project["metadata"]["public"] == "false",
                      "Private project changed")
        harness.session.cookies.clear()
        guest = harness.session.get(origin + "/api/v2.0/projects/drill", timeout=10, allow_redirects=False)
        harness.check(guest.status_code in (401, 403, 404), "Private project accessible anonymously")
        members = api("projects/drill/members", admin).json()
        harness.check(any(m["entity_id"] == uid and m["role_id"] == 2 for m in members), "Grant changed")

    return verify


def main():
    args = harness.arguments("stock")
    with harness.fixture() as (work, env, ca, key):
        stock = stage(args, work)
        with original(work, stock, env, ca, key) as (origin, password, proc, settings):
            pg = dict(env, PGHOST=harness.IP, PGPORT=settings["POSTGRESQL_PORT"], PGDATABASE="postgres",
                      PGUSER="postgres", PGPASSWORD=settings["POSTGRESQL_PASSWORD"],
                      PGSSLMODE="verify-full", PGSSLROOTCERT=str(ca))
            probe(pg, stock.schema)
            verify = fixture(origin, password)
            verify()
            proc.terminate()
            proc.wait(timeout=30)
            backup = work / "pre.dump"
            harness.run("pg_dump", "-w", "-Fc", "-f", backup, env=pg)
            print("PASS source identity, access and backup with Core stopped")

            def check(name, executable, migrations, schema):
                settings["POSTGRES_MIGRATION_SCRIPTS_PATH"] = str(migrations)
                with harness.process(name, work, settings, executable) as core:
                    harness.ready(core, settings["CORE_LOCAL_URL"] + "/api/v2.0/ping", True, name)
                    harness.loopback_only(core.pid, name)
                    probe(pg, schema)
                    verify()
                    print(f"PASS {name} schema {schema}, user, project, developer grant and anonymous denial")

            check("target", args.core, work / "target", 190)
            harness.run("createdb", "-w", "recovery", env=pg)
            pg["PGDATABASE"] = "recovery"
            harness.run("pg_restore", "-w", "--single-transaction", "--exit-on-error", "-d", "recovery",
                        backup, env=pg)
            probe(pg, stock.schema)
            settings["POSTGRESQL_DATABASE"] = "recovery"
            for key in ("_REDIS_URL_CORE", "_REDIS_URL_HARBOR", "_REDIS_URL_REG"):
                settings[key] = settings[key].rsplit("/", 1)[0] + "/1"
            check("recovered", stock.core, stock.migrations, stock.schema)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Do not print API response data or generated passwords.
        sys.exit(f"Core trial stopped ({type(exc).__name__}). Check local prerequisites and inputs.")
