"""Compare a release-matched Events webhook with the disposable Core journal."""
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[2] / "features" / "audit"
sys.path.insert(0, str(HERE))
from durable import change, receiver, registry, run, scheduler, wait  # noqa: E402


def restore(work, db, stream):
    """Only the newly created test database receives the archive operation."""
    def committed():
        query = "SELECT ack,tail FROM cp_audit_cursor_v1 JOIN cp_audit_stream_v1 USING(singleton)"
        result = subprocess.run(["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-c", query],
                                env=db, check=True, timeout=10, capture_output=True)
        return result.stdout.strip() == b"5|5"

    wait(committed, 30, "waiting for Core to commit the final receipt")
    dump = work / "snapshot.dump"
    run.run("pg_dump", "-w", "-Fc", "-f", dump, env=db)
    run.run("createdb", "-w", "auditrestore", env=db)
    restored = dict(db, PGDATABASE="auditrestore")
    run.run("pg_restore", "-w", "--exit-on-error", "-d", "auditrestore", dump, env=restored)

    def psql(*args, success=True):
        command = ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", *args]
        result = subprocess.run(command, env=restored, timeout=10, capture_output=True)
        run.check((result.returncode == 0) == success, "unexpected restore disposition")
        return result.stdout.strip()

    for mark, accepted in ((5, True), (6, False), (4, False)):
        psql("-v", f"stream={stream}", "-v", f"high_water={mark}", "-f", TOOLS / "restore-check.sql",
             success=accepted)
    psql("-v", f"approval=archive:{stream}:6:5", "-f", TOOLS / "archive-stream.sql", success=False)
    psql("-v", f"approval=archive:{stream}:5:5", "-f", TOOLS / "archive-stream.sql")
    # The stream name comes from the local database via the trusted projection,
    # but revalidate before including it in a schema identifier.
    run.check(re.fullmatch("[0-9a-f]{32}", stream), "invalid stream")
    count = psql("-c", f"SELECT count(*) FROM cp_audit_retired_{stream}.cp_audit_journal_v1")
    run.check(count == b"5", "retired stream lost records")
    psql("-c", "INSERT INTO audit_log_ext(operation,resource_type) VALUES('create','project')", success=False)
    print("PASS restored stream rejects inconsistent high-water marks and stale retirement approval")


def main():
    args = run.arguments("events")
    sink_token = "Bearer " + run.random_value()
    with run.fixture() as (work, env, ca, key), receiver(ca, key, sink_token) as sink, scheduler() as jobs:
        url, ready, _, receipts = sink
        ready.set()
        destination = dict(name="fixture", source="audit", kind="webhook", url=url,
                           header_env={"Authorization": "FIXTURE_AUTH"})
        config = run.local_file(work / "events.json", json.dumps({"destinations": [destination]}))
        port = run.port()
        audit_token = run.random_value()
        bridge = dict(env, HARBOR_AUDIT_TOKEN=audit_token, HARBOR_WEBHOOK_TOKEN=run.random_value(),
                      SSL_CERT_FILE=str(ca), FIXTURE_AUTH=sink_token)
        credential = run.local_file(work / "otlp-auth", "Bearer " + audit_token)
        policy = run.local_file(work / "journal.json", json.dumps(dict(
            durable_otlp=True, pseudonymize=True, otlp_endpoint=f"https://{run.IP}:{port}/v1/logs",
            authorization_file=str(credential), events=["create_project", "update_feature", "update_organization"])))
        core = {}
        with run.process("events", work, bridge, args.events, "-config", config, "-listen",
                         f"{run.IP}:{port}", "-tls-cert", ca, "-tls-key", key) as proc, registry(
                work, args, env, ca, key, core_started=core.update, JOBSERVICE_URL=jobs,
                HARBOR_FEATURE_MANAGEMENT="true", HARBOR_ORGANIZATIONS="true", QUOTA_UPDATE_PROVIDER="db",
                HARBOR_AUDIT_EXPORT_CONFIG=str(policy)) as (origin, admin, _):
            run.check(proc.poll() is None, "Events failed to start")
            run.loopback_only(proc.pid, "Events")
            change(origin, admin)
            wait(lambda: len(receipts) >= 5, 30, "waiting for 5 receipts")
            expected, observed = work / "expected.jsonl", work / "received.jsonl"
            db = dict(env, PGHOST=run.IP, PGPORT=core["POSTGRESQL_PORT"], PGDATABASE="postgres",
                      PGUSER="postgres", PGPASSWORD=core["POSTGRESQL_PASSWORD"],
                      PGSSLMODE="verify-full", PGSSLROOTCERT=core["PGSSLROOTCERT"])
            with expected.open("xb") as output:
                subprocess.run(["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-v", "first=1", "-v", "last=5",
                                "-f", TOOLS / "expected.sql"], env=db, timeout=10, check=True,
                               stdout=output, stderr=subprocess.DEVNULL)
            observed.write_bytes(b"\n".join(receipts) + b"\n")
            result = subprocess.run([sys.executable, "-I", "-B", TOOLS / "reconcile.py",
                                     "--first", "1", "--last", "5", expected, observed],
                                    check=True, timeout=10, env=env, capture_output=True)
            run.check(json.loads(result.stdout)["matched"] == 5, "wrong number of receipts")
            print("PASS 5 projected receipts match the journal across native, feature and organization changes")
            restore(work, db, json.loads(receipts[0])["stream_id"])


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Audit receipt trial failed. {exc}")
    except Exception as exc:
        sys.exit(f"Audit receipt trial failed ({type(exc).__name__}). Check prerequisites.")
