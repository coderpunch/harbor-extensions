"""Exercise the durable journal in a disposable Core with an unavailable OTLP receiver."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import threading
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "registry"))
sys.path.insert(0, str(ROOT / "tenancy"))
from fixture import registry, run  # noqa: E402
from proxy_fixture import scheduler  # noqa: E402


@contextmanager
def receiver(ca, key, token):
    ready = threading.Event()
    offline, received = [], []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            if (self.path != "/v1/logs" or not 0 < size <= 512 * 1024
                    or self.headers.get("Authorization") != token):
                return self.send_error(400)
            data = self.rfile.read(size)
            accept = ready.is_set()
            (received if accept else offline).append(data)
            self.send_response(200 if accept else 503)
            self.send_header("Content-Type", "application/x-protobuf")
            self.send_header("Content-Length", "0")
            self.end_headers()

    with HTTPServer((run.IP, 0), Handler) as http:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(ca, key)
        http.socket = tls.wrap_socket(http.socket, server_side=True)
        worker = threading.Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://{run.IP}:{http.server_port}/v1/logs", ready, offline, received
        finally:
            http.shutdown()
            worker.join()


def wait(condition, duration, label):
    end = time.monotonic() + duration
    while not condition():
        run.check(time.monotonic() < end, label)
        time.sleep(0.25)


def change(origin, admin):
    def api(path, body=None, status=200):
        run.session.cookies.clear()
        return run.call(run.session, "GET" if body is None else "POST", origin + "/api/" + path,
                        status, auth=("admin", admin), json=body,
                        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})

    features = "cp/v1/features"
    state = api(features).json()
    for enabled in (True, False):
        command = dict(action="toggle", key="branding", enabled=enabled, revision=state["revision"])
        state = api(features, command).json()
        api(features, command, 409)
    project = api("v2.0/projects", {"project_name": "sample", "storage_limit": 1 << 30,
                                      "metadata": {"public": "false"}}, 201)
    project_id = int(project.headers["Location"].rsplit("/", 1)[-1])
    org = dict(name="audittrial", revision="0", budget_gib=3, projects=[
        dict(name="sample", project_id=project_id, quota_gib=1)], members=[],
        policy={"require_cosign": True})
    route = "cp/v1/organizations"
    [created] = api(route, dict(action="save", organization=org)).json()["organizations"]
    api(route, dict(action="delete", organization=dict(name=org["name"], revision=created["revision"])))


def verify(batch, stream):
    # The fixture stays independent of Python protobuf packages. Inspect
    # sequence values in the known KeyValue(int64) wire layout. The Go tests
    # independently decode complete OTLP messages using the generated types.
    wire = b"".join(batch)
    records = wire.split(b"harbor.audit.sequence")[1:]
    sequence = []
    for attr in records:
        run.check(attr[:1] == b"\x12" and attr[2:3] == b"\x18", "invalid audit sequence attribute")
        number = attr[3:3 + attr[1] - 1]
        sequence.append(sum((x & 127) << (7 * i) for i, x in enumerate(number)))
    run.check(sequence == list(range(1, 1035)), "delivery missed, reordered or repeated a sequence")
    run.check(wire.count(stream.encode()) == len(sequence) and wire.count(b"harbor.audit.action") == 4,
              "missing audit identities or administrative changes")
    run.check(not any(k in wire for k in (b"branding", b"audittrial", b"sensitive", b"user.name")),
              "raw journal field escaped")


def trial(args, work, env, core, original, origin, admin, collector, long_outage):
    ready, offline, received = collector
    db = dict(env, PGHOST=run.IP, PGPORT=core["POSTGRESQL_PORT"], PGDATABASE="postgres",
              PGUSER="postgres", PGPASSWORD=core["POSTGRESQL_PASSWORD"],
              PGSSLMODE="verify-full", PGSSLROOTCERT=core["PGSSLROOTCERT"])

    def sql(query):
        return subprocess.run(["psql", "-XwAt", "-v", "ON_ERROR_STOP=1", "-c", query], env=db,
                              timeout=15, capture_output=True, check=True).stdout.decode().strip()

    sql("""BEGIN;
           INSERT INTO audit_log_ext(operation,resource_type) VALUES ('pull','artifact');
           ROLLBACK;
           INSERT INTO audit_log_ext(operation,resource_type,resource,username)
           SELECT 'pull','artifact','sensitive','sensitive' FROM generate_series(1,1030)""")
    wait(lambda: offline, 15, "collector did not receive first attempt")
    outage = time.monotonic()
    change(origin, admin)
    run.check(sql("SELECT tail FROM cp_audit_stream_v1") == "1034", "unexpected selected record count")
    run.check(sql("""SELECT count(*) FROM cp_audit_journal_v1 j JOIN cp_feature_changes_v1 f
                     ON f.revision=j.source_id AND f.operation=j.action WHERE j.event='update_feature'""") == "2",
              "feature revisions differ")
    run.check(sql("""SELECT count(*) FROM cp_audit_journal_v1 j JOIN cp_org_changes_v1 o
                     ON o.revision=j.source_id AND o.action=j.action WHERE j.event='update_organization'""") == "2",
              "organization revisions differ")
    stream = sql("SELECT stream_id FROM cp_audit_stream_v1")
    original.kill()
    original.wait(timeout=10)
    with run.process("restarted", work, core, args.core) as second:
        run.ready(second, core["CORE_LOCAL_URL"] + "/api/v2.0/ping", True, "replacement Core")
        run.loopback_only(second.pid, "replacement Core")
        if long_outage:
            time.sleep(max(0, 125 - (time.monotonic() - outage)))
        run.check(sql("SELECT ack FROM cp_audit_cursor_v1") == "0", "advanced cursor during outage")
        ready.set()
        wait(lambda: sql("SELECT ack FROM cp_audit_cursor_v1") == "1034", 90, "journal did not drain")
        run.check(all(item == received[0] for item in offline), "retry changed first batch")
        verify(received, stream)
        print("PASS 1034 durable audit records, Core crash and replay, feature and organization changes and reversals")


def main():
    long_outage = "--long-outage" in sys.argv
    if long_outage:
        sys.argv.remove("--long-outage")
    args = run.arguments()
    token = "Bearer " + run.random_value()
    processes = []
    original = run.process

    @contextmanager
    def track(name, *params, **kwargs):
        with original(name, *params, **kwargs) as proc:
            if name == "core":
                processes.append(proc)
            yield proc

    with run.fixture() as (work, env, ca, key), receiver(ca, key, token) as (endpoint, *collector), scheduler() as jobs:
        auth = run.local_file(work / "credential", token)
        policy = run.local_file(work / "policy", json.dumps(dict(
            durable_otlp=True, pseudonymize=True, otlp_endpoint=endpoint, authorization_file=str(auth),
            events=["pull_artifact", "update_feature", "update_organization"])))
        core = {}
        with patch.object(run, "process", track), registry(
                work, args, env, ca, key, core_started=core.update, JOBSERVICE_URL=jobs,
                HARBOR_FEATURE_MANAGEMENT="true", HARBOR_ORGANIZATIONS="true", QUOTA_UPDATE_PROVIDER="db",
                HARBOR_AUDIT_EXPORT_CONFIG=str(policy)) as (origin, admin, _):
            trial(args, work, env, core, processes[0], origin, admin, collector, long_outage)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Durable audit trial failed. {exc}")
    except Exception as exc:
        sys.exit(f"Durable audit trial failed ({type(exc).__name__}). Check prerequisites.")
