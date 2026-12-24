"""Verify packaged Core audit delivery using a loopback HTTPS collector."""
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from queue import Empty, Queue
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "registry"))
from fixture import push, registry, request, run, token  # noqa: E402


@contextmanager
def collector(ca, key, auth):
    calls = Queue()
    responses = iter([503, 200, 400, 429, 200])

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if (self.path != "/test/v1/logs" or self.headers.get("Authorization") != auth
                    or self.headers.get("Content-Type") != "application/x-protobuf"
                    or not 0 < length <= 65536):
                self.send_error(400)
                return
            data = self.rfile.read(length)
            status = next(responses, 400)
            calls.put((time.monotonic(), data))
            self.send_response(status)
            if status == 429:
                self.send_header("Retry-After", "1")
            self.send_header("Content-Type", "application/x-protobuf")
            self.send_header("Content-Length", "0")
            self.end_headers()

    with HTTPServer((run.IP, 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(ca, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://{run.IP}:{server.server_port}/test/v1/logs", calls
        finally:
            server.shutdown()
            thread.join()


def native_count(env, core):
    pg = dict(env, PGHOST=run.IP, PGPORT=core["POSTGRESQL_PORT"], PGDATABASE="postgres",
              PGUSER="postgres", PGPASSWORD=core["POSTGRESQL_PASSWORD"],
              PGSSLMODE="verify-full", PGSSLROOTCERT=core["PGSSLROOTCERT"])
    sql = "SELECT count(*) FROM audit_log_ext WHERE operation='pull' AND resource_type='artifact'"
    result = subprocess.run(["psql", "-XwAt", "-c", sql], env=pg, timeout=5, capture_output=True, check=True)
    return int(result.stdout)


def exercise(origin, admin, calls, auth, work, env, core):
    def create(path, body):
        return run.call(run.session, "POST", origin + "/api/v2.0/" + path, 201, json=body,
                        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, auth=("admin", admin))

    create("projects", {"project_name": "private", "metadata": {"public": "false"}})
    reader = create("robots", {
        "name": "observer", "duration": 1, "level": "project",
        "permissions": [{"kind": "project", "namespace": "private",
                         "access": [{"resource": "repository", "action": "pull"}]}],
    }).json()
    repo = "private/app"
    manifest = push(origin, admin, repo)
    tag = repo + "/manifests/latest"
    run.session.cookies.clear()
    request(origin, token(origin, None, repo), "GET", tag, 401)
    grant = token(origin, (reader["name"], reader["secret"]), repo)
    hashed = hashlib.sha256(reader["name"].encode()).hexdigest()
    forbidden = (reader["name"], reader["secret"], auth.split()[1],
                 "user.name", "client.address", "user_agent.original")
    # Serialize pulls to keep each OTLP batch to one record. Unit tests decode
    # protobuf. Here check wire markers and confirm the exact body is replayed.
    bodies = set()
    for status in (503, 400, 429):
        run.check(request(origin, grant, "GET", tag).content == manifest, "private pull failed")
        start, body = calls.get(timeout=10)
        run.check(body not in bodies, "unexpected duplicate or retry after permanent rejection")
        bodies.add(body)
        expected = ("pull_artifact", "harbor.audit.operation", "harbor.audit.outcome", "user.hash", hashed)
        run.check(all(field.encode() in body for field in expected), "missing audit attributes")
        run.check(not any(value.encode() in body for value in forbidden), "sensitive audit export")
        if status != 400:
            end, replay = calls.get(timeout=10)
            run.check(replay == body, "OTLP retry changed the payload")
            if status == 429:
                run.check(end - start >= 1, "Retry-After was ignored")

    deadline = time.monotonic() + 5
    while True:
        lines = [line for line in (work / "core.log").read_text().splitlines() if '"harbor_event"' in line]
        if len(lines) >= 3:
            rows = native_count(env, core)
            if rows >= 3:
                break
        run.check(time.monotonic() < deadline, "missing JSON or database events")
        time.sleep(0.1)
    run.check(len(lines) == rows == 3 and calls.empty(), "extra audit events")
    for line in lines:
        row = json.loads(line)
        run.check(row["harbor_event"] == "pull_artifact" and row["user_hash"] == hashed
                  and not {"username", "client_ip", "user_agent"}.intersection(row), "JSON redaction failed")
    print("PASS audit OTLP 503 and 429 retries, permanent 400, GDPR redaction and three SQL rows and three JSON events")


def main():
    args = run.arguments()
    auth = "Bearer " + run.random_value()
    with run.fixture() as (work, env, ca, key), collector(ca, key, auth) as (endpoint, calls):
        secret = run.local_file(work / "collector-auth", auth)
        policy = run.local_file(work / "audit.json", json.dumps({
            "json_stdout": True, "events": ["pull_artifact"], "otlp_endpoint": endpoint,
            "authorization_file": str(secret),
        }))
        core = {}
        with registry(work, args, env, ca, key, core_started=core.update,
                      HARBOR_AUDIT_EXPORT_CONFIG=str(policy), GDPR_AUDIT_LOGS="true") as (origin, admin, _):
            exercise(origin, admin, calls, auth, work, env, core)


if __name__ == "__main__":
    try:
        main()
    except Empty:
        sys.exit("Audit delivery timed out")
    except RuntimeError as exc:
        sys.exit(f"Audit check failed. {exc}")
    except Exception as exc:
        sys.exit(f"Audit check failed ({type(exc).__name__}). Check local prerequisites.")
