#!/usr/bin/env python3
"""Exercise Harbor's actual write fences and OCI parity checks on two disposable sites."""
from contextlib import contextmanager, ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys
from threading import Thread
import time
from urllib.parse import urlsplit

INTEGRATIONS = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(INTEGRATIONS / path) for path in
                ("access/acceptance", "regression/registry", "availability")]
import run as harness
from fixture import push, registry
from switchover import Refused, Site, status, switch


@contextmanager
def auxiliary_health(base=BaseHTTPRequestHandler):
    """These sites have no Portal, Jobservice or registryctl. The proxy drill adds job and scanner endpoints."""
    class Health(base):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/api/v1/metadata" and base is not BaseHTTPRequestHandler:
                return super().do_GET()
            self.send_response(200 if self.path in {"/", "/api/v1/stats", "/api/health"} else 404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

    with ThreadingHTTPServer((harness.IP, 0), Health) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{harness.IP}:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


class LocalSite(Site):
    """Allow fixture ports and a per-run TLS root without changing the operational client."""
    def __init__(self, origin, password_file, ca):
        address = urlsplit(origin)
        harness.check(address.scheme == "https" and address.hostname == harness.IP and address.port
                      and address.netloc == f"{harness.IP}:{address.port}", "Expected loopback TLS")
        super().__init__(harness.IP, "admin", password_file)
        self.host = address.netloc
        self.tls = ssl.create_default_context(cafile=ca)

    def connect(self):
        return http.client.HTTPSConnection(self.host, context=self.tls, timeout=15)


def transition(sites, action, expected):
    plan = switch(*sites, action)
    result = switch(*sites, action, plan["approval"])
    harness.check(result["read_only"] == expected and [status(s) for s in sites] == expected,
                  f"Incorrect write fence after {action}")
    for site, fenced in zip(sites, expected):
        if fenced:
            site.probe()


def exercise(source, target):
    sites = source, target
    deadline = time.monotonic() + 35
    while not all(s("/health")["status"] == "healthy" for s in sites):
        harness.check(time.monotonic() < deadline, "Disposable sites did not become healthy")
        time.sleep(0.4)

    result = switch(*sites, "verify")
    harness.check(result["parity"] and result["manifests"] == 1, "Expected one matching manifest")
    print("PASS verified manifest, tag and blob parity over TLS")
    transition(sites, "fence", [True, True])
    transition(sites, "promote", [True, False])
    transition(sites, "fence", [True, True])
    transition(sites, "rollback", [False, True])
    print("PASS promotion, rollback and authenticated HTTP 403 write probes")

    transition(sites, "fence", [True, True])
    transition(sites, "promote", [True, False])
    target("/projects/private/repositories/app/artifacts/latest/tags", "POST", {"name": "diverged"})
    transition(sites, "fence", [True, True])
    try:
        switch(*sites, "rollback")
    except Refused as exc:
        if "Different projects, repositories, manifests or tags" not in str(exc):
            raise
    else:
        raise RuntimeError("A divergent site was accepted for rollback")
    for site in sites:
        harness.check(status(site), "A site became writable after refusing rollback")
        site.probe()
    print("PASS refused rollback after an extra tag on the new writer and kept both sites fenced")


def main():
    args = harness.arguments()
    with harness.fixture() as (work, env, ca, key), auxiliary_health() as health, ExitStack() as stack:
        sites = []
        for name in ("source", "target"):
            root = work / name
            root.mkdir(mode=0o700)
            origin, admin, _ = stack.enter_context(registry(
                root, args, env, ca, key, PORTAL_URL=health, JOBSERVICE_URL=health,
                REGISTRY_CONTROLLER_URL=health))
            site = LocalSite(origin, harness.local_file(root / "admin", admin), ca)
            site("/projects", "POST", {"project_name": "private", "metadata": {"public": "false"}})
            push(origin, admin, repo="private/app", tag="latest")
            sites.append(site)
        exercise(*sites)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from proxy_drill import trial
    trial(args, LocalSite, auxiliary_health)


if __name__ == "__main__":
    try:
        main()
    except (Refused, RuntimeError) as exc:
        sys.exit(f"Availability check stopped. {exc}")
    except Exception as exc:
        sys.exit(f"Availability check stopped ({type(exc).__name__}).")
