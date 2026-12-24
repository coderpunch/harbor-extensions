#!/usr/bin/env python3
"""Observe private pulls through a signed read route while an isolated stock Harbor Core migrates."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import hashlib
from http.cookiejar import DefaultCookiePolicy
import json
import os
from pathlib import Path
import socket
import ssl
import sys
from threading import Event
from time import monotonic, sleep
from unittest.mock import patch
from urllib.parse import urlencode

import requests

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "availability")]
import drill_core
from drill import Region, auxiliary_health, digest, harness, primary, public_probe, push, registry
from read_route import ReadRoute
from read_probe import ReadProbe
from switchover import Refused, assert_fenced, set_mode, transition_lock

EAST, WEST = "east.example.test", "west.example.test"
REPOSITORY = "private/app"
check = harness.check


class NoCookies(DefaultCookiePolicy):
    """Use stateless Docker credentials, never a browser session from the token service."""

    def set_ok(self, cookie, request):
        return False


def launch(stack, name, stock, health, reader, payload):
    root, env, ca, key = stack.enter_context(harness.fixture())
    processes = []
    start = harness.process

    @contextmanager
    def track(label, work, settings, *args, **kwargs):
        # Retain only the disposable Core's own process handle. Its TLS
        # frontend, PostgreSQL, signing key, Redis and Distribution persist.
        with start(label, work, settings, *args, **kwargs) as proc:
            if label == "core":
                processes.append((proc, settings))
            yield proc

    with patch.object(harness, "process", track):
        origin, admin, _ = stack.enter_context(registry(
            root, stock, env, ca, key, PORTAL_URL=health, JOBSERVICE_URL=health, REGISTRY_CONTROLLER_URL=health))
    site = Region(name, origin, harness.local_file(root / "admin", admin), ca)
    site("/projects", "POST", {"project_name": "private", "metadata": {"public": "false"}})
    # Also exercise both exception-list sources without making test
    # image access depend on an external vulnerability scanner.
    for project, system in (("global-rules", "true"), ("local-rules", "false")):
        metadata = dict(public="false", prevent_vul="true", severity="high", reuse_sys_cve_allowlist=system)
        site("/projects", "POST", dict(project_name=project, metadata=metadata))
        actual = site("/projects/" + project)["metadata"]
        check(all(actual.get(k) == v for k, v in metadata.items()), "Test project policy changed")
    site("/users", "POST", dict(username=reader[0], password=reader[1],
                                email="reader@example.invalid", realname="Trial Reader"))
    site("/projects/private/members", "POST", dict(role_id=3, member_user=dict(username=reader[0])))
    with requests.Session() as docker, patch.object(harness, "session", docker):
        docker.verify = str(ca)
        docker.trust_env = False
        docker.cookies.set_policy(NoCookies())
        manifest = push(origin, admin, repo=REPOSITORY, tag="latest", payload=payload)
    deadline = monotonic() + 35
    while site("/health")["status"] != "healthy":
        check(monotonic() < deadline, "Trial site health timeout")
        sleep(0.4)
    set_mode(site, True)
    [(proc, settings)] = processes
    pg = dict(env, PGHOST=harness.IP, PGPORT=settings["POSTGRESQL_PORT"], PGDATABASE="postgres",
              PGUSER="postgres", PGPASSWORD=settings["POSTGRESQL_PASSWORD"],
              PGSSLMODE="verify-full", PGSSLROOTCERT=str(ca))
    drill_core.probe(pg, stock.schema)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
    return site, manifest, pin, root, proc, settings, pg


def pull(sites, route, reader, manifest):
    # One authoritative CNAME lookup per pull. Keep the grant and each
    # related request on that one resolved site. No retries or redirects.
    host = route.current()
    site = sites[host]

    def get(path, authorization=None, expected=200):
        headers = {"Host": route.alias, "User-Agent": "docker/28",
                   "Accept": "application/vnd.oci.image.manifest.v1+json"}
        if authorization:
            headers["Authorization"] = authorization
        conn = site.connect()
        try:
            conn.connect()
            pin = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            check(pin == route.certificates[host], "Unexpected read certificate")
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            check(response.status == expected, "Unexpected read status")
            data = response.read(1048577)
            check(len(data) <= 1048576, "Oversized fixture response")
            return data
        finally:
            conn.close()

    def grant(auth=None):
        query = urlencode(dict(service="harbor-registry", scope=f"repository:{REPOSITORY}:pull"))
        return "Bearer " + json.loads(get("/service/token?" + query, auth))["token"]

    base = "/v2/" + REPOSITORY + "/"
    tag = base + "manifests/latest"
    get(tag, grant(), expected=401)
    access = grant("Basic " + base64.b64encode(":".join(reader).encode()).decode())
    check(get(tag, access) == manifest and get(base + "manifests/" + digest(manifest), access) == manifest,
          "Manifest mismatch")
    doc = json.loads(manifest)
    for item in (doc["config"], *doc["layers"]):
        blob = get(base + "blobs/" + item["digest"], access)
        check(len(blob) == item["size"] and digest(blob) == item["digest"], "Blob mismatch")
    return host


@contextmanager
def monitor(sites, route, reader, manifest):
    stop = Event()
    samples = []

    def sample():
        while not stop.is_set():
            start = monotonic()
            host = pull(sites, route, reader, manifest)
            samples.append((start, monotonic(), host))
            stop.wait(0.2)

    def wait_for(host, since, count=1):
        while True:
            if worker.done():
                worker.result()
                raise RuntimeError("Reader stopped")
            fresh = [s for s in samples if s[0] >= since]
            check(all(s[2] == host for s in fresh), "Read on unexpected site")
            if len(fresh) >= count:
                return len(fresh)
            check(monotonic() - since < 30, "Read verification timeout")
            sleep(0.05)

    with ThreadPoolExecutor(max_workers=1) as thread:
        worker = thread.submit(sample)
        try:
            yield wait_for, samples
        finally:
            stop.set()
            worker.result()


def rehearse_reversal(reads, plan, probe):
    """Reject an unexpected ingress certificate on the first attempted handback."""
    rejected = False

    def fault(alias, path):
        nonlocal rejected
        status, body, pin = probe(alias, path)
        if path == "/v2/" and pin == reads.route.certificates[EAST] and not rejected:
            rejected = True
            pin = "0" * 64
        return status, body, pin

    with patch("failover.public_get", side_effect=fault):
        try:
            reads.restore(plan)
        except Refused:
            check(rejected and reads.route.current() == WEST, "Expected signed read rollback")
        else:
            raise RuntimeError("Accepted an untrusted read route")
    reads.check(plan)
    assert_fenced(reads.sites)
    print("PASS simulated bad ingress pin reversed the signed route and preserved both fences")


def drill(args):
    with ExitStack() as stack:
        stage, _, _, _ = stack.enter_context(harness.fixture())
        stock = drill_core.stage(args, stage)
        check(stock.schema < 190, "Choose a supported 2.15.x stock Core")
        health = stack.enter_context(auxiliary_health())
        dns = stack.enter_context(primary())
        reader = ("trialreader", harness.random_value() + "1Ab!")
        fixture = (stock, health, reader, os.urandom(65536))
        east, manifest, first, root, proc, settings, pg = launch(stack, EAST, *fixture)
        west, replica, second, *_ = launch(stack, WEST, *fixture)
        check(replica == manifest, "Fixture images differ")
        route = replace(dns, certificates={EAST: first, WEST: second})
        sites = {EAST: east, WEST: west}

        def probe(alias, path):
            check(alias == route.alias, "Unexpected public hostname")
            return public_probe(sites[route.current()].connect(), alias, path)

        stack.enter_context(patch("failover.public_get", side_effect=probe))
        stack.enter_context(transition_lock("isolated-drill"))
        canary = ReadProbe(route.alias, REPOSITORY, digest(manifest), reader[0], reader[1].encode())
        stack.enter_context(patch.object(canary, "connect", side_effect=lambda: sites[route.current()].connect()))
        reads = ReadRoute(east, west, route, route.ttl, canary)
        plan = reads.review()
        with monitor(sites, route, reader, manifest) as (verify, samples):
            verify(EAST, monotonic())
            reads.depart(plan)
            verify(WEST, monotonic())
            print("PASS private pulls across signed transfer to fenced standby")
            with reads.monitor(plan, interval=2) as verify_standby:
                proc.terminate()
                proc.wait(timeout=30)
                with socket.socket() as sock:
                    check(sock.connect_ex((harness.IP, int(settings["PORT"]))) != 0, "Old Core still listening")
                offline = monotonic()
                verify_standby()
                completed = verify(WEST, offline, count=2)
                print("PASS verified private pulls and anonymous denials with primary Core stopped")
                settings["POSTGRES_MIGRATION_SCRIPTS_PATH"] = str(stage / "target")
                target = stack.enter_context(harness.process("target", root, settings, args.core))
                harness.ready(target, settings["CORE_LOCAL_URL"] + "/api/v2.0/ping", True, "target")
                harness.loopback_only(target.pid, "target")
                drill_core.probe(pg, 190)
                deadline = monotonic() + 35
                while east("/health")["status"] != "healthy":
                    check(monotonic() < deadline, "Migrated site health timeout")
                    sleep(0.4)
            rehearse_reversal(reads, plan, probe)
            verify(WEST, monotonic())
            reads.restore(plan)
            verify(EAST, monotonic(), count=2)
            assert_fenced((east, west))
        check(route.current() == EAST, "Read route failed to return")
        return dict(success=True, schemaBefore=stock.schema, schemaAfter=190,
                    core_sha256=hashlib.sha256(args.core.read_bytes()).hexdigest(),
                    ttl=route.ttl, rollbackVerified=True, readerProbeVerified=True, verifiedPulls=len(samples), anonymousDenials=len(samples),
                    fullyOfflinePulls=completed, standbyPulls=sum(s[2] == WEST for s in samples),
                    maxPullSeconds=round(max(end - start for start, end, _ in samples), 3))


if __name__ == "__main__":
    try:
        print(json.dumps(drill(harness.arguments("stock")), sort_keys=True))
    except Exception as exc:
        sys.exit(f"Read routing drill stopped ({type(exc).__name__}). Check local prerequisites and inputs.")
