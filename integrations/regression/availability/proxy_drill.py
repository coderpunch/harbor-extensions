"""Loopback planned promotion of private hosted and warmed proxy artifacts."""
import base64
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import sys
import secrets
import time
from urllib.parse import urlsplit
from unittest.mock import patch

import run
from fixture import digest, push, registry, request, token
from proxy_plan import ProxyPlan, direct
from switchover import Refused, switch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cluster.check import replica  # noqa: E402

ORGS = "/api/cp/v1/organizations"
REPO = "cache/private/app"


class Services(BaseHTTPRequestHandler):
    """Register retention without running it. Advertise Docker-only scanner capabilities."""
    def do_POST(self):
        if self.path != "/api/v1/jobs":
            return self.send_error(404)
        size = int(self.headers["Content-Length"])
        if not 0 < size <= 65536 or json.loads(self.rfile.read(size))["job"]["name"] != "SCHEDULER":
            return self.send_error(400)
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"job": {"id": secrets.token_hex(16)}}).encode())

    def do_GET(self):
        capability = dict(type="vulnerability",
                          consumes_mime_types=["application/vnd.docker.distribution.manifest.v2+json"],
                          produces_mime_types=["application/vnd.security.vulnerability.report; version=1.1"])
        data = dict(scanner=dict(name="fixture", version="1", vendor="local"),
                    properties={}, capabilities=[capability])
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.scanner.adapter.metadata+json; version=1.0")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())


def populate(origin, admin, health, upstream, reader, outsider):
    def api(path, body=None, expected=200):
        run.session.cookies.clear()
        return run.call(run.session, "GET" if body is None else "POST", origin + path, expected,
                        auth=("admin", admin), json=body, headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})

    def create(resource, body):
        response = api("/api/v2.0/" + resource, body, 201)
        return int(response.headers["Location"].rsplit("/", 1)[1])

    def save(item):
        api(ORGS, dict(action="save", organization=item))

    def get(name):
        return next(org for org in api(ORGS).json()["organizations"] if org["name"] == name)

    for user, password in (outsider, reader):
        uid = create("users", dict(username=user, realname="Test " + user, email=user + "@example.test",
                                   password=password))
    member = dict(username=reader[0], user_id=uid, role="guest")
    pid = create("projects", dict(project_name="private", metadata=dict(public="false")))
    project = dict(name="private", project_id=pid, quota_gib=1)
    save(dict(name="hosted", revision="0", budget_gib=2, projects=[project], members=[member]))
    manifest = push(origin, admin)
    api("/api/v2.0/scanners", dict(name="fixture", url=health), 201)
    endpoint = create("registries", dict(name="source", type="docker-registry", url=upstream, insecure=False,
                                        credential=dict(type="basic", access_key=reader[0], access_secret=reader[1])))
    filters = dict(public="false", proxy_cache_filter_pattern="private/app", proxy_cache_filter_kind="doublestar")
    pid = create("projects", dict(project_name="cache", registry_id=endpoint, metadata=filters))
    proxy = dict(project_id=pid, name="cache", quota_gib=1, proxy_registry_id=endpoint)
    save(dict(name="mirror", revision="0", budget_gib=2, projects=[proxy], members=[member]))

    def policy(enabled):
        save(dict(get("mirror"), policy=dict(block_severity="high") if enabled else {}))

    def protect():
        run.session.cookies.clear()
        grant = token(origin, reader, REPO)
        run.check(request(origin, grant, "GET", REPO + "/manifests/latest").content == manifest, "Bad proxy manifest")
        doc = json.loads(manifest)
        for blob in [doc["config"], *doc["layers"]]:
            data = request(origin, grant, "GET", REPO + "/blobs/" + blob["digest"]).content
            run.check(digest(data) == blob["digest"], "Bad cached blob")

        deadline = time.monotonic() + 65
        while True:
            if api("/api/v2.0/projects/cache").json()["repo_count"]:
                artifacts = api("/api/v2.0/projects/cache/repositories/private%252Fapp/artifacts").json()
                if any(a["digest"] == digest(manifest) and any(t["name"] == "latest" for t in a.get("tags") or [])
                       for a in artifacts):
                    break
            run.check(time.monotonic() < deadline, "Proxy failed to warm")
            time.sleep(0.5)
        policy(True)

    def role(value):
        save(dict(get("hosted"), members=[dict(member, role=value)]))

    return protect, role, policy


def listener(uri):
    return dict(ip=run.IP, port=urlsplit(uri).port, tlsName="localhost")


def trial(args, local_site, services):
    with run.fixture() as (work, env, ca, key), services(Services) as health, ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(ca)))
        sites, replicas, warm = [], {}, []
        reader = ("viewer", run.random_value() + "Ab1!")
        outsider = ("outsider", run.random_value() + "Ab1!")
        for name in ("source", "target"):
            root = work / name
            root.mkdir(mode=0o700)
            settings = {}
            origin, admin, _ = stack.enter_context(registry(
                root, args, env, ca, key, core_started=settings.update, POSTGRESQL_MAX_OPEN_CONNS="8",
                HARBOR_ORGANIZATIONS="true", QUOTA_UPDATE_PROVIDER="db", JOBSERVICE_URL=health,
                PERMITTED_REGISTRY_TYPES_FOR_PROXY_CACHE="docker-registry", REGISTRY_CONTROLLER_URL=health,
                PORTAL_URL=health))
            password = run.local_file(root / "admin", admin)
            site = local_site(origin, password, ca)
            sites.append(site)
            core = urlsplit(settings["CORE_LOCAL_URL"]).port
            alternate = stack.enter_context(run.frontend(core, ca, key))
            replicas[site.host] = [listener(alternate)]
            if name == "source":
                upstream = stack.enter_context(run.frontend(core, ca, key))
            protect, role, policy = populate(origin, admin, health, upstream, reader, outsider)
            warm.append(protect)
        plan = ProxyPlan(dict(schemaVersion=1, sites=replicas,
                              proxies={"cache": dict(registry_id=1, organization="mirror", url=upstream)},
                              reader=reader[0], outsider=outsider[0]), sites, {
            s.host: {slot: base64.b64encode(":".join(actor).encode()).decode()
                     for slot, actor in (("reader", reader), ("outsider", outsider))} for s in sites})
        warm[0]()
        policy(True)
        try:
            switch(*sites, "verify", proxy_plan=plan)
        except Refused as exc:
            if "must contain cached artifacts" not in str(exc):
                raise
        else:
            raise RuntimeError("Accepted missing target cache content")
        print("PASS refused lagging target cache")
        policy(False)
        warm[1]()
        print("PASS warmed managed proxy caches on both sites")
        role("developer")
        try:
            switch(*sites, "verify", proxy_plan=plan)
        except Refused as exc:
            if "explicit guest" not in str(exc):
                raise
        else:
            raise RuntimeError("Unmatched target role was accepted")
        role("guest")
        print("PASS refused target-side role divergence")
        # Start a real second target Core with a stale feature setting.
        # Its ingress peer is healthy but it cannot prove the binding.
        with replica("stale", root, args, dict(settings, HARBOR_ORGANIZATIONS="false")) as (port, _):
            with run.frontend(port, ca, key) as uri:
                plan.endpoints[site.host].append(direct(site, listener(uri)))
                try:
                    switch(*sites, "verify", proxy_plan=plan)
                except Refused as exc:
                    if "HTTP 404" not in str(exc):
                        raise
                else:
                    raise RuntimeError("Accepted a stale Core replica")
                plan.endpoints[site.host].pop()
        print("PASS refused stale Core with proxy management disabled")
        for action in ("fence", "promote"):
            preview = switch(*sites, action, proxy_plan=plan)
            result = switch(*sites, action, preview["approval"], proxy_plan=plan)
        run.check(result["read_only"] == [True, False] and result["manifests"] == 2, "Proxy transition failed")
        print("PASS mixed proxy promotion, direct and ingress fences, guest pulls and outsider denials")
