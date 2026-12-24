"""Verify delegated access, quotas, inherited policies and reports on disposable Harbor."""
from contextlib import contextmanager
import csv
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "registry"))
sys.path.insert(0, str(HERE))
from fixture import MANIFEST, digest, push, registry, request, run, token  # noqa: E402
from proxy_fixture import scheduler  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cluster.check import replica  # noqa: E402

ORGS = "/api/cp/v1/organizations"
REPORTS = "/api/cp/v1/reports"
GIB = 1 << 30


@contextmanager
def scanner_metadata():
    """Advertise OCI scanning on loopback. No job or scan report is simulated."""
    capability = dict(type="vulnerability",
                      consumes_mime_types=[MANIFEST, "application/vnd.docker.distribution.manifest.v2+json"],
                      produces_mime_types=["application/vnd.security.vulnerability.report; version=1.1"])
    document = json.dumps(dict(scanner=dict(name="fixture", version="1", vendor="local"),
                               properties={}, capabilities=[capability])).encode()

    class Metadata(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != "/api/v1/metadata":
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.scanner.adapter.metadata+json; version=1.0")
            self.send_header("Content-Length", str(len(document)))
            self.end_headers()
            self.wfile.write(document)

    with HTTPServer((run.IP, 0), Metadata) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{run.IP}:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def exercise(origin, password, public, scanner_url, disabled_replica):
    admin = ("admin", password)
    delegate = ("delegate", run.random_value() + "1Ab!")
    reader = ("reader", run.random_value() + "1Ab!")

    def api(auth, path, expected=200, body=None, *, method=None):
        # Never reuse an administrator's session between simulated users.
        run.session.cookies.clear()
        method = method or ("GET" if body is None else "POST")
        return run.call(run.session, method, origin + path, expected,
                        auth=auth, headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, json=body)

    def create(resource, body):
        result = api(admin, "/api/v2.0/" + resource, 201, body)
        return int(result.headers["Location"].rsplit("/", 1)[1])

    def member(auth, role):
        name, secret = auth
        uid = create("users", dict(username=name, email=name + "@example.test", realname="Test " + name,
                                   password=secret))
        return dict(username=name, user_id=uid, role=role)

    def project(name, **metadata):
        pid = create("projects", dict(project_name=name, storage_limit=5 * GIB,
                                      metadata={"public": "false", **metadata}))
        return dict(name=name, project_id=pid, quota_gib=1)

    def metadata(item):
        return api(admin, f"/api/v2.0/projects/{item['project_id']}/metadatas/").json()

    def quota(project_id, key="hard"):
        [row] = api(admin, f"/api/v2.0/quotas?reference=project&reference_id={project_id}").json()
        return row[key]["storage"]

    def save(auth, org, expected=200):
        return api(auth, ORGS, expected, dict(action="save", organization=org)).json()

    def grants(project_name, actions):
        run.session.cookies.clear()
        run.entitlement(origin, public, reader, project_name, actions)

    app = project("apps", auto_scan="false")
    tools = project("tools", prevent_vul="true", severity="medium")
    other = project("other")
    members = [member(delegate, "admin"), member(reader, "none")]
    save(admin, dict(name="north", revision="0", budget_gib=4, projects=[app, tools], members=members))
    save(admin, dict(name="south", revision="0", budget_gib=2, projects=[other], members=[]))
    scope = api(delegate, ORGS).json()
    run.check(scope["writable"] and scope["policy_supported"] and scope["principals_supported"] and
              not scope["system_admin"] and
              len(scope["organizations"]) == 1,
              "delegate received the wrong organization scope")
    [north] = scope["organizations"]
    run.check(north["name"] == "north", "another organization's data was returned")
    grants("apps", set())

    # Neither an invalid allocation nor an unauthorized change may consume the
    # revision, write a partial quota or make the pending role effective.
    approved = [dict(m, role="guest") if m["username"] == reader[0] else m for m in members]
    draft = dict(north, projects=[dict(app, quota_gib=3), tools], members=approved)
    save(delegate, dict(draft, projects=[dict(app, quota_gib=4), tools]), 400)
    save(delegate, dict(draft, budget_gib=5), 403)
    save(delegate, dict(draft, members=[members[0], dict(members[1], role="admin")]), 403)
    save(delegate, dict(draft, projects=[app, other]), 403)
    run.check(quota(app["project_id"]) == GIB, "failed edit changed a Harbor quota")
    grants("apps", set())
    save(delegate, draft)
    save(delegate, north, 409)
    run.check(quota(app["project_id"]) == 3 * GIB and quota(tools["project_id"]) == GIB,
              "delegated quotas did not reach Harbor")
    api(reader, ORGS, 403)
    grants("apps", {"pull"})
    grants("tools", {"pull"})
    grants("other", set())
    print("PASS tenant isolation, delegation, storage budget, native grants and stale revision rejection")

    # Shared bytes in two projects must still produce a scoped report. With
    # Trivy absent, the missing scan must never count as passing.
    run.session.cookies.clear()
    manifest = push(origin, password, repo="apps/app")
    push(origin, password, repo="other/app")
    export = REPORTS + "/export?kind=coverage&organization=north"
    api(delegate, REPORTS, 403)
    api(reader, export, 403)
    report = api(admin, REPORTS + "?organization=north").json()
    summary = report["summary"]
    run.check({p["name"] for p in report["projects"]} == {"apps", "tools"} and
              summary["projects"] == 2 and summary["artifacts"] == summary["missing"] == 1 and
              summary["scanned"] == summary["passing"] == 0 and not report["findings"],
              "missing scan status or project boundaries incorrect")
    result = api(admin, export)
    run.check(result.headers["Content-Type"].split(";")[0] == "text/csv", "coverage export must be CSV")
    rows = list(csv.DictReader(io.StringIO(result.content.decode("utf-8-sig"))))
    run.check(len(rows) == 1 and rows[0]["project"] == "apps" and rows[0]["digest"] == digest(manifest)
              and rows[0]["status"] == "missing" and rows[0]["passing"] == "false",
              "CSV coverage differs from the scoped artifact inventory")
    print("PASS system administrator checks, scoped report and unscanned OCI image coverage CSV")

    # Register an OIDC group through Harbor, then inspect the native grant on
    # each project. No external identity provider is contacted in this trial.
    group_name = "north-reviewers"
    group_id = create("usergroups", dict(group_name=group_name, group_type=3))
    group = dict(group_id=group_id, group_name=group_name, group_type=3, role="guest")

    def check_group(role):
        for name in ("apps", "tools", "other"):
            rows = api(admin, f"/api/v2.0/projects/{name}/members").json()
            actual = [(r["entity_id"], r["entity_name"], r["role_id"]) for r in rows if r["entity_type"] == "g"]
            desired = [(group_id, group_name, role)] if role and name != "other" else []
            run.check(actual == desired, "native group membership inconsistent with organization")

    [current] = api(delegate, ORGS).json()["organizations"]
    projects = [dict(app, quota_gib=3, allow_project_robots=True), tools]
    save(delegate, dict(current, groups=[group]), 403)
    save(delegate, dict(current, projects=projects), 403)
    save(admin, dict(current, groups=[dict(group, group_name="different")]), 409)
    save(admin, dict(current, groups=[dict(group, role="admin")]), 400)
    check_group(None)
    save(admin, dict(current, groups=[group], projects=projects))
    check_group(3)
    [current] = api(delegate, ORGS).json()["organizations"]
    save(delegate, dict(current, groups=[]), 403)
    save(delegate, dict(current, groups=[dict(group, role="developer")]), 403)
    save(delegate, dict(current, projects=[dict(projects[0], allow_project_robots=False), tools]), 403)
    print("PASS organization group assignment, tenant boundaries and delegate restrictions")

    # Only apps allows native project robots. Even a system administrator
    # cannot create one in tools while its database guard is active.
    robots = "/api/v2.0/robots"

    def robot_spec(name):
        return dict(name="org-reader", level="project", duration=1, permissions=[
            dict(kind="project", namespace=name, access=[dict(resource="repository", action="pull")])])

    # Return an actionable conflict for a blocked native change.
    api(admin, robots, 409, robot_spec("tools"))
    robot = api(admin, robots, 201, robot_spec("apps")).json()
    credentials = (robot["name"], robot["secret"])
    robot_path = f"{robots}/{robot['id']}"
    run.session.cookies.clear()
    run.entitlement(origin, public, credentials, "apps", {"pull"})
    run.entitlement(origin, public, credentials, "tools", set())
    robot_grant = token(origin, credentials, "apps/app")
    path = "apps/app/manifests/latest"
    run.check(request(origin, robot_grant, "GET", path).content == manifest, "project robot pull failed")
    request(origin, robot_grant, "POST", "apps/app/blobs/uploads/", 401, b"")
    # Older clients omit both fields. A quota save must keep the opt-in and
    # the group. An explicit revocation cannot leave orphaned robots.
    older = dict(current, projects=[dict(app, quota_gib=2), tools])
    del older["groups"]
    [current] = save(delegate, older)["organizations"]
    check_group(3)
    save(admin, dict(current, projects=[dict(app, allow_project_robots=False), tools]), 409)
    save(admin, dict(current, projects=[tools]), 409)
    api(admin, ORGS, 409, dict(action="delete", organization=dict(name="north", revision=current["revision"])))
    live = api(admin, robot_path).json()
    api(admin, robot_path, body=dict(live, disable=True), method="PUT")
    run.check(api(admin, robot_path).json()["disable"], "native disable failed")
    run.session.cookies.clear()
    request(origin, token(origin, credentials, "apps/app"), "GET", path, 401)
    save(admin, dict(current, projects=[tools]), 409)
    api(admin, robot_path, body=dict(live, disable=False), method="PUT")
    run.session.cookies.clear()
    run.entitlement(origin, public, credentials, "apps", {"pull"})
    api(admin, robot_path, method="DELETE")
    api(admin, robot_path, 404)
    # Previously issued grants may remain valid until expiry. A new exchange
    # using the deleted account must provide no access to the private image.
    run.session.cookies.clear()
    request(origin, token(origin, credentials, "apps/app"), "GET", path, 401)
    save(admin, dict(current, groups=[dict(group, role="developer")],
                     projects=[dict(app, quota_gib=3, allow_project_robots=False), tools]))
    check_group(2)
    api(admin, robots, 409, robot_spec("apps"))
    [current] = api(delegate, ORGS).json()["organizations"]
    save(admin, dict(current, groups=[]))
    check_group(None)
    print("PASS project robot opt-in, read-only grants, cleanup before release and group revocation")

    # A project with a stricter threshold keeps it. Check both explicit and
    # absent metadata keys again after release, including the separate tenant.
    original = [metadata(p) for p in (app, tools, other)]
    run.check(original[1].get("severity") == "medium", "missing stricter native policy")
    run.session.cookies.clear()
    grant = token(origin, reader, "apps/app")
    run.check(request(origin, grant, "GET", path).content == manifest, "initial reader pull failed")
    [current] = api(delegate, ORGS).json()["organizations"]
    policy = dict(auto_scan=True, auto_sbom_generation=True, require_cosign=True, block_severity="high")
    save(admin, dict(current, policy=policy))
    [current] = api(delegate, ORGS).json()["organizations"]
    run.check(current["policy"] == policy, "delegate did not see the inherited policy")
    save(delegate, dict(current, policy={}), 403)
    save(delegate, dict(current, policy=dict(policy, block_severity="critical")), 403)
    draft = dict(current, projects=[dict(app, quota_gib=2), dict(tools, quota_gib=2)])
    [current] = save(delegate, draft)["organizations"]
    run.check(quota(app["project_id"]) == quota(tools["project_id"]) == 2 * GIB,
              "inherited policy prevented delegated quota changes")
    for item, threshold in ((app, "high"), (tools, "medium")):
        inherited = dict(auto_scan="true", auto_sbom_generation="true", enable_content_trust_cosign="true",
                         prevent_vul="true", severity=threshold)
        run.check(inherited.items() <= metadata(item).items(), "effective project controls incorrect")
    run.check(metadata(other) == original[2], "policy changed an unrelated organization")
    summary = api(admin, REPORTS + "?organization=north").json()["summary"]
    run.check(summary["auto_scan"] == summary["prevent_vulnerable"] == 2,
              "inherited policies missing from the scoped report")
    run.session.cookies.clear()
    [violation] = request(origin, grant, "GET", path, 412).json()["errors"]
    run.check(violation["code"] == "PROJECTPOLICYVIOLATION" and "cosign" in violation["message"].lower(),
              "unsigned manifest was not denied by the inherited signature policy")
    print("PASS inherited controls, stricter native policy, scoped reporting and unsigned pull denial")

    # Harbor exempts non-scannable content. Register a capable scanner and
    # drop only the signature requirement so the second denial is independent.
    api(admin, "/api/v2.0/scanners", 201, dict(name="fixture", url=scanner_url))
    save(admin, dict(current, policy=dict(policy, require_cosign=False)))
    [current] = api(delegate, ORGS).json()["organizations"]
    run.session.cookies.clear()
    [violation] = request(origin, grant, "GET", path, 412).json()["errors"]
    run.check(violation["code"] == "PROJECTPOLICYVIOLATION" and "not been scanned" in violation["message"],
              "inherited vulnerability policy did not deny an unscanned OCI manifest")
    save(admin, dict(current, policy={}))
    run.check([metadata(p) for p in (app, tools, other)] == original, "policy reset lost original controls")
    run.session.cookies.clear()
    run.check(request(origin, grant, "GET", path).content == manifest, "policy reset did not restore pull")
    print("PASS inherited vulnerability policy denied unscanned image and reset restored pull")
    [current] = api(delegate, ORGS).json()["organizations"]
    # Reapply before deleting the organization to cover both release paths.
    save(admin, dict(current, policy=policy, projects=[dict(app, quota_gib=3), tools]))
    [current] = api(delegate, ORGS).json()["organizations"]
    api(admin, ORGS, body=dict(action="delete", organization=dict(name="north", revision=current["revision"])))
    run.check([metadata(p) for p in (app, tools, other)] == original, "release lost original controls")
    api(delegate, ORGS, 403)
    grants("apps", set())
    grants("tools", set())
    run.check(quota(app["project_id"]) == 3 * GIB, "releasing a project reset its Harbor quota")
    print("PASS organization removal revoked new grants and retained project quotas")

    # Reuse the local TLS frontend as a registry with a read-only source
    # robot. The reader has no direct grant on apps after north's deletion.
    source = api(admin, robots, 201, robot_spec("apps")).json()
    endpoint = create("registries", dict(name="source", type="docker-registry", url=origin, insecure=False,
                                         credential=dict(type="basic", access_key=source["name"],
                                                         access_secret=source["secret"])))
    filters = dict(public="false", proxy_cache_filter_pattern="apps/app", proxy_cache_filter_kind="doublestar")
    pid = create("projects", dict(project_name="cache", storage_limit=5 * GIB, registry_id=endpoint,
                                  metadata=filters))
    proxy = dict(project_id=pid, name="cache", quota_gib=1)
    proposed = dict(name="mirror", revision="0", budget_gib=2, projects=[proxy], members=members)
    save(admin, proposed, 409)
    save(admin, dict(proposed, projects=[dict(proxy, proxy_registry_id=endpoint + 1)]), 409)
    run.check(quota(pid) == 5 * GIB, "failed proxy enrollment changed the original quota")
    proxy = dict(proxy, proxy_registry_id=endpoint)
    save(admin, dict(proposed, projects=[proxy]))
    directory = api(delegate, ORGS).json()
    [mirror] = directory["organizations"]
    run.check(directory["proxy_supported"] and mirror["projects"][0]["proxy_registry_id"] == endpoint,
              "managed proxy source pin missing")
    api(admin, f"/api/v2.0/registries/{endpoint}", 409, dict(insecure=True), method="PUT")
    api(delegate, f"/api/v2.0/projects/{pid}/metadatas/proxy_cache_filter_pattern", 409,
        dict(proxy_cache_filter_pattern="**"), method="PUT")
    run.check(filters.items() <= metadata(proxy).items(), "blocked edit changed cache visibility or filter")
    api(admin, robots, 409, robot_spec("cache"))
    save(delegate, dict(mirror, projects=[dict(proxy, allow_project_robots=True)]), 403)
    save(delegate, dict(mirror, projects=[dict(proxy, quota_gib=3)]), 400)
    grants("cache", set())
    [mirror] = save(delegate, dict(mirror, projects=[dict(proxy, quota_gib=2)], members=approved))["organizations"]
    grants("cache", {"pull"})
    run.check(quota(pid) == 2 * GIB, "delegated proxy quota incorrect")
    print("PASS explicit proxy enrollment, endpoint protection, cache grants, quota and robot controls")

    repo = "cache/apps/app"
    cached = repo + "/manifests/latest"
    remote = repo + "/manifests/second"
    run.session.cookies.clear()
    second = push(origin, password, repo="apps/app", tag="second", payload=b"remote")
    grant = token(origin, reader, repo)
    request(origin, grant, "POST", repo + "/blobs/uploads/", 401, b"")
    run.check(request(origin, grant, "GET", cached).content == manifest, "incorrect proxy manifest")
    document = json.loads(manifest)
    for blob in [document["config"], *document["layers"]]:
        data = request(origin, grant, "GET", repo + "/blobs/" + blob["digest"]).content
        run.check(digest(data) == blob["digest"], "incorrect proxy blob")
    # Harbor polls for blobs every 20 seconds before publishing the
    # local tag. Require that tag and the expected digest.
    deadline = time.monotonic() + 60
    inventory = "/api/v2.0/projects/cache/repositories/apps%252Fapp/artifacts"
    while True:
        result = api(admin, "/api/v2.0/projects/cache").json()
        if result["repo_count"] > 0:
            artifacts = api(admin, inventory).json()
            if any(item["digest"] == digest(manifest) and
                   any(t["name"] == "latest" for t in item.get("tags") or []) for item in artifacts):
                break
        run.check(time.monotonic() < deadline, "proxy artifact did not enter local storage")
        time.sleep(0.5)
    run.check(0 < quota(pid, "used") <= 2 * GIB, "cached content not counted against project storage")
    print("PASS read-only private cache pull with manifest, blob and local artifact verification")

    for controls, reason in ((dict(require_cosign=True), "cosign"),
                             (dict(block_severity="high"), "not been scanned")):
        save(admin, dict(mirror, policy=controls))
        [mirror] = api(delegate, ORGS).json()["organizations"]
        run.session.cookies.clear()
        [violation] = request(origin, grant, "GET", cached, 412).json()["errors"]
        run.check(violation["code"] == "PROJECTPOLICYVIOLATION" and reason in violation["message"].lower(),
                  "proxy did not enforce the inherited protection")
        request(origin, grant, "HEAD", cached, 412)
        for method in ("GET", "HEAD"):
            request(origin, grant, method, remote, 404)
        request(origin, grant, "GET", repo + "/blobs/" + json.loads(second)["layers"][0]["digest"], 404)
        tags = request(origin, grant, "GET", repo + "/tags/list").json()["tags"]
        run.check(tags == ["latest"], "protected proxy exposed upstream tags")
    # A second, freshly started Core shares the database but exposes no
    # Organizations API. Durable controls must still route protected reads
    # through the local policy checks and reject changes to the registry.
    with disabled_replica() as (port, _):
        disabled = f"http://{run.IP}:{port}"
        run.session.cookies.clear()
        run.call(run.session, "GET", disabled + ORGS, 404, auth=admin)
        run.session.cookies.clear()
        request(disabled, grant, "GET", cached, 412)
        request(disabled, grant, "GET", remote, 404)
        run.call(run.session, "PUT", disabled + f"/api/v2.0/registries/{endpoint}", 409, auth=admin,
                 headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, json={"insecure": True})
    print("PASS private cache controls on a fresh Core replica with the organization API disabled")
    run.check(len(api(admin, inventory).json()) == 1, "blocked request populated the proxy cache")
    save(admin, dict(mirror, policy={}))
    [mirror] = api(delegate, ORGS).json()["organizations"]
    run.session.cookies.clear()
    run.check(request(origin, grant, "GET", remote).content == second, "policy removal failed to restore proxying")
    api(admin, ORGS, body=dict(action="delete", organization=dict(name="mirror", revision=mirror["revision"])))
    grants("cache", set())
    run.check(filters.items() <= metadata(proxy).items(), "proxy release changed original metadata")
    print("PASS inherited signature and scan enforcement on cached and remote-only tags, reset and revocation")


def main():
    args = run.arguments()
    with run.fixture() as (work, env, ca, key), scheduler() as jobservice, scanner_metadata() as scanner:
        settings = {}

        def disabled_replica():
            return replica("disabled", work, args, dict(settings, HARBOR_ORGANIZATIONS="false"))

        with registry(work, args, env, ca, key, core_started=settings.update, POSTGRESQL_MAX_OPEN_CONNS="8",
                      HARBOR_FEATURE_MANAGEMENT="true", HARBOR_ORGANIZATIONS="true",
                      HARBOR_SECURITY_REPORTS="true", QUOTA_UPDATE_PROVIDER="db", JOBSERVICE_URL=jobservice,
                      PERMITTED_REGISTRY_TYPES_FOR_PROXY_CACHE="docker-registry") as harbor:
            exercise(*harbor, scanner, disabled_replica)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Tenancy check failed. {exc}")
    except Exception as exc:
        # Never surface secrets, database output or Harbor responses in CI.
        sys.exit(f"Tenancy check failed ({type(exc).__name__}). Check disposable services.")
