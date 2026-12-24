"""Verify delegated project access, storage allocations and reports on disposable Harbor."""
import csv
import io
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "registry"))
from fixture import digest, push, registry, run  # noqa: E402

ORGS = "/api/cp/v1/organizations"
REPORTS = "/api/cp/v1/reports"
GIB = 1 << 30


def exercise(origin, password, public):
    admin = ("admin", password)
    delegate = ("delegate", run.random_value() + "1Ab!")
    reader = ("reader", run.random_value() + "1Ab!")

    def api(auth, path, expected=200, body=None):
        # Never reuse an administrator's session between simulated users.
        run.session.cookies.clear()
        return run.call(run.session, "GET" if body is None else "POST", origin + path, expected,
                        auth=auth, headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, json=body)

    def create(resource, body):
        result = api(admin, "/api/v2.0/" + resource, 201, body)
        return int(result.headers["Location"].rsplit("/", 1)[1])

    def member(auth, role):
        name, secret = auth
        uid = create("users", dict(username=name, email=name + "@example.test", realname="Test " + name,
                                   password=secret))
        return dict(username=name, user_id=uid, role=role)

    def project(name):
        pid = create("projects", dict(project_name=name, storage_limit=5 * GIB, metadata={"public": "false"}))
        return dict(name=name, project_id=pid, quota_gib=1)

    def quota(project_id):
        [row] = api(admin, f"/api/v2.0/quotas?reference=project&reference_id={project_id}").json()
        return row["hard"]["storage"]

    def save(auth, org, expected=200):
        return api(auth, ORGS, expected, dict(action="save", organization=org)).json()

    def grants(project_name, actions):
        run.session.cookies.clear()
        run.entitlement(origin, public, reader, project_name, actions)

    app, tools, other = (project(name) for name in ("apps", "tools", "other"))
    members = [member(delegate, "admin"), member(reader, "none")]
    save(admin, dict(name="north", revision="0", budget_gib=4, projects=[app, tools], members=members))
    save(admin, dict(name="south", revision="0", budget_gib=2, projects=[other], members=[]))
    scope = api(delegate, ORGS).json()
    run.check(scope["writable"] and not scope["system_admin"] and len(scope["organizations"]) == 1,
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

    [current] = api(delegate, ORGS).json()["organizations"]
    api(admin, ORGS, body=dict(action="delete", organization=dict(name="north", revision=current["revision"])))
    api(delegate, ORGS, 403)
    grants("apps", set())
    grants("tools", set())
    run.check(quota(app["project_id"]) == 3 * GIB, "releasing a project reset its Harbor quota")
    print("PASS organization removal revoked new grants and retained project quotas")


def main():
    args = run.arguments()
    with run.fixture() as (work, env, ca, key):
        with registry(work, args, env, ca, key, HARBOR_FEATURE_MANAGEMENT="true", HARBOR_ORGANIZATIONS="true",
                      HARBOR_SECURITY_REPORTS="true", QUOTA_UPDATE_PROVIDER="db") as harbor:
            exercise(*harbor)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Tenancy check failed. {exc}")
    except Exception as exc:
        # Never surface secrets, database output or Harbor responses in CI.
        sys.exit(f"Tenancy check failed ({type(exc).__name__}). Check disposable services.")
