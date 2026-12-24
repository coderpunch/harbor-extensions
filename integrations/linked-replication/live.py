# SPDX-License-Identifier: Apache-2.0
"""Exercise the replication CLI against a disposable, loopback-only Harbor Core."""
import base64
import json
from pathlib import Path
import subprocess
import sys

import jwt

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "regression/registry"))
from fixture import digest, push, registry, request, run, token  # noqa: E402

REPO = "team/app"


def exercise(work, env, ca, links, origin, password, public):
    admin = ("admin", password)

    def create(path, body):
        run.session.cookies.clear()
        return run.call(run.session, "POST", origin + "/api/v2.0/" + path, 201, auth=admin,
                        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, json=body)

    def credentials(name, login):
        return run.local_file(work / name, json.dumps(dict(username=login[0], password=login[1])))

    def member(name, projects, role):
        login = (name, run.random_value() + "Ab1!")
        user = create("users", dict(username=name, password=login[1], realname="Test member",
                                    email=name + "@example.test"))
        uid = int(user.headers["Location"].rsplit("/", 1)[1])
        for project in projects:
            create(f"projects/{project}/members", dict(role_id=role, member_user=dict(user_id=uid, username=name)))
        return login

    ids = {}
    sources = ("delivery", "approved")
    destinations = ("mirror", "primary", "review", "conflict", "direct")
    for name in (*sources, *destinations):
        response = create("projects", dict(project_name=name, metadata={"public": "false"}))
        ids[name] = int(response.headers["Location"].rsplit("/", 1)[1])
    # Only setup and independent inspection use admin. The CLI gets a Guest
    # on source projects and a separate Developer on destination projects.
    reader = member("reader", sources, 3)
    restricted = member("restricted", ("delivery",), 3)
    writer = member("writer", destinations, 2)
    for login, project, expected in ((restricted, "delivery", {"pull"}), (restricted, "approved", set()),
                                     (reader, "mirror", set()), (writer, "delivery", set())):
        run.session.cookies.clear()
        run.entitlement(origin, public, login, project, expected)
    run.session.cookies.clear()

    own = push(origin, password, "delivery/" + REPO, payload=b"delivery")
    hidden = push(origin, password, "approved/" + REPO, payload=b"lower-priority")
    beta = push(origin, password, "approved/" + REPO, "beta", b"linked-only")
    blocker = push(origin, password, "conflict/" + REPO, payload=b"pre-existing")

    # Pull-only through Core must return the same winners as the flatten plan.
    source_repo = "delivery/" + REPO
    result = run.call(run.session, "GET", origin + "/service/token", auth=reader, params={
        "service": "harbor-registry", "scope": f"repository:{source_repo}:pull"})
    grant = result.json()["token"]
    claims = jwt.decode(grant, public, algorithms=["RS256"], audience="harbor-registry")
    run.check(claims["cp_links"][source_repo] == [ids["delivery"], ids["approved"]],
              "wrong signed link ordering")
    for ref, image in (("latest", own), ("beta", beta)):
        observed = request(origin, grant, "GET", source_repo + "/manifests/" + ref)
        run.check(observed.content == image, "unexpected linked pull result")
    print("PASS real signed grants and ranked Harbor pulls")

    def check_target(project, tag, image=None, repository=REPO):
        # Use a non-linked token and check every blob independently of the CLI.
        repo = project + "/" + repository
        access = token(origin, admin, repo)
        response = request(origin, access, "GET", repo + "/manifests/" + tag, 404 if image is None else 200)
        if image is not None:
            run.check(response.content == image, "target manifest changed")
            doc = json.loads(image)
            for blob in [doc["config"], *doc["layers"]]:
                data = request(origin, access, "GET", repo + "/blobs/" + blob["digest"]).content
                run.check(digest(data) == blob["digest"] and len(data) == blob["size"], "invalid replica")

    auth = credentials("source.json", reader)
    denied = credentials("restricted.json", restricted)
    destination = credentials("target.json", writer)
    merged = ["--mode", "flattened", "--destination", "mirror"]
    flat = [*merged, "--tag", "latest", "--tag", "beta"]
    linked = ["--mode", "linked", "--map", "delivery=primary", "--map", "approved=review", "--tag", "latest"]

    sensitive = []
    for user, secret in (admin, reader, restricted, writer):
        sensitive.extend([secret.encode(), base64.b64encode(f"{user}:{secret}".encode())])

    def invoke(options, approve=None, login=auth, refuse=()):
        command = [sys.executable, "-I", "-B", HERE / "replicate.py",
                   "--source", origin, "--target", origin, "--project", "delivery",
                   "--source-auth", login, "--target-auth", destination,
                   "--source-ca", ca, "--target-ca", ca, *options]
        if options[options.index("--mode") + 1] != "local":
            command.extend(["--links", links])
        if "--all-repositories" not in options:
            command.extend(["--repository", REPO])
        if approve:
            command.extend(["--apply", approve])
        process = subprocess.run(command, cwd=work, env=env, capture_output=True, timeout=90)
        run.check(all(secret not in process.stdout + process.stderr for secret in sensitive),
                  "CLI printed a credential")
        if refuse:
            run.check(process.returncode == 1 and not process.stdout and
                      any(reason in process.stderr for reason in refuse), "missing expected safety refusal")
            return
        run.check(process.returncode == 0, "replication CLI failed during " + ("apply" if approve else "plan"))
        report = json.loads(process.stdout)
        run.check(report["dry_run"] is (approve is None), "wrong execution mode")
        return report

    def plan(options, expected):
        result = invoke(options)
        copies = result["plan"]["copies"]
        actual = {(row["source"], row["target"], row["repository"], row["tag"], row["digest"],
                   row["action"]) for row in copies}
        run.check(len(copies) == len(expected) and actual == expected, "incorrect copy plan")
        shadowed = [dict(source="approved", repository=REPO, tag="latest", digest=digest(hidden))]
        collision = "flattened" in options and ("latest" in options or "--all-tags" in options)
        run.check(result["plan"]["shadowed"] == (shadowed if collision else []),
                  "incorrect collision report")
        run.check(bool(result["approval"]), "approval missing")
        return result["approval"]

    def flattened(latest, other):
        return {("delivery", "mirror", REPO, "latest", digest(own), latest),
                ("approved", "mirror", REPO, "beta", digest(beta), other)}

    initial = plan(flat, flattened("copy", "copy"))
    invoke(flat, login=denied, refuse=(b"HTTP 403", b"HTTP 404", b"Linked grants differ"))
    invoke(["--mode", "flattened", "--destination", "conflict", "--tag", "latest"],
           refuse=(b"Conflicting destination tag",))
    check_target("conflict", "latest", blocker)
    check_target("mirror", "latest")
    check_target("mirror", "beta")
    print("PASS dry run, denied linked project and refusal to overwrite a different tag")

    # The target changes between plan and apply. The old approval cannot be reused.
    push(origin, password, "mirror/" + REPO, payload=b"delivery")
    invoke(flat, initial, refuse=(b"Approval mismatch",))
    check_target("mirror", "latest", own)
    check_target("mirror", "beta")
    invoke(flat, plan(flat, flattened("verify", "copy")))
    check_target("mirror", "latest", own)
    check_target("mirror", "beta", beta)
    expected = flattened("verify", "verify")
    plan(flat, expected)
    print("PASS stale approval rejected, flattened priority and idempotent readback")

    separate = {("delivery", "primary", REPO, "latest", digest(own), "copy"),
                ("approved", "review", REPO, "latest", digest(hidden), "copy")}
    invoke(linked, plan(linked, separate))
    check_target("primary", "latest", own)
    check_target("review", "latest", hidden)
    print("PASS linked copy kept both colliding tags in separate private projects")

    local = ["--mode", "local", "--destination", "direct"]
    invoke([*local, "--tag", "beta"], refuse=(b"No readable source",))
    visible = [*local, "--tag", "latest"]
    invoke(visible, plan(visible, {("delivery", "direct", REPO, "latest", digest(own), "copy")}))
    check_target("direct", "latest", own)
    check_target("direct", "beta")
    print("PASS local mode excluded the linked-only tag")

    extra = push(origin, password, "approved/team/tool", "release", b"extra")
    plan([*merged, "--all-tags"], expected)
    all_content = [*merged, "--all-tags", "--all-repositories"]
    inventory = expected | {("approved", "mirror", "team/tool", "release", digest(extra), "copy")}
    invoke(all_content, plan(all_content, inventory))
    check_target("mirror", "release", extra, "team/tool")
    print("PASS all tags and full inventory including a repository present only downstream")

    # A downstream OCI index must bring its child by digest without creating
    # a tag for the child or assuming the destination has its layers.
    index_type = "application/vnd.oci.image.index.v1+json"
    descriptor = dict(mediaType=json.loads(beta)["mediaType"], size=len(beta), digest=digest(beta),
                      platform=dict(os="linux", architecture="amd64"))
    index = json.dumps(dict(schemaVersion=2, mediaType=index_type, manifests=[descriptor])).encode()
    repo = "approved/" + REPO
    request(origin, token(origin, admin, repo), "PUT", repo + "/manifests/bundle", 201, index, index_type)
    select = ["--mode", "flattened", "--destination", "direct", "--tag", "bundle"]
    invoke(select, plan(select, {("approved", "direct", REPO, "bundle", digest(index), "copy")}))
    check_target("direct", digest(beta), beta)
    check_target("direct", "beta")
    target = "direct/" + REPO
    access = token(origin, admin, target)
    checked = run.call(run.session, "GET", origin + "/v2/" + target + "/manifests/bundle",
                       headers={"Authorization": "Bearer " + access, "Accept": index_type})
    run.check(checked.content == index, "OCI index changed in transit")
    print("PASS linked OCI index and untagged child with verified blobs")


def main():
    args = run.arguments()
    with run.fixture() as (work, env, ca, key):
        links = run.local_file(work / "links.json", json.dumps({"projects": {"delivery": ["approved"]}}))
        with registry(work, args, env, ca, key, HARBOR_LINKED_PROJECTS_CONFIG=str(links)) as site:
            exercise(work, env, ca, links, *site)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Linked replication check failed. {exc}")
    except Exception as exc:
        sys.exit(f"Linked replication check failed ({type(exc).__name__}). Check local prerequisites.")
