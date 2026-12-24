"""Delegated robot bindings, offline verification and inherited issuer claims."""
import json
import time

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from fixture import request, run


# Core reads mounted policy before the database is populated. A fresh 2.16
# installation creates library and the test creates private and its reader.
# Check both assigned IDs before attempting to enable the delegated mapping.
PROJECT = 2
ROBOT = 2
NAME = "robot$private+federated-tester"
USERNAME = "wi-offline"
ENDPOINT = f"cp/v1/project-identity?project_id={PROJECT}"
ITEM = "v2.0/projects/private/repositories/app"


def mount(url):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    # The online issuer uses this same key ID with a different key. It does
    # not serve this issuer or its keys, even during initial configuration.
    public.update(use="sig", kid="test", alg="RS256")
    binding = dict(username=USERNAME, robot_id=ROBOT, robot_name=NAME, level="project",
                   delegate_project_id=PROJECT, disabled=True, api_access=True, federated_only=True,
                   issuer=url + "/offline", audience="urn:harbor-offline", jwks_keys={"keys": [public]},
                   issuer_claims={"/repo/owner": "acme"}, claim_paths=True,
                   subject="trial", claims={"groups": "builder"})
    return binding, key


def reserve(api):
    project = api("GET", "v2.0/projects/private").json()
    run.check(project["project_id"] == PROJECT, "unexpected ID for the private project")
    permission = dict(kind="project", namespace="private",
                      access=[dict(resource="repository", action=a) for a in ("read", "pull")])
    body = dict(name="federated-tester", level="project", duration=1, permissions=[permission])
    created = api("POST", "v2.0/robots", 201, body).json()
    run.check(created["id"] == ROBOT and created["name"] == NAME and not created.get("secret"),
              "expected a fresh, secretless delegated robot")


def member(api, username, role):
    auth = username, run.random_value()[:16] + "Ab1!"
    body = dict(username=username, email=username + "@example.test", realname="Test user", password=auth[1])
    user = api("POST", "v2.0/users", 201, body)
    uid = int(user.headers["Location"].rsplit("/", 1)[1])
    members = f"v2.0/projects/{PROJECT}/members"
    created = api("POST", members, 201, dict(role_id=role, member_user=dict(username=username, user_id=uid)))
    return auth, members + "/" + created.headers["Location"].rsplit("/", 1)[1]


def exercise(api, origin, offline, online):
    owner, member_path = member(api, "wiowner", 1)
    guest, _ = member(api, "wireader", 3)
    api("GET", "cp/v1/identity", 403, auth=owner)
    api("GET", "cp/v1/features", 403, auth=owner)
    api("GET", ENDPOINT, 403, auth=guest)
    second = api("GET", "v2.0/projects/second").json()["project_id"]
    api("GET", f"cp/v1/project-identity?project_id={second}", 403, auth=owner)
    settings = api("GET", ENDPOINT, auth=owner).json()
    [binding] = settings["bindings"]
    run.check(settings["writable"] and settings["project_id"] == PROJECT and
              binding["username"] == USERNAME and binding["robot_id"] == ROBOT and
              binding["issuer_claims"] == {"/repo/owner": "acme"} and binding["disabled"] and
              binding["claim_paths"] and binding["api_access"] and "jwks_keys" not in binding,
              "unexpected project administrator view of issuer trust or robot bindings")

    def issue(key=offline, **overrides):
        now = int(time.time())
        claims = dict(iat=now - 1, exp=now + 120, iss=binding["issuer"], aud=binding["audience"],
                      sub="release", groups=["viewer", "builder"], repo={"owner": "acme", "ref": "stable"})
        return jwt.encode({**claims, **overrides}, key, algorithm="RS256", headers={"kid": "test"})

    def exchange(raw, expected=200):
        run.session.cookies.clear()
        return run.call(run.session, "GET", origin + "/service/token", expected, auth=(USERNAME, raw),
                        params={"service": "harbor-registry", "scope": "repository:private/app:pull,push"})

    good = issue()
    draft = dict(revision=settings["revision"], username=USERNAME, subject="release", disabled=False,
                 claims={"groups": "builder", "/repo/ref": "stable"})
    api("GET", ITEM, 401, auth=issue(sub="trial"))
    api("POST", ENDPOINT, 403, draft, auth=guest)
    api("POST", ENDPOINT, 403, dict(draft, username="wi-reader"), auth=owner)
    for field in ({"issuer_claims": {}}, {"robot_id": ROBOT + 1}, {"api_access": False}):
        api("POST", ENDPOINT, 400, {**draft, **field}, auth=owner)
    api("GET", ITEM, 401, auth=good)
    revision = api("POST", ENDPOINT, body=draft, auth=owner).json()["revision"]
    api("POST", ENDPOINT, 409, dict(draft, disabled=True), auth=owner)
    record = api("GET", "cp/v1/features").json()["history"][0]
    run.check(record["revision"] == revision and record["actor"] == owner[0] and
              record["target"] == f"project/{PROJECT}/robot/{ROBOT}/{USERNAME}",
              "delegated change journal did not identify the actor and robot")
    api("GET", ITEM, auth=good)
    api("GET", ITEM, auth=(USERNAME, good))
    api("GET", "v2.0/projects/second/repositories", 403, auth=good)
    grant = exchange(good).json()["token"]
    request(origin, grant, "GET", "private/app/manifests/latest")
    request(origin, grant, "POST", "private/app/blobs/uploads/", 401, b"")
    for invalid in (issue(online), issue(sub="trial"), issue(groups=["viewer"]),
                    issue(repo={"owner": "acme", "ref": "other"}),
                    issue(repo={"owner": "other", "ref": "stable"})):
        api("GET", ITEM, 401, auth=invalid)
        exchange(invalid, 401)
    print("PASS delegated claim update, journal, project boundaries, offline keys and inherited claims")

    # Harbor's native robot state must apply on top of the signed claims.
    path = f"v2.0/robots/{ROBOT}"
    live = api("GET", path).json()
    api("PUT", path, body=dict(live, disable=True))
    api("GET", ITEM, 401, auth=good)
    exchange(good, 401)
    run.check(api("GET", ENDPOINT, auth=owner).json()["bindings"] == [],
              "disabled robot remained eligible for delegated changes")
    api("POST", ENDPOINT, 403, dict(draft, revision=revision), auth=owner)
    api("PUT", path, body=live)
    api("GET", ITEM, auth=good)
    print("PASS native robot disable and re-enable across REST, registry and project administration")

    # Allow removal of robot-specific restrictions without weakening the
    # deployment's issuer policy. Reuse the JWTs to check live revocation.
    draft.update(revision=revision, claims={})
    revision = api("POST", ENDPOINT, body=draft, auth=owner).json()["revision"]
    api("GET", ITEM, auth=issue(groups=[]))
    api("GET", ITEM, 401, auth=issue(repo={"owner": "other"}))
    draft.update(revision=revision, disabled=True)
    api("POST", ENDPOINT, body=draft, auth=owner)
    api("GET", ITEM, 401, auth=good)
    exchange(good, 401)
    api("PATCH", path, 403, {})
    saved = api("GET", ENDPOINT, auth=owner).json()
    run.check(saved["bindings"][0]["disabled"], "delegated binding remained enabled")
    api("PUT", member_path, body={"role_id": 3})
    api("GET", ENDPOINT, 403, auth=owner)
    api("POST", ENDPOINT, 403, dict(draft, revision=saved["revision"], disabled=False), auth=owner)
    api("GET", ITEM, 401, auth=good)
    print("PASS delegated restriction removal, password lock, pause and project administrator demotion")
