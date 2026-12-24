"""Exercise federated system and project robots using a disposable local issuer."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import ssl
import threading
import time

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import requests

import delegated_robot
from fixture import request, run, token


@contextmanager
def issuer(work, cert, key):
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing.public_key()))
    jwk.update(use="sig", kid="test", alg="RS256")
    document = json.dumps({"keys": [jwk]}).encode()
    offline_contact = threading.Event()

    class Keys(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/keys":
                response = document
            elif self.path == "/.well-known/openid-configuration":
                response = json.dumps({"issuer": url, "jwks_uri": url + "/keys"}).encode()
            else:
                if self.path.startswith("/offline"):
                    offline_contact.set()
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    with HTTPServer((run.IP, 0), Keys) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        url = f"https://{run.IP}:{server.server_port}"
        # Establish trust before the disposable Harbor database has any robots.
        shared = dict(issuer=url, ca_bundle=cert.read_text(), subject="anchor",
                      api_access=True, federated_only=True, disabled=True)
        anchor = dict(shared, username="wi-anchor", audience="urn:harbor-test",
                      discovery_url=url + "/.well-known/openid-configuration",
                      robot_id=999998, robot_name="robot$private+anchor")
        direct = dict(shared, username="wi-direct", audience="urn:harbor-direct",
                      jwks_url=url + "/keys", robot_id=999997, robot_name="robot$private+direct")
        delegated, offline = delegated_robot.mount(url)
        policy = dict(allow_system_robots=True, secretless_system_prefix="federated-",
                      secretless_prefix="federated-", bindings=[anchor, direct, delegated])
        path = run.local_file(work / "workload.json", json.dumps(policy))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield path, (signing, offline)
        finally:
            server.shutdown()
            thread.join()
        run.check(not offline_contact.is_set(), "unexpected HTTP request to the offline issuer")


def check_session_isolation(origin, admin, valid, invalid):
    # Browser cookies must never supply extra rights for explicit workload credentials.
    with requests.Session() as browser:
        browser.trust_env = False
        browser.verify = run.session.verify
        run.call(browser, "POST", origin + "/c/login", data={"principal": "admin", "password": admin},
                 headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})
        endpoint = origin + "/api/v2.0/configurations"
        run.call(browser, "GET", endpoint)
        run.call(browser, "GET", endpoint, 403, headers={"Authorization": "Bearer " + valid})
        run.call(browser, "GET", endpoint, 401, headers={"Authorization": "Bearer " + invalid})
        run.call(browser, "GET", endpoint, 401, auth=("wi-builder", invalid))
        for path in ("/api/cp/v1/features", "/service/token?service=harbor-registry"):
            run.call(browser, "GET", origin + path, 401, headers={"Authorization": "Bearer " + valid})
        run.call(browser, "GET", endpoint)


def check_permissions(api, item, credentials, read_basic):
    raw, read_jwt = credentials[1], read_basic[1]
    for auth in (credentials, raw, read_jwt, read_basic):
        run.check(api("GET", item, auth=auth).json()["name"] == "private/app",
                  "workload read the wrong repository")
        api("GET", "v2.0/configurations", 403, auth=auth)
    api("GET", "v2.0/auditlog-exts/events", auth=raw)
    api("GET", "v2.0/auditlog-exts/events", 403, auth=read_jwt)
    api("GET", "v2.0/projects/unassigned/repositories", 403, auth=raw)
    api("GET", "v2.0/projects/second/repositories", auth=credentials)
    api("PUT", item, body={"description": "published by workload"}, auth=raw)
    api("PUT", item, 403, {"description": "unauthorized"}, auth=read_basic)
    run.check(api("GET", item, auth=read_jwt).json()["description"] == "published by workload",
              "repository write did not respect robot permissions")


def exercise(origin, admin, public, keys):
    signing, offline = keys

    def api(method, path, expected=200, body=None, *, auth=("admin", admin)):
        # Never carry an administrator session over to a workload request.
        run.session.cookies.clear()
        headers = {"Origin": origin, "Sec-Fetch-Site": "same-origin"}
        if isinstance(auth, str):
            headers["Authorization"] = "Bearer " + auth
            auth = None
        return run.call(run.session, method, origin + "/api/" + path, expected,
                        auth=auth, json=body, headers=headers)

    delegated_robot.reserve(api)
    for username in ("wi-anchor", "wi-direct", delegated_robot.USERNAME):
        result = api("POST", "cp/v1/identity", body={"username": username}).json()
        run.check(result["usable_keys"] == 1, "unexpected verification key count")
    print("PASS local OIDC discovery, direct JWKS and offline key probes")
    for project in ("second", "unassigned"):
        api("POST", "v2.0/projects", 201, {"project_name": project, "metadata": {"public": "false"}})
    role = dict(name="federated-builder", level="system", duration=1, permissions=[
        dict(kind="project", namespace="private",
             access=[dict(resource="repository", action=a) for a in ("pull", "push", "read", "update")]),
        dict(kind="project", namespace="second",
             access=[dict(resource="repository", action=a) for a in ("pull", "list")]),
        dict(kind="system", namespace="/", access=[dict(resource="audit-log", action="list")]),
    ])
    robot = api("POST", "v2.0/robots", 201, role).json()
    run.check(not robot.get("secret"), "system robot received a static secret")
    path = f"v2.0/robots/{robot['id']}"
    api("PATCH", path, 403, {})
    existing = api("POST", "v2.0/robots", 201, dict(role, name="existing-builder")).json()
    native = (existing["name"], existing["secret"])
    run.session.cookies.clear()
    request(origin, token(origin, native, "private/app"), "GET", "private/app/manifests/latest")
    policy = api("GET", "cp/v1/identity").json()["config"]
    anchor = policy["bindings"][0]
    binding = dict(anchor, username="wi-builder", level="system", subject="ci", api_access=False,
                   claims={"pipeline": "verified"}, robot_id=robot["id"], robot_name=robot["name"],
                   disabled=False)
    # Disabled bindings must block previously valid passwords too.
    locked = dict(binding, username="wi-existing", disabled=True,
                  robot_id=existing["id"], robot_name=existing["name"])
    # An incorrect non-robot name cannot lock the administrator out of Basic login.
    typo = dict(locked, username="wi-typo", robot_id=999999, robot_name="admin")

    def edit(**change):
        revision = api("GET", "cp/v1/features").json()["revision"]
        api("POST", "cp/v1/features", body=dict(revision=revision, **change))

    policy["bindings"].extend([binding, locked, typo])
    edit(action="bindings", bindings=policy)
    api("PATCH", path, 403, {})

    api("PATCH", f"v2.0/robots/{existing['id']}", 403, {})
    now = int(time.time())

    def issue(**overrides):
        claims = dict(iat=now - 1, exp=now + 150, iss=binding["issuer"], aud=binding["audience"],
                      sub=binding["subject"], pipeline="verified")
        return jwt.encode({**claims, **overrides}, signing, algorithm="RS256", headers={"kid": "test"})

    raw = issue()
    credentials = (binding["username"], raw)

    def exchange(project, actions, allowed, auth=credentials, status=200):
        run.session.cookies.clear()
        result = run.call(run.session, "GET", origin + "/service/token", status, auth=auth,
                          params={"service": "harbor-registry", "scope": f"repository:{project}/app:{actions}"})
        if status != 200:
            return
        grant = result.json()["token"]
        claims = jwt.decode(grant, public, algorithms=["RS256"], audience="harbor-registry")
        run.check(claims["sub"] == robot["name"] and claims["exp"] <= now + 150,
                  "unexpected system robot identity or token lifetime")
        access = claims["access"]
        run.check(len(access) == 1 and access[0]["type"] == "repository" and
                  access[0]["name"] == project + "/app" and sorted(access[0]["actions"]) == allowed,
                  "unexpected federated system robot scope")
        return grant

    exchange("private", "pull", [], (robot["name"], "invalid"), 401)
    exchange("private", "pull", [], native, 401)
    exchange("private", "pull", [], (locked["username"], raw), 401)
    item = "v2.0/projects/private/repositories/app"
    api("GET", item, 401, auth=credentials)
    api("GET", item, 401, auth=raw)
    run.session.cookies.clear()
    login = run.call(run.session, "GET", origin + "/service/token", auth=credentials,
                     params={"service": "harbor-registry"}).json()["token"]
    login_claims = jwt.decode(login, public, algorithms=["RS256"], audience="harbor-registry")
    run.check(login_claims["sub"] == robot["name"] and not login_claims.get("access"),
              "unexpected grants on unscoped login")
    reader = exchange("private", "pull", ["pull"])
    request(origin, reader, "GET", "private/app/manifests/latest")
    request(origin, reader, "POST", "private/app/blobs/uploads/", 401, b"")
    writer = exchange("private", "pull,push,delete", ["pull", "push"])
    request(origin, writer, "POST", "private/app/blobs/uploads/", 202, b"")
    exchange("second", "pull,push", ["pull"])
    exchange("unassigned", "pull,push", [])
    exchange("private", "scanner-pull", [])
    print("PASS federated system robot login, password blocks, expiry and repository scopes")

    # Reuse these same JWTs throughout the changes below. Authorization must
    # follow the current binding and native robot grants on every request.
    inspector = api("POST", "v2.0/robots", 201, dict(
        name="federated-reader", level="project", duration=1, permissions=[
            dict(kind="project", namespace="private", access=[dict(resource="repository", action="read")]),
        ])).json()
    run.check(not inspector.get("secret"), "project robot received a static secret")
    inspection = dict(binding, username="wi-reader", level="project", subject="inspector", api_access=True,
                      robot_id=inspector["id"], robot_name=inspector["name"])
    binding["api_access"] = True
    policy["bindings"].append(inspection)
    edit(action="bindings", bindings=policy)
    read_jwt = issue(sub=inspection["subject"])
    read_basic = (inspection["username"], read_jwt)
    check_permissions(api, item, credentials, read_basic)

    for invalid in (issue(pipeline="other"), issue(sub="unmapped"), issue(aud="urn:wrong"),
                    issue(iat=now - 40, exp=now - 10)):
        api("GET", item, 401, auth=invalid)
        api("GET", item, 401, auth=(binding["username"], invalid))
    api("GET", item, 401, auth=(binding["username"], read_jwt))
    check_session_isolation(origin, admin, raw, issue(pipeline="other"))
    print("PASS REST Basic and Bearer grants, cross-project denial, claims, expiry and session isolation")

    edit(action="toggle", key="exchange", enabled=False)
    api("GET", item, 401, auth=credentials)
    api("GET", item, 401, auth=read_jwt)
    exchange("private", "pull", [], status=401)
    edit(action="toggle", key="exchange", enabled=True)
    api("GET", item, auth=read_jwt)
    exchange("private", "pull", ["pull"])
    inspection["disabled"] = True
    edit(action="bindings", bindings=policy)
    api("GET", item, 401, auth=read_jwt)
    api("GET", item, 401, auth=read_basic)
    print("PASS live pause, resume and individual REST binding revocation")

    live = api("GET", path).json()
    live["permissions"] = role["permissions"][1:]
    api("PUT", path, body=live)
    exchange("private", "pull", [])
    api("GET", item, 403, auth=raw)
    api("GET", "v2.0/projects/second/repositories", auth=credentials)
    live["disable"] = True
    api("PUT", path, body=live)
    exchange("second", "pull", [], status=401)
    api("GET", "v2.0/projects/second/repositories", 401, auth=raw)
    api("DELETE", path)
    exchange("second", "pull", [], status=401)
    api("GET", "v2.0/projects/second/repositories", 401, auth=credentials)
    print("PASS permission changes, disabled and deleted system robots enforced on next REST call and exchange")

    delegated_robot.exercise(api, origin, offline, signing)
