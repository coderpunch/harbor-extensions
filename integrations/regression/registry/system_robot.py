"""Exercise a federated system robot using a disposable local issuer."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import ssl
import threading
import time

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from fixture import request, run, token


@contextmanager
def issuer(work, cert, key):
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing.public_key()))
    jwk.update(use="sig", kid="test", alg="RS256")
    document = json.dumps({"keys": [jwk]}).encode()

    class Keys(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != "/keys":
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(document)))
            self.end_headers()
            self.wfile.write(document)

    with HTTPServer((run.IP, 0), Keys) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        url = f"https://{run.IP}:{server.server_port}"
        # Establish trust before the disposable Harbor database has any robots.
        anchor = dict(username="wi-anchor", issuer=url, jwks_url=url + "/keys",
                      ca_bundle=cert.read_text(), audience="urn:harbor-test", subject="ci",
                      robot_id=1, robot_name="robot$private+anchor", disabled=True)
        policy = dict(allow_system_robots=True, secretless_system_prefix="federated-", bindings=[anchor])
        path = run.local_file(work / "workload.json", json.dumps(policy))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield path, signing
        finally:
            server.shutdown()
            thread.join()


def exercise(origin, admin, public, signing):
    def api(method, path, expected=200, body=None):
        run.session.cookies.clear()
        return run.call(run.session, method, origin + "/api/" + path, expected,
                        auth=("admin", admin), json=body,
                        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})

    for project in ("second", "unassigned"):
        api("POST", "v2.0/projects", 201, {"project_name": project, "metadata": {"public": "false"}})
    role = dict(name="federated-builder", level="system", duration=1, permissions=[
        dict(kind="project", namespace="private",
             access=[dict(resource="repository", action=a) for a in ("pull", "push")]),
        dict(kind="project", namespace="second", access=[dict(resource="repository", action="pull")]),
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
    binding = dict(policy["bindings"][0], username="wi-builder", level="system", federated_only=True,
                   robot_id=robot["id"], robot_name=robot["name"], disabled=False)
    # Disabled bindings must block previously valid passwords too.
    locked = dict(binding, username="wi-existing", disabled=True,
                  robot_id=existing["id"], robot_name=existing["name"])
    # An incorrect non-robot name cannot lock the administrator out of Basic login.
    typo = dict(locked, username="wi-typo", robot_id=999999, robot_name="admin")
    policy["bindings"] = [binding, locked, typo]
    revision = api("GET", "cp/v1/features").json()["revision"]
    api("POST", "cp/v1/features", body=dict(action="bindings", revision=revision, bindings=policy))
    api("PATCH", path, 403, {})

    api("PATCH", f"v2.0/robots/{existing['id']}", 403, {})
    now = int(time.time())
    raw = jwt.encode(dict(iat=now - 1, exp=now + 150, iss=binding["issuer"], aud=binding["audience"],
                          sub=binding["subject"]), signing, algorithm="RS256", headers={"kid": "test"})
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
    run.session.cookies.clear()
    run.call(run.session, "GET", origin + "/api/v2.0/projects", 401, auth=credentials)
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

    live = api("GET", path).json()
    live["permissions"] = role["permissions"][1:]
    api("PUT", path, body=live)
    exchange("private", "pull", [])
    live["disable"] = True
    api("PUT", path, body=live)
    exchange("second", "pull", [], status=401)
    api("DELETE", path)
    exchange("second", "pull", [], status=401)
    print("PASS permission changes, disabled and deleted system robots enforced on next exchange")
