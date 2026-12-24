"""Opt-in, disposable Linux acceptance test. Requires local binaries. No live endpoints."""
import argparse
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives import serialization
import jwt
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import reconcile  # noqa: E402

IP = "127.0.0.1"
LIFETIME = 20


def check(condition, label):
    if not condition:
        raise RuntimeError(label)


def port():
    with socket.socket() as sock:
        sock.bind((IP, 0))
        return sock.getsockname()[1]


def random_value():
    return secrets.token_hex(24)


def local_file(path, contents):
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o600)
    return path


def run(*args, **kwargs):
    subprocess.run(args, check=True, timeout=40, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, **kwargs)


@contextlib.contextmanager
def process(name, work, env, *cmd, stdin=None):
    with open(work / (name + ".log"), "wb") as log:
        proc = subprocess.Popen(cmd, cwd=work, env=env, stdin=subprocess.PIPE,
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            if stdin:
                proc.stdin.write(stdin.encode())
            proc.stdin.close()
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


def loopback_only(pid, name):
    sockets = set()
    for fd in (Path("/proc") / str(pid) / "fd").iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    listeners = 0
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in Path(table).read_text().splitlines()[1:]:
            columns = line.split()
            if columns[3] == "0A" and "socket:[" + columns[9] + "]" in sockets:
                listeners += 1
                address = columns[1].split(":")[0]
                check(address in {"0100007F", "0000000000000000FFFF00000100007F"},
                      name + " has a non-loopback listener")
    check(listeners, name + " has no local listener")


def ready(proc, url, ca, name):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        check(proc.poll() is None, name + " exited before readiness")
        try:
            if session.get(url, verify=ca, timeout=2, allow_redirects=False).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(0.25)
    raise RuntimeError(name + " readiness timeout")


@contextlib.contextmanager
def frontend(core_port, cert, key, *, portal_index=None):
    """Terminate Harbor HTTPS locally, like an ingress. Never log cookies, URLs or bodies."""
    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            # A browser following an IdP redirect can bypass Playwright routing.
            # Serve only the packaged entry point on the exact landing route.
            if portal_index is not None and self.command == "GET" and self.path == "/harbor/projects":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(portal_index)))
                self.end_headers()
                self.wfile.write(portal_index)
                return
            upstream = http.client.HTTPConnection(IP, core_port, timeout=20)
            try:
                # An OCI client can advertise several manifest types with repeated headers.
                headers = {k: v for k, v in self.headers.items() if k.lower() != "accept"}
                if accepted := self.headers.get_all("Accept"):
                    headers["Accept"] = ", ".join(accepted)
                headers["X-Forwarded-Proto"] = "https"
                headers["X-Forwarded-For"] = IP
                headers["Connection"] = "close"
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                upstream.request(self.command, self.path, body or None, headers)
                res = upstream.getresponse()
                data = res.read()
                self.send_response(res.status)
                for k, value in res.getheaders():
                    if k.lower() not in {"transfer-encoding", "connection", "content-length"}:
                        self.send_header(k, value)
                length = res.getheader("Content-Length", "0") if self.command == "HEAD" else str(len(data))
                self.send_header("Content-Length", length)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            finally:
                upstream.close()

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = forward

    with ThreadingHTTPServer((IP, 0), Proxy) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://{IP}:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


@contextlib.contextmanager
def services(work, args, env, ca, key, *, core_overrides=None, core_started=None, portal_index=None):
    db, pg_pw, redis_pw, admin = work / "postgres", random_value(), random_value(), random_value() + "Ab!"
    pg_port, redis_port, core_port = port(), port(), port()
    local = f"http://{IP}:{core_port}"
    disabled = f"http://{IP}:{port()}"
    db_secret = local_file(work / "pg-secret", pg_pw)
    run("initdb", "-D", db, "--no-locale", "--encoding=UTF8", "--auth=scram-sha-256",
        "--pwfile", db_secret, "--username=postgres", "--no-sync", env=env)
    local_file(db / "pg_hba.conf", "hostssl all postgres 127.0.0.1/32 scram-sha-256\n")
    local_file(db / "postgresql.auto.conf",
               f"listen_addresses = '127.0.0.1'\nport = {pg_port}\nunix_socket_directories = ''\n"
               f"ssl = on\nssl_cert_file = '{ca}'\nssl_key_file = '{key}'\n"
               "shared_buffers = '16MB'\nmax_connections = 20\njit = off\n")
    run("pg_ctl", "-D", db, "-l", work / "postgres.log", "-t", "20", "-w", "start", env=env)
    try:
        loopback_only(int((db / "postmaster.pid").read_text().splitlines()[0]), "PostgreSQL")
        with process("redis", work, env, "redis-server", "-",
                     stdin=f'bind {IP}\nport {redis_port}\nrequirepass {redis_pw}\nsave ""\nappendonly no\n') as redis_process, \
                frontend(core_port, ca, key, portal_index=portal_index) as origin:
            (work / "conf").mkdir()
            conf = local_file(work / "conf/app.conf",
                              f"appname=Harbor\nrunmode=prod\nhttpaddr={IP}\nhttpport={core_port}\n"
                              f"[prod]\nhttpaddr={IP}\nhttpport={core_port}\n")
            signing = work / "private_key.pem"
            run("openssl", "genrsa", "-traditional", "-out", signing, "2048")
            redis = f"redis://:{redis_pw}@{IP}:{redis_port}/0"
            core_env = dict(env, CONFIG_PATH=str(conf), KEY_PATH=str(local_file(work / "key", secrets.token_hex(8))),
                            TOKEN_PRIVATE_KEY_PATH=str(signing), EXT_ENDPOINT=origin, LOG_LEVEL="error",
                            _REDIS_URL_CORE=redis, _REDIS_URL_HARBOR=redis, _REDIS_URL_REG=redis,
                            POSTGRESQL_HOST=IP, POSTGRESQL_PORT=str(pg_port),
                            POSTGRESQL_DATABASE="postgres", POSTGRESQL_USERNAME="postgres",
                            POSTGRESQL_PASSWORD=pg_pw, POSTGRESQL_SSLMODE="verify-full",
                            PGSSLROOTCERT=str(ca), POSTGRES_MIGRATION_SCRIPTS_PATH=str(args.migrations),
                            DATABASE_TYPE="postgresql", HARBOR_ADMIN_PASSWORD=admin,
                            CORE_SECRET=random_value(), JOBSERVICE_SECRET=random_value(), WITH_TRIVY="false",
                            CORE_URL=local, CORE_LOCAL_URL=local, REGISTRY_STORAGE_PROVIDER_NAME="filesystem",
                            RELOAD_KEY=random_value(), REGISTRY_CREDENTIAL_USERNAME="local",
                            REGISTRY_CREDENTIAL_PASSWORD=random_value(), PORT=str(core_port),
                            INTERNAL_TLS_ENABLED="false", METRIC_ENABLE="false", TRACE_ENABLED="false",
                            SSL_CERT_FILE=str(ca))
            for name in ("REGISTRY_URL", "PORTAL_URL", "JOBSERVICE_URL", "TRIVY_ADAPTER_URL",
                         "REGISTRY_CONTROLLER_URL", "TOKEN_SERVICE_URL"):
                core_env[name] = disabled
            # Some fixtures pin the exact, dynamically allocated public origin before Core starts.
            core_env.update(core_overrides(origin) if callable(core_overrides) else (core_overrides or {}))
            with process("core", work, core_env, args.core) as core:
                ready(core, local + "/api/v2.0/ping", True, "Harbor Core")
                loopback_only(core.pid, "Harbor Core")
                loopback_only(redis_process.pid, "Redis")
                print("Harbor Core, PostgreSQL and Redis running on loopback")
                public = serialization.load_pem_private_key(signing.read_bytes(), password=None).public_key()
                if core_started is not None:
                    core_started(core_env)
                yield origin, admin, public
    finally:
        run("pg_ctl", "-D", db, "-m", "fast", "-w", "-t", "30", "stop", env=env)


@contextlib.contextmanager
def keycloak(work, args, env, ca, key, origin, *, distinct_site=False):
    home = work / "keycloak"
    shutil.copytree(args.keycloak, home, ignore=shutil.ignore_patterns("data", "providers", "truststores"))
    (home / "providers").mkdir(exist_ok=True)
    local_file(home / "conf/keycloak.conf", "")
    realm = json.loads((ROOT / "brokers/harbor-realm.json").read_text())
    kc_port = port()
    # Cross-site login tests need a different browser site, not just another port.
    if distinct_site:
        addresses = socket.getaddrinfo("localhost", kc_port, type=socket.SOCK_STREAM)
        check(addresses and all(a[4][0] in {IP, "::1"} for a in addresses), "localhost is not loopback")
    kc_url = f"https://{'localhost' if distinct_site else IP}:{kc_port}"
    issuer = kc_url + "/realms/harbor"
    client_secret, password, admin = random_value(), random_value(), random_value()
    if origin is not None:
        realm["clients"][0].update(enabled=True, secret=client_secret, redirectUris=[origin + "/c/oidc/callback"])
    else:
        realm["clients"] = []  # The direct SAML trial registers its own client later.
    realm["accessTokenLifespan"] = LIFETIME
    realm["users"] = [dict(username="trialreader", enabled=True, emailVerified=True,
                           firstName="Test", lastName="Reader", email="reader@example.invalid",
                           credentials=[dict(type="password", value=password, temporary=False)],
                           groups=["/harbor-acme-read"])]
    imports = home / "data/import"
    imports.mkdir(parents=True)
    local_file(imports / "harbor-realm.json", json.dumps(realm))
    kc_env = dict(env, KC_BOOTSTRAP_ADMIN_USERNAME="trial-admin", KC_BOOTSTRAP_ADMIN_PASSWORD=admin,
                  JAVA_HOME=os.environ["JAVA_HOME"], JAVA_OPTS_APPEND="-XX:ActiveProcessorCount=2 -XX:-UsePerfData -Xmx512m")
    with process("keycloak", work, kc_env, home / "bin/kc.sh", "start", "--import-realm", "--db=dev-file",
                 "--http-host=" + IP, "--http-enabled=false", "--http-port=" + str(port()),
                 "--https-port=" + str(kc_port),
                 "--https-certificate-file=" + str(ca), "--https-certificate-key-file=" + str(key),
                 "--hostname=" + kc_url, "--cache=local") as server:
        ready(server, issuer + "/.well-known/openid-configuration", str(ca), "Keycloak")
        loopback_only(server.pid, "Keycloak")
        print("Keycloak imported the example realm and published discovery over HTTPS")
        yield issuer, client_secret, password, admin


session = requests.Session()
session.trust_env = False


class LoginForm(HTMLParser):
    action = None

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-form-login":
            self.action = fields.get("action")


def call(browser, method, target, expected=200, **params):
    result = browser.request(method, target, timeout=15, allow_redirects=False, **params)
    check(result.status_code == expected,
          f"{method} {urlsplit(target).path} returned {result.status_code}, expected {expected}")
    return result


def browser_login(origin, issuer, password):
    with requests.Session() as browser:
        browser.trust_env = False
        browser.verify = session.verify
        start = call(browser, "GET", origin + "/c/oidc/login?redirect_url=/", 302)
        location = start.headers["Location"]
        check(location.startswith(issuer + "/protocol/openid-connect/auth?"), "unexpected OIDC redirect")
        params = parse_qs(urlsplit(location).query)
        check(params["code_challenge_method"] == ["S256"] and params["code_challenge"] and
              params["redirect_uri"] == [origin + "/c/oidc/callback"], "unexpected PKCE or callback")
        form = LoginForm()
        form.feed(call(browser, "GET", location).text)
        check(form.action and form.action.startswith(issuer + "/login-actions/"), "unexpected login form")
        redirect = call(browser, "POST", form.action, 302, data={
            "username": "trialreader", "password": password, "credentialId": ""})
        callback = redirect.headers["Location"]
        check(callback.startswith(origin + "/c/oidc/callback?"), "unexpected callback destination")
        call(browser, "GET", callback, 302)
        current = call(browser, "GET", origin + "/api/v2.0/users/current").json()
        check(current["username"] == "trialreader" and not current.get("sysadmin_flag"),
              "automatic onboarding failed or granted system privileges")
        return current["username"], current["oidc_user_meta"]["secret"]


def entitlement(origin, key, cli, project, expected):
    result = call(session, "GET", origin + "/service/token", auth=cli, params={
        "service": "harbor-registry", "scope": f"repository:{project}/app:pull,push"})
    claims = jwt.decode(result.json()["token"], key, algorithms=["RS256"], audience="harbor-registry")
    check(claims["sub"] == cli[0], "unexpected registry token subject")
    grants = claims["access"]
    check(len(grants) == 1 and grants[0]["name"] == project + "/app" and
          set(grants[0]["actions"] or []) == expected, "unexpected registry grants for " + project)


def change_groups(issuer, admin_password):
    host = issuer.removesuffix("/realms/harbor")
    token = call(session, "POST", host + "/realms/master/protocol/openid-connect/token", data={
        "username": "trial-admin", "password": admin_password,
        "client_id": "admin-cli", "grant_type": "password"}).json()["access_token"]
    authorization = {"Authorization": "Bearer " + token}
    api = host + "/admin/realms/harbor"
    [user] = call(session, "GET", api + "/users?username=trialreader&exact=true", headers=authorization).json()
    groups = {g["name"]: g["id"] for g in call(session, "GET", api + "/groups", headers=authorization).json()}
    base = api + "/users/" + user["id"] + "/groups/"
    call(session, "DELETE", base + groups["harbor-acme-read"], 204, headers=authorization)
    call(session, "PUT", base + groups["harbor-acme-write"], 204, headers=authorization)


def exercise(work, ca, harbor, broker):
    origin, admin, public = harbor
    issuer, secret, password, kc_admin = broker
    policy = json.loads((ROOT / "policy.example.json").read_text())
    policy.update(harbor=origin, issuer=issuer)
    api = reconcile.Harbor(policy, dict(harbor=origin, issuer=issuer, client_id="harbor",
                                        username="admin", password=admin), ca)
    reconcile.validate(policy)
    secret_path = local_file(work / "client-secret", secret)
    check(reconcile.reconcile(api, policy, bootstrap=True) == 1, "unexpected bootstrap plan")
    reconcile.reconcile(api, policy, apply=True, bootstrap=True, client_secret=secret_path)
    check(reconcile.reconcile(api, policy, bootstrap=True) == 0, "bootstrap drifted")
    for project in ("acme-apps", "other-apps", "org-apps"):
        api.request("POST", "/projects", dict(project_name=project, metadata={"public": "false"}))
    check(reconcile.reconcile(api, policy, apply=True) == 4, "quota or grants missing")
    check(reconcile.reconcile(api, policy) == 0, "grants or quota drifted")
    print("PASS issuer, private projects, exact group roles, quota and idempotence")
    # Reuse the two real Harbor group identities with a separate project.
    # Leave the reconciler as the sole owner of acme-apps.
    def save_org(document):
        session.cookies.clear()
        try:
            result = call(session, "POST", origin + "/api/cp/v1/organizations", auth=("admin", admin),
                          headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
                          json=dict(action="save", organization=document)).json()
            check(result["principals_supported"], "organization group support unavailable")
            return result["organizations"][0]
        finally:
            session.cookies.clear()

    source = api.request("GET", "/projects/acme-apps")["project_id"]
    grants = api.request("GET", f"/projects/{source}/members?page_size=100")
    ids = {m["entity_name"]: m["entity_id"] for m in grants if m["entity_type"] == "g"}
    groups = [dict(group_id=ids[name], group_name=name, group_type=reconcile.OIDC_GROUP, role=role)
              for name, role in (("harbor-acme-read", "guest"), ("harbor-acme-write", "developer"))]
    project_id = api.request("GET", "/projects/org-apps")["project_id"]
    org = save_org(dict(name="acme", revision="0", budget_gib=4, members=[], groups=groups,
                        projects=[dict(name="org-apps", project_id=project_id, quota_gib=2)]))
    cli = browser_login(origin, issuer, password)
    entitlement(origin, public, cli, "acme-apps", {"pull"})
    entitlement(origin, public, cli, "other-apps", set())
    entitlement(origin, public, cli, "org-apps", {"pull"})
    print("PASS PKCE sign-in, onboarding, reader pull, denied push and second project isolation")
    change_groups(issuer, kc_admin)
    time.sleep(LIFETIME + 2)
    entitlement(origin, public, cli, "acme-apps", {"pull", "push"})
    entitlement(origin, public, cli, "org-apps", {"pull", "push"})
    print("PASS Harbor CLI refresh picked up changed Keycloak group without another login")
    policy["projects"][0]["groups"]["harbor-acme-write"] = "guest"
    policy["projects"][0]["storage_gib"] = 75
    check(reconcile.reconcile(api, policy, apply=True) == 2, "role and quota changes failed")
    entitlement(origin, public, cli, "acme-apps", {"pull"})
    # Reconciliation of a different project must not affect these grants.
    entitlement(origin, public, cli, "org-apps", {"pull", "push"})
    groups[1]["role"] = "guest"
    org = save_org(dict(org, groups=groups))
    entitlement(origin, public, cli, "org-apps", {"pull"})
    print("PASS role downgrade and quota change")
    policy["projects"][0]["groups"]["harbor-acme-write"] = "absent"
    check(reconcile.reconcile(api, policy, apply=True) == 1, "grant removal failed")
    entitlement(origin, public, cli, "acme-apps", set())
    check(reconcile.reconcile(api, policy, apply=True) == 0, "revoked role was recreated")
    entitlement(origin, public, cli, "org-apps", {"pull"})
    save_org(dict(org, groups=[]))
    entitlement(origin, public, cli, "org-apps", set())
    fresh = browser_login(origin, issuer, password)
    entitlement(origin, public, fresh, "acme-apps", set())
    entitlement(origin, public, fresh, "org-apps", set())
    print("PASS managed organization OIDC group grants, independent downgrade and revocation")
    print("PASS explicit project revocation for newly issued grants and new sign-in")


def arguments(*extras):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("core", "migrations", *extras):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    check(os.geteuid() != 0, "use an unprivileged disposable user")
    check(all(p.is_absolute() and p.exists() for p in vars(args).values()), "supply absolute local paths")
    print("Testing Core sha256", hashlib.sha256(args.core.read_bytes()).hexdigest())
    os.umask(0o077)
    return args


@contextlib.contextmanager
def fixture():
    """Each site owns its scratch directory, loopback certificate and service data."""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        env = dict(PATH=os.environ["PATH"], HOME=tmp, LANG="C.UTF-8", TMPDIR=tmp, TZ="UTC")
        if "LD_LIBRARY_PATH" in os.environ:
            env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
        ca, key = work / "local.crt", work / "local.key"
        run("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-sha256",
            "-days", "1", "-nodes", "-subj", "/CN=localhost", "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", key, "-out", ca)
        previous = session.verify
        session.verify = str(ca)
        try:
            yield work, env, ca, key
        finally:
            session.verify = previous


def main():
    args = arguments("keycloak")
    with fixture() as (work, env, ca, key):
        settings = dict(QUOTA_UPDATE_PROVIDER="db", HARBOR_ORGANIZATIONS="true")
        with services(work, args, env, ca, key, core_overrides=settings) as harbor:
            with keycloak(work, args, env, ca, key, harbor[0]) as broker:
                exercise(work, ca, harbor, broker)


if __name__ == "__main__":
    try:
        main()
    except (reconcile.Refused, RuntimeError) as error:
        sys.exit(f"Acceptance stopped. {error}")
    except Exception as error:
        # Never dump URLs with authorization codes or server responses.
        sys.exit(f"Acceptance stopped ({type(error).__name__}). Check local prerequisites.")
