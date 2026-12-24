"""Check API contracts and credential boundaries against isolated local fixtures."""
import base64
import contextlib
import io
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reconcile as access  # noqa: E402


def example():
    return json.loads((HERE / "policy.example.json").read_text())


class Fixture:
    def __init__(self):
        self.cfg = access.oidc(example())
        self.bindings = {"harbor-acme-read": (20, 3), "harbor-acme-write": (21, 3),
                         "harbor-acme-old": (22, 2), "other-group": (23, 4)}
        self.quota = {"id": 80, "ref": {"id": 7, "name": "acme-apps"},
                      "hard": {"storage": -1}, "used": {"storage": 1}}
        self.writes = []
        self.public = "false"
        self.group_type = 3
        self.editable = True
        self.issuer = example()["issuer"]
        self.page_two = False

    def request(self, method, path, body=None, discovery=False):
        if method == "GET":
            if discovery and path == example()["issuer"]:
                return {"issuer": self.issuer, "authorization_endpoint": path + "/auth",
                        "token_endpoint": path + "/token", "jwks_uri": path + "/keys"}
            if path == "/configurations":
                return {k: {"value": v, "editable": self.editable} for k, v in self.cfg.items()}
            if path == "/projects/acme-apps":
                return {"name": "acme-apps", "project_id": 7, "metadata": {"public": self.public}}
            if path == "/quotas?reference=project&reference_id=7":
                return [self.quota]
            if path == "/projects/7/members?page=1&page_size=100":
                return [{"project_id": 7, "entity_type": "u", "entity_name": "harbor-acme-write",
                         "id": i + 200} for i in range(100)]
            if path == "/projects/7/members?page=2&page_size=100":
                self.page_two = True
                return [{"project_id": 7, "entity_type": "g", "entity_name": name,
                         "id": mid, "entity_id": mid + 1000, "role_id": role}
                        for name, (mid, role) in self.bindings.items()]
            for name, (mid, _) in self.bindings.items():
                if path == f"/usergroups/{mid + 1000}":
                    return {"group_name": name, "group_type": self.group_type}
        else:
            self.writes.append((method, path, body))
            if method == "PUT" and path == "/configurations":
                self.cfg = {k: v for k, v in body.items() if k != "oidc_client_secret"}
                return
            if method == "PUT" and path == "/quotas/80":
                self.quota["hard"] = body["hard"]
                return
            if method == "POST" and path == "/projects/7/members":
                group = body["member_group"]
                if group["group_type"] == 3:
                    self.bindings[group["group_name"]] = 99, body["role_id"]
                    return
            if method == "DELETE" and path == "/projects/7/members/22":
                del self.bindings["harbor-acme-old"]
                return
            if method == "PUT" and path == "/projects/7/members/21":
                self.bindings["harbor-acme-write"] = 21, body["role_id"]
                return
        raise AssertionError((method, path))


class ReconcileTest(unittest.TestCase):
    def setUp(self):
        self.policy, self.api = example(), Fixture()
        self.project = self.policy["projects"][0]
        self.project["groups"]["harbor-acme-old"] = "absent"
        self.log = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.directory = Path(self.enterContext(TemporaryDirectory()))

    def test_plan_apply_and_replay(self):
        access.validate(self.policy)
        self.assertEqual(access.reconcile(self.api, self.policy), 4)
        self.assertTrue(self.api.page_two)
        self.assertFalse(self.api.writes)
        self.assertEqual(access.reconcile(self.api, self.policy, apply=True), 4)
        self.assertEqual(self.api.quota["hard"], {"storage": 107374182400})
        self.assertEqual(self.api.bindings, {"harbor-acme-read": (20, 3), "harbor-acme-write": (21, 2),
                                            "harbor-acme-maintain": (99, 4), "other-group": (23, 4)})
        self.assertEqual(access.reconcile(self.api, self.policy, apply=True), 0)
        self.assertEqual(len(self.api.writes), 4)

    def test_refuse_ambiguous_or_unsafe_input(self):
        with self.assertRaises(access.Refused):
            json.loads('{"groups": {}, "groups": {}}', object_pairs_hook=access.unique)
        for change in ({"storage_gib": True}, {"storage_gib": -1}, {"storage_gib": 1048577},
                       {"groups": {"harbor-other-read": "guest"}}, {"groups": {"harbor-acme-root": "owner"}},
                       {"groups": {"harbor-acme-write": "project-admin"}}, {"name": "other-project"},
                       {"name": "acme-../bad"}, {"tenant": "acme-x"}):
            with self.subTest(change=change), self.assertRaises(access.Refused):
                access.validate(dict(self.policy, projects=[dict(self.project, **change)]))
        for url in ("http://registry.example.org", "https://foo@registry.example.org", "https://x.test/a"):
            with self.subTest(url=url), self.assertRaises(access.Refused):
                access.validate(dict(self.policy, harbor=url))
        self.project["groups"]["harbor-acme-write"] = "project-admin"
        access.validate(self.policy, allow_admin=True)

    def test_unsafe_live_state_prevents_any_write(self):
        for key, value in (("public", "true"), ("group_type", 1), ("group_type", 2)):
            api = Fixture()
            setattr(api, key, value)
            with self.assertRaises(access.Refused):
                access.reconcile(api, self.policy, apply=True)
            self.assertFalse(api.writes)
        for changes in ({"used": {"storage": 200 * access.GIB}}, {"ref": {"id": 8, "name": "acme-apps"}},
                        {"hard": {"storage": -1, "something_else": 42}}):
            api = Fixture()
            api.quota.update(changes)
            with self.assertRaises(access.Refused):
                access.reconcile(api, self.policy, apply=True)
            self.assertFalse(api.writes)

    def test_rule_drift_and_cross_tenant_preflight_fail_closed(self):
        for changes in ({"oidc_verify_cert": False}, {"oidc_admin_group": "harbor-acme-read"},
                        {"oidc_endpoint": "https://unexpected.example.org"}, {"auth_mode": "ldap_auth"},
                        {"oidc_group_filter": ".*"}, {"project_creation_restriction": "everyone"}):
            api = Fixture()
            api.cfg.update(changes)
            with self.assertRaises(access.Refused):
                access.reconcile(api, self.policy, apply=True)
            self.assertFalse(api.writes)
        self.policy["projects"].append(dict(self.project, name="acme-missing"))
        api = self.api
        real = api.request

        def check(method, path, *args):
            if path == "/projects/acme-missing":
                raise access.Refused("not found")
            return real(method, path, *args)

        api.request = check
        with self.assertRaises(access.Refused):
            access.reconcile(api, self.policy, apply=True)
        self.assertFalse(api.writes)

    def test_drift_between_preflight_and_apply(self):
        real = self.api.request
        reads = []

        def change(method, path, *args):
            if path.startswith("/quotas?"):
                reads.append(path)
                if len(reads) == 2:
                    self.api.quota["hard"]["storage"] = 12 * access.GIB
            return real(method, path, *args)

        self.api.request = change
        with self.assertRaises(access.Refused):
            access.reconcile(self.api, self.policy, apply=True)
        self.assertFalse(self.api.writes)

    def test_command_error_never_prints_credentials(self):
        creds = self.directory / "credentials"
        creds.write_text(json.dumps({"harbor": "https://untrusted.invalid", "issuer": self.policy["issuer"],
                                     "client_id": "harbor", "username": "test", "password": "private-value"}))
        creds.chmod(0o600)
        process = subprocess.run([sys.executable, "-I", "-B", str(HERE / "reconcile.py"), "plan",
                                  str(HERE / "policy.example.json"), "--credentials", str(creds)],
                                 capture_output=True, text=True)
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("trusted destination", process.stderr)
        self.assertNotIn("private-value", process.stdout + process.stderr)

    def test_bootstrap_explicit_readonly_idempotent_and_secret_safe(self):
        self.api.cfg = {"auth_mode": "db_auth"}
        secret = self.directory / "client"
        secret.write_text("sample-client-value\n")
        secret.chmod(0o644)
        with self.assertRaises(access.Refused):
            access.reconcile(self.api, self.policy, apply=True)
        with self.assertRaises(access.Refused):
            access.reconcile(self.api, self.policy, apply=True, bootstrap=True, client_secret=secret)
        secret.chmod(0o600)
        self.assertEqual(access.reconcile(self.api, self.policy, bootstrap=True), 1)
        self.assertFalse(self.api.writes)
        self.assertEqual(access.reconcile(self.api, self.policy, True, True, secret), 1)
        self.assertEqual(self.api.writes[0][2]["oidc_client_secret"], "sample-client-value")
        self.assertEqual(self.api.cfg["auth_mode"], "oidc_auth")
        self.assertEqual(access.reconcile(self.api, self.policy, True, True), 0)
        self.assertEqual(len(self.api.writes), 1)
        self.assertNotIn("sample-client-value", self.log.getvalue())

    def test_refuse_locked_auth_or_wrong_issuer(self):
        self.api.cfg = {"auth_mode": "db_auth"}
        self.api.editable = False
        with self.assertRaises(access.Refused):
            access.reconcile(self.api, self.policy, bootstrap=True)
        self.api.editable, self.api.issuer = True, "https://wrong.example.org"
        with self.assertRaises(access.Refused):
            access.reconcile(self.api, self.policy, bootstrap=True)
        self.assertFalse(self.api.writes)

    def test_real_tls_transport_and_no_credential_forwarding(self):
        cert, key = self.directory / "cert.pem", self.directory / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                calls.append((self.path, self.headers.get("Authorization")))
                if self.path.endswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "/credentials-must-stay-local")
                else:
                    self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                origin = f"https://127.0.0.1:{server.server_port}"
                target = {"harbor": origin, "issuer": origin + "/realms/harbor", "client_id": "harbor"}
                creds = dict(target, username="test", password="fixture")
                for key in target:
                    with self.assertRaises(access.Refused):
                        access.Harbor({**target, key: "https://other.example.org"}, creds, cert)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    access.Harbor(target, creds).request("GET", "/configurations")
                api = access.Harbor(target, creds, cert)
                api.request("GET", "/configurations")
                api.request("GET", origin + "/realms/harbor", discovery=True)
                with self.assertRaises(access.Refused):
                    api.request("GET", "/redirect")
            finally:
                server.shutdown()
                thread.join()
        auth = "Basic " + base64.b64encode(b"test:fixture").decode()
        self.assertEqual(calls, [("/api/v2.0/configurations", auth),
                                 ("/realms/harbor/.well-known/openid-configuration", None),
                                 ("/api/v2.0/redirect", auth)])


if __name__ == "__main__":
    unittest.main()
