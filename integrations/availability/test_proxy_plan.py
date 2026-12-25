"""Offline mixed-site drill. All policy, OCI, role and write probes use the operational path."""
import copy
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from client import Refused
from proxy_plan import DirectTLS, ProxyPlan, check_managed, validate
from switchover import switch
from test_switchover import Fixture, Response

GIB = 1 << 30
SOURCE, TARGET = "source.example.org", "target.example.org"
UPSTREAM = "https://registry.example.org"


def topology():
    return dict(schemaVersion=1, reader="viewer", outsider="denied",
                sites={name: [dict(ip="10.0.0." + str(n), port=8443, tlsName=name)]
                       for n, name in enumerate((SOURCE, TARGET), 1)},
                proxies={"platform": dict(organization="mirror", registry_id=8, url=UPSTREAM)})


class Managed(Fixture):
    def __init__(self, host):
        super().__init__(host, True)
        self.auth = "admin"
        self.role = 3
        self.leak = False
        self.events = []
        self.meta = dict(public="false", cp_org_proxy_registry_id="8", enable_content_trust_cosign="true")
        self.registry = dict(type="docker-registry", id=8, url=UPSTREAM, insecure=False)
        self.robots = []
        self.allowlist = []

    def __call__(self, path, method="GET", body=None):
        if method == "GET":
            if path == "/users/current":
                return dict(username=self.auth, sysadmin_flag=self.auth == "admin", user_id=1)
            if path == "/configurations":
                return dict(super().__call__(path), auth_mode={"value": "db_auth"})
            if path == "/registries/8":
                return self.registry
            if path == "/projects/1/metadatas/":
                return self.meta
            if path == "/system/CVEAllowlist":
                return dict(items=self.allowlist)
        return super().__call__(path, method, body)

    def rows(self, path):
        project = dict(project_id=1, name="platform", owner_id=1, owner_name="admin", registry_id=8,
                       cve_allowlist={"items": []})
        rows = {
            "/projects": [project],
            "/users": [dict(username=name, user_id=uid, sysadmin_flag=False, admin_role_in_auth=False)
                       for name, uid in (("viewer", 3), ("denied", 4))],
            "/robots": self.robots,
            "/robots?q=Level=project,ProjectID=1": [],
            "/quotas": [dict(ref=dict(id=1), hard=dict(storage=GIB))],
            "/projects/1/members": [
                dict(entity_type="u", entity_name="viewer", entity_id=3, project_id=1, role_id=self.role),
                dict(entity_type="u", entity_name="admin", entity_id=1, project_id=1, role_id=1)],
        }
        return rows[path] if path in rows else super().rows(path)

    @contextmanager
    def request(self, path, token=None, probe=False, expected=None):
        if path == "/api/cp/v1/organizations":
            project = dict(name="platform", project_id=1, proxy_registry_id=8, quota_gib=1)
            org = dict(name="mirror", projects=[project], policy=dict(require_cosign=True),
                       members=[dict(username="viewer", user_id=3, role="guest")])
            yield Response(dict(system_admin=True, proxy_supported=True, policy_supported=True,
                                principals_supported=True, organizations=[org]))
        elif probe and expected == 400:
            self.events.append("writer")
            message = "project name is not in lower case or contains illegal characters"
            yield Response({"errors": [{"code": "BAD_REQUEST", "message": message}]})
        elif path.startswith("/v2/") and self.auth == "denied":
            assert expected == 401 and token == "simulation"
            self.events.append(("denied", self.frozen))
            code = "NOT_FOUND" if self.leak and not self.frozen else "UNAUTHORIZED"
            yield Response({"errors": [{"code": code}]})
        else:
            if path.startswith("/v2/"):
                self.events.append((self.auth, self.frozen))
            with super().request(path, token, probe) as response:
                yield response


class TestProxy(unittest.TestCase):
    def setUp(self):
        self.sites = [Managed(SOURCE), Managed(TARGET)]
        self.target = self.sites[1]
        self.data = topology()
        self.plan = ProxyPlan(self.data, self.sites, {s.host: dict(reader="viewer", outsider="denied")
                                                       for s in self.sites})
        self.plan.endpoints = {s.host: [s, s] for s in self.sites}

    def transition(self, action="promote", approval=None):
        return switch(*self.sites, action, approval, proxy_plan=self.plan)

    def test_bad_endpoints_and_registries(self):
        validate(self.data, [SOURCE, TARGET])
        endpoint = self.data["sites"][TARGET][0]
        for change in [dict(ip="127.0.0.1"), dict(port=True), dict(ip="10.0.0.1"), dict(tlsName="x:y")]:
            self.data["sites"][TARGET] = [dict(endpoint, **change)]
            with self.assertRaises(Refused):
                validate(self.data, [SOURCE, TARGET])
        self.data["sites"][TARGET] = [endpoint]
        for url in ("https://" + SOURCE, "https://user@example.org", UPSTREAM + "/", "http://example.org"):
            self.data["proxies"]["platform"]["url"] = url
            with self.assertRaises(Refused):
                validate(self.data, [SOURCE, TARGET])

    def test_file_load_requires_distinct_plan_keys_and_private_credentials(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "plan.json"
            secret = Path(folder) / "secret"
            secret.write_text("offline fixture\n")
            env = {f"HARBOR_{role}_{slot}_PASSWORD_FILE": str(secret)
                   for role in ("SOURCE", "TARGET") for slot in ("READER", "OUTSIDER")}
            path.write_text(json.dumps(self.data))
            with patch.dict(os.environ, env, clear=True):
                parsed = ProxyPlan.load(path, self.sites)
                self.assertEqual(parsed.identity, self.plan.identity)
                self.assertEqual(len(parsed.endpoints[TARGET]), 2)
                self.assertNotEqual(parsed.accounts[SOURCE]["reader"], parsed.accounts[SOURCE]["outsider"])
            path.write_text('{"reader": "duplicate", ' + json.dumps(self.data)[1:])
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                ProxyPlan.load(path, self.sites)

    def test_direct_tls_authenticates_named_replica_at_fixed_ip(self):
        endpoint = self.data["sites"][TARGET][0]
        with patch("proxy_plan.socket.create_connection") as connect, patch("proxy_plan.ssl.create_default_context") as tls:
            DirectTLS(TARGET, endpoint).connect()
            connect.assert_called_once_with(("10.0.0.2", 8443), timeout=20)
            tls.return_value.wrap_socket.assert_called_once_with(connect.return_value, server_hostname=TARGET)

    def test_approval_bound_to_authorization_and_topology(self):
        approval = self.transition()["approval"]
        self.assertFalse(self.target.probes or self.target.writes)
        self.plan.identity = "changed"
        with self.assertRaisesRegex(Refused, "approval"):
            self.transition(approval=approval)
        self.setUp()
        for site in self.sites:
            site.meta["auto_scan"] = "true"
        with self.assertRaisesRegex(Refused, "approval"):
            self.transition(approval=approval)
        self.assertFalse(self.target.writes)

    def test_unapproved_and_unmanaged_refused(self):
        with self.assertRaisesRegex(Refused, "Unapproved"):
            switch(*self.sites, "promote")
        for site in self.sites:
            del site.meta["cp_org_proxy_registry_id"]
        with self.assertRaisesRegex(Refused, "binding"):
            self.transition()

    def test_role_policy_binding_robot_and_cache_lag(self):
        for attr, value in (
            ("role", 2), ("registry", dict(self.target.registry, insecure=True)),
            ("registry", dict(self.target.registry, url=UPSTREAM + "/changed")),
            ("meta", dict(self.target.meta, auto_scan="true")),
            ("robots", [{"id": 1}]), ("allowlist", [{"id": "CVE-123"}]), ("tags", {}),
        ):
            with self.subTest(attribute=attr), patch.object(self.target, attr, value), self.assertRaises(Refused):
                self.transition()
        self.assertFalse(self.target.writes)

    def test_stale_replica_after_preview(self):
        approval = self.transition()["approval"]
        stale = copy.copy(self.target)
        stale.frozen = False
        self.plan.endpoints[TARGET].append(stale)
        with self.assertRaisesRegex(Refused, "Stale"):
            self.transition(approval=approval)
        self.assertFalse(self.target.writes)

    def test_permission_probe_failed_after_open_refences_writer(self):
        self.target.leak = True
        with self.assertRaisesRegex(Refused, "Re-fenced"):
            self.transition(approval=self.transition()["approval"])
        self.assertEqual(self.target.writes, [False, True])

    def test_all_inherited_controls_required_even_on_matching_sites(self):
        member = dict(username="viewer", user_id=3, role="guest")
        org = dict(members=[member], policy=dict(require_cosign=True, block_severity="high"))
        membership = dict(project_id=1, quota_gib=1)
        record = dict(id=1, metadata=self.target.meta, grants=dict(admin=1, viewer=3), quota=dict(storage=GIB))
        with self.assertRaisesRegex(Refused, "threshold"):
            check_managed(org, membership, dict(viewer=3), record)
        record["metadata"].update(prevent_vul="true", severity="high")
        self.assertEqual(check_managed(org, membership, dict(viewer=3), record), org["policy"])
        member["role"] = "none"
        with self.assertRaisesRegex(Refused, "grant mismatch"):
            check_managed(org, membership, dict(viewer=3), record)

    def test_open_writer_validation_rejects_generic_error(self):
        @contextmanager
        def rejected(*_, **kwargs):
            yield Response({"errors": [{"code": "BAD_REQUEST", "message": "bad gateway input"}]})

        with patch.object(self.target, "request", rejected), self.assertRaisesRegex(Refused, "validator"):
            self.target.probe_open()

    def test_approved_promotion_and_failback(self):
        for action in ("promote", "fence", "rollback"):
            result = self.transition(action, self.transition(action)["approval"])
            self.assertFalse(result["dry_run"])
        for site in self.sites:
            self.assertGreaterEqual(site.events.count("writer"), 2)
            self.assertIn(("viewer", False), site.events)
            self.assertIn(("denied", False), site.events)


if __name__ == "__main__":
    unittest.main()
