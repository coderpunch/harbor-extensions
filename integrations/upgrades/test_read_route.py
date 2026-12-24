"""Reader migration safety checks using independent OCI stores. No live services."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import tempfile
from threading import Event, current_thread, main_thread
import unittest
from unittest.mock import MagicMock, patch

import read_route as rr
from test_failover import Primary
from test_switchover import Fixture


class MemberSite(Fixture):
    def __init__(self, host, number):
        super().__init__(host, True)
        self.number = number
        self.public, self.role = "false", 3
        self.username = "private-principal"
        self.duplicate = False
        self.settings = {}
        self.cves = {"items": [{"cve_id": "CVE-2020-1234"}, {"cve_id": "CVE-2021-1234"}]}
        self.system_cves = {"items": []}

    def __call__(self, path, *args):
        if path == "/system/CVEAllowlist":
            return self.system_cves
        return super().__call__(path, *args)

    def rows(self, path):
        if path == "/projects":
            yield dict(name="platform", project_id=self.number,
                       metadata={"public": self.public, **self.settings},
                       cve_allowlist={"project_id": self.number, **self.cves})
        elif path == f"/projects/{self.number}/members":
            for _ in range(2 if self.duplicate else 1):
                yield dict(project_id=self.number, entity_type="u", entity_name=self.username, role_id=self.role)
        else:
            yield from super().rows(path)


@contextmanager
def setup():
    source = MemberSite("harbor-east.example.org", 1)
    standby = MemberSite("harbor-west.example.org", 47)
    dns = Primary((source, standby))

    def public(alias, path):
        assert alias == dns.alias
        if path == "/api/v2.0/health":
            return 200, "healthy", dns.target
        assert path == "/v2/"
        return 401, f'Bearer realm="https://{alias}/service/token",service="harbor-registry"', dns.target

    with patch("failover.public_get", side_effect=public), patch("read_route.pause") as delay:
        yield rr.ReadRoute(source, standby, dns, 35), delay


class Tests(unittest.TestCase):
    def setUp(self):
        self.reads, self.delay = self.enterContext(setup())
        self.a, self.b = self.reads.sites
        self.dns = self.reads.route

    def tearDown(self):
        self.assertFalse(self.a.writes or self.b.writes)

    def test_review_and_move_without_opening_writers(self):
        plan = self.reads.review()
        self.assertEqual(plan["projects"], 1)
        self.assertEqual(plan["manifests"], 2)
        for secret in ["platform/team", "private-principal"]:
            self.assertNotIn(secret, json.dumps(plan))
        self.assertFalse(self.a.probes or self.b.probes or self.dns.moves or self.delay.called)
        self.reads.depart(plan)
        self.assertEqual(self.dns.current(), self.b.host)
        self.a.admin = False
        with self.reads.monitor(plan) as verify:
            verify()  # Independent of the offline primary.
        self.a.admin = True
        self.reads.restore(plan)
        self.assertEqual(self.dns.current(), self.a.host)
        self.assertEqual(len(self.dns.moves), 2)
        self.assertEqual([call.args for call in self.delay.call_args_list], [(35,), (35,)])
        self.assertTrue(self.a.probes and self.b.probes)

    def test_binding_and_drain(self):
        for delay in (0, 29, -1, 3601, True, 33.2):
            with self.subTest(delay=delay), self.assertRaises(rr.Refused):
                rr.ReadRoute(self.a, self.b, self.dns, delay)
        with self.assertRaises(rr.Refused):
            rr.ReadRoute(self.a, self.a, self.dns, 30)
        self.dns.certificates.pop(self.b.host)
        with self.assertRaises(rr.Refused):
            rr.ReadRoute(self.a, self.b, self.dns, 30)

    def test_reject_mismatched_access_inconsistent_readers_and_unfenced_sites(self):
        for key, bad in (("public", "true"), ("role", 2), ("username", "other"), ("duplicate", True),
                         ("frozen", False), ("active", True), ("role", True), ("admin", False)):
            with self.subTest(key=key), patch.object(self.b, key, bad), self.assertRaises(rr.Refused):
                self.reads.review()
        self.b.blobs[next(iter(self.b.blobs))] = b"corrupted"
        with self.assertRaises(rr.Refused):
            self.reads.review()
        self.assertFalse(self.dns.moves)

    def test_effective_allowlists_and_expiry_must_match(self):
        self.a.settings["prevent_vul"] = self.b.settings["prevent_vul"] = "true"
        self.b.cves["items"].reverse()
        plan = self.reads.review()
        self.b.system_cves["items"].append({"cve_id": "CVE-2026-9999"})
        with self.assertRaisesRegex(rr.Refused, "access differs"):
            self.reads.depart(plan)
        for site in self.reads.sites:
            site.settings["reuse_sys_cve_allowlist"] = "false"
        # Per-site IDs and order differ, system exceptions are now inactive.
        local_plan = self.reads.review()
        self.a.cves["expires_at"] = 1900000000
        with self.assertRaisesRegex(rr.Refused, "access differs"):
            self.reads.depart(local_plan)
        self.b.cves["expires_at"] = 1900000000
        with self.assertRaisesRegex(rr.Refused, "plan changed"):
            self.reads.depart(local_plan)
        self.b.cves["items"].clear()
        with self.assertRaisesRegex(rr.Refused, "access differs"):
            self.reads.review()
        self.assertFalse(self.dns.moves)

    def test_reapproval_after_change(self):
        plan = self.reads.review()
        self.a.role = self.b.role = 2
        with self.assertRaisesRegex(rr.Refused, "plan changed"):
            self.reads.depart(plan)
        self.a.role = self.b.role = 3
        self.dns.alias = "new.example.org"
        with self.assertRaisesRegex(rr.Refused, "plan changed"):
            self.reads.depart(plan)
        self.assertFalse(self.dns.moves)

    def test_return_rechecks_standby_content(self):
        plan = self.reads.review()
        self.reads.depart(plan)
        self.b.tags["unexpected"] = self.b.tags["stable"]
        with self.assertRaises(rr.Refused):
            self.reads.check(plan)
        with self.assertRaises(rr.Refused):
            self.reads.restore(plan)
        self.assertEqual(self.dns.current(), self.b.host)

    def test_ambiguous_dns_write_is_not_replayed(self):
        plan = self.reads.review()
        self.dns.after_change = lambda: (_ for _ in ()).throw(TimeoutError())
        with self.assertRaises(TimeoutError):
            self.reads.depart(plan)
        self.assertEqual(len(self.dns.moves), 1)

    def test_fallback_after_failed_postcheck(self):
        plan = self.reads.review()
        self.dns.after_change = lambda: setattr(self.b, "role", 1)
        with self.assertRaisesRegex(rr.Refused, "Returned the alias"):
            self.reads.depart(plan)
        self.assertEqual(len(self.dns.moves), 2)
        self.assertEqual(self.dns.current(), self.a.host)

    def test_fallback_requires_reauthorization(self):
        plan = self.reads.review()
        self.dns.after_change = lambda: setattr(self.b, "role", 1)
        authorize = MagicMock(side_effect=[None, rr.Refused("Lost the upgrade lock")])
        with self.assertRaisesRegex(rr.Refused, "Lost the upgrade lock"):
            self.reads.depart(plan, authorize)
        self.assertEqual(authorize.call_count, 2)
        self.assertEqual(len(self.dns.moves), 1)

    def test_fallback_refuses_changed_blob(self):
        plan = self.reads.review()

        def damage():
            self.b.role = 1
            self.a.blobs[next(iter(self.a.blobs))] = b"bad"

        self.dns.after_change = damage
        with self.assertRaisesRegex(rr.Refused, "Blob mismatch"):
            self.reads.depart(plan)
        self.assertEqual(len(self.dns.moves), 1)

    def test_never_return_to_unverified_previous_site(self):
        plan = self.reads.review()
        self.reads.depart(plan)
        def drift():
            self.a.public = "true"
            self.b.active = True
        self.dns.after_change = drift
        with self.assertRaises(rr.Refused):
            self.reads.restore(plan)
        self.assertEqual(len(self.dns.moves), 2)

    def test_standby_failure_latched_even_after_recovery(self):
        plan = self.reads.review()
        self.reads.depart(plan)
        check = self.reads.serving
        fault = Event()
        def glitch(site, wait=False):
            if current_thread() is not main_thread():
                fault.set()
                raise TimeoutError()
            return check(site, wait)
        with patch.object(self.reads, "serving", side_effect=glitch), self.assertRaisesRegex(rr.Refused, "monitoring"):
            with self.reads.monitor(plan, interval=0.01):
                self.assertTrue(fault.wait(timeout=5))
        self.assertEqual(self.dns.current(), self.b.host)

    def test_interrupted_handback_requires_own_approval(self):
        plan = self.reads.review()
        self.reads.depart(plan)
        result = rr.handback(self.reads, None, False)
        self.assertTrue(result["dry_run"])
        approval = result["approval"]
        for digest, reviewed in ((approval, False), ("wrong", True)):
            with self.assertRaises(rr.Refused):
                rr.handback(self.reads, digest, reviewed)
        self.assertEqual(self.dns.current(), self.b.host)
        self.assertTrue(rr.handback(self.reads, approval, True)["read_only"])
        self.assertEqual(self.dns.current(), self.a.host)
        with self.assertRaises(rr.Refused):
            rr.handback(self.reads, approval, True)

    def test_lock_serializes_regional_actions(self):
        plan = self.reads.review()
        self.reads.depart(plan)
        with rr.transition_lock("other"), self.assertRaisesRegex(rr.Refused, "transition"):
            rr.handback(self.reads, "approval", True)
        self.assertEqual(len(self.dns.moves), 1)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.name = "private/tool"
        self.alias = "registry.example.org"
        self.image = b"manifest-data"
        self.digest = "sha256:" + hashlib.sha256(self.image).hexdigest()
        self.spec = dict(alias=self.alias, repository=self.name, digest=self.digest)
        self.check = rr.ReadProbe(**self.spec, user="reader", password=b"secret")
        self.pin = hashlib.sha256(b"leaf").hexdigest()

    def response(self, status, content=b"", cert=b"leaf"):
        connection = MagicMock()
        connection.sock.getpeercert.return_value = cert
        result = connection.getresponse.return_value
        result.status, result.read.return_value = status, content
        return connection

    def responses(self):
        return [self.response(200, b'{"token":"anonymous"}'), self.response(401),
                self.response(200, b'{"token":"scoped"}'), self.response(200, self.image)]

    def test_private_manifest_access_and_credential_boundaries(self):
        replies = self.responses()
        with patch.object(self.check, "connect", side_effect=replies):
            self.check.verify(self.pin)
        requests = [(*c.request.call_args.args, c.request.call_args.kwargs["headers"]) for c in replies]
        self.assertTrue(all(method == "GET" and headers["Host"] == self.alias
                            for method, path, headers in requests))
        self.assertNotIn("Authorization", requests[0][2])
        self.assertEqual(requests[1][2]["Authorization"], "Bearer anonymous")
        self.assertTrue(requests[2][2]["Authorization"].startswith("Basic "))
        self.assertEqual(requests[3][2]["Authorization"], "Bearer scoped")
        self.assertEqual(requests[3][1], "/v2/private/tool/manifests/" + self.digest)
        self.assertTrue(all(not c.auto_open and c.close.called for c in replies))
        description = json.dumps(self.check.describe())
        for private in ("reader", "secret", self.name, self.check.basic):
            self.assertNotIn(private, description)

    def test_untrusted_peer_gets_no_request(self):
        for index in range(4):
            replies = self.responses()
            replies[index].sock.getpeercert.return_value = b"other"
            with self.subTest(index=index), patch.object(self.check, "connect", side_effect=replies):
                with self.assertRaisesRegex(rr.Refused, "certificate"):
                    self.check.verify(self.pin)
                replies[index].request.assert_not_called()
                replies[index].close.assert_called_once()

    def test_reject_public_wrong_content_redirects_and_token_changes(self):
        for index, response in ((1, self.response(200)), (1, self.response(404)),
                                (3, self.response(200, b"changed")), (3, self.response(302)),
                                (0, self.response(200, b'{"token":""}'))):
            replies = self.responses()
            replies[index] = response
            with self.subTest(index=index), patch.object(self.check, "connect", side_effect=replies):
                with self.assertRaises(rr.Refused):
                    self.check.verify(self.pin)

    def test_bad_probe_plan_and_missing_digest(self):
        for repo in ("bad", "bad/../image", "org/tool?key=secret", "org//image"):
            with self.subTest(repo=repo), self.assertRaises(rr.Refused):
                rr.ReadProbe(self.alias, repo, self.digest, "reader", b"x")
        self.check.included({"private": {self.name: {self.digest: []}}})
        with self.assertRaisesRegex(rr.Refused, "digest missing"):
            self.check.included({})

    def test_separate_reader_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec = Path(tmp) / "spec"
            spec.write_text(json.dumps(self.spec))
            password = Path(tmp) / "password"
            password.write_bytes(b"secret")
            password.chmod(0o600)
            env = dict(HARBOR_USER="east", HARBOR_STANDBY_USER="west",
                       HARBOR_READ_USER="reader", HARBOR_READ_PASSWORD_FILE=str(password))
            with patch.dict(os.environ, env):
                self.assertEqual(rr.ReadProbe.load(spec, self.alias).describe(), self.check.describe())
                with self.assertRaisesRegex(rr.Refused, "traffic alias"):
                    rr.ReadProbe.load(spec, "foreign.example.org")
                for invalid in ("EAST", "west", "Admin"):
                    with patch.dict(os.environ, HARBOR_READ_USER=invalid), self.assertRaises(rr.Refused):
                        rr.ReadProbe.load(spec, self.alias)
                password.chmod(0o644)
                with self.assertRaises(rr.Refused):
                    rr.ReadProbe.load(spec, self.alias)


if __name__ == "__main__":
    unittest.main()
