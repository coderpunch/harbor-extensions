"""Regional transitions with two independent stores and a conditional DNS primary."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import failover
from route import Route
from switchover import Refused, transition_lock
from test_switchover import Fixture


class Primary:
    ttl = 30
    alias = "registry.example.org"

    def __init__(self, sites):
        self.sites = sites
        self.certificates = {s.host: s.host for s in sites}
        self.target = sites[0].host
        self.moves = []
        self.after_change = None

    def describe(self):
        return {"alias": self.alias}

    def current(self):
        return self.target

    def replace(self, old, new):
        assert old == self.target and all(s.frozen for s in self.sites)
        self.moves.append((old, new))
        self.target = new
        if self.after_change:
            self.after_change()


class Failover(unittest.TestCase):
    def setUp(self):
        self.a = Fixture("east.example.org")
        self.b = Fixture("west.example.org", True)
        self.route = Primary((self.a, self.b))
        self.until = int(time.time()) + 300
        self.public = self.enterContext(patch("failover.public_get", side_effect=self.healthy))
        self.enterContext(patch("failover.time.sleep"))

    def healthy(self, alias, path):
        self.assertEqual(self.route.alias, alias)
        if path == "/api/v2.0/health":
            return 200, "healthy", self.route.target
        self.assertEqual(path, "/v2/")
        return 401, f'Bearer realm="https://{alias}/service/token",service="harbor-registry"', self.route.target

    def run_cut(self, action="promote", apply=None, until=None):
        return failover.cutover(self.a, self.b, self.route, action, apply, until)

    def approved(self, action="promote", until=None):
        plan = self.run_cut(action, until=until)
        return self.run_cut(action, plan["approval"], until)

    def test_preview_binds_traffic_and_never_mutates(self):
        plan = self.run_cut()
        self.assertEqual(plan["previous"], self.a.host)
        self.assertEqual(plan["destination"], self.b.host)
        self.route.alias = "other.example.org"
        with self.assertRaisesRegex(Refused, "Plan changed"):
            self.run_cut(apply=plan["approval"])
        self.assertFalse(self.route.moves or self.a.writes or self.b.writes)
        self.assertEqual(self.a.probes + self.b.probes, 0)

    def test_promote_and_reverse(self):
        self.assertEqual(self.approved()["writer"], self.b.host)
        self.assertTrue(self.a.frozen and not self.b.frozen)
        self.assertEqual(self.approved("rollback")["writer"], self.a.host)
        self.assertTrue(self.b.frozen and not self.a.frozen)
        self.assertEqual(self.route.moves, [(self.a.host, self.b.host), (self.b.host, self.a.host)])

    def test_interrupted_route_keeps_fences_and_requires_review(self):
        plan = self.run_cut()
        self.route.after_change = lambda: (_ for _ in ()).throw(TimeoutError())
        with self.assertRaises(TimeoutError):
            self.run_cut(apply=plan["approval"])
        self.assertTrue(self.a.frozen and self.b.frozen)
        with self.assertRaisesRegex(Refused, "Plan changed"):
            self.run_cut(apply=plan["approval"])
        self.assertEqual(self.approved()["writer"], self.b.host)
        self.assertEqual(len(self.route.moves), 1)

    def test_postcheck_refences_uncertain_writer(self):
        def check(alias, path):
            if not self.b.frozen:
                raise TimeoutError()
            return self.healthy(alias, path)
        self.public.side_effect = check
        with self.assertRaisesRegex(Refused, "Re-fenced"):
            self.approved()
        self.assertTrue(self.a.frozen and self.b.frozen)
        self.assertEqual(self.b.writes, [True, False, True])

    def test_no_writer_if_alias_reports_wrong_site(self):
        self.public.side_effect = lambda a, p: (401, "", self.a.host)
        with patch("failover.time.monotonic", side_effect=[1, 301]), self.assertRaisesRegex(Refused, "alias"):
            self.approved()
        self.assertTrue(self.a.frozen and self.b.frozen)

    def test_unhealthy_or_divergent_site_blocks_even_automatic_mode(self):
        approval = self.run_cut(until=self.until)["approval"]
        self.public.side_effect = lambda a, p: (503, None, self.a.host)
        self.b.tags.pop("v1")
        with self.assertRaisesRegex(Refused, "Different projects"):
            self.run_cut(apply=approval, until=self.until)
        self.a.active = True
        with self.assertRaisesRegex(Refused, "Pause every"):
            self.run_cut(apply=approval, until=self.until)
        self.assertFalse(self.route.moves or self.a.writes or self.b.writes)

    def test_failed_fence_or_drift_prevents_dns(self):
        self.a.broken_probe = True
        with self.assertRaisesRegex(Refused, "Fence unconfirmed"):
            self.approved()
        self.a.broken_probe = False
        old = self.b.probe

        def drift():
            old()
            self.a.tags.pop("v1", None)
            self.b.tags.pop("v1", None)
        self.b.probe = drift
        with self.assertRaisesRegex(Refused, "Inventory changed"):
            self.approved()
        self.assertTrue(self.a.frozen and self.b.frozen)
        self.assertFalse(self.route.moves)

    def test_automatic_gate_healthy_transient_expired_partition(self):
        approval = self.run_cut(until=self.until)["approval"]
        self.public.side_effect = [(502, None, self.a.host), (200, "healthy", self.a.host)]
        self.assertFalse(self.run_cut(apply=approval, until=self.until)["changed"])
        self.public.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.run_cut(apply=approval, until=self.until)
        with self.assertRaisesRegex(Refused, "unexpired"):
            self.run_cut(apply=approval, until=1)
        with patch("failover.preflight", side_effect=TimeoutError()), self.assertRaises(TimeoutError):
            self.run_cut(apply=approval, until=self.until)
        self.assertFalse(self.route.moves or self.a.writes or self.b.writes)

    def test_automatic_plan_is_distinct_and_rechecks_failure(self):
        approval = self.run_cut(until=self.until)["approval"]
        with self.assertRaisesRegex(Refused, "Plan changed"):
            self.run_cut(apply=approval)
        self.public.side_effect = [(503, None, self.a.host)] * 3 + [(200, "healthy", self.a.host)]
        with self.assertRaisesRegex(Refused, "recovered"):
            self.run_cut(apply=approval, until=self.until)
        self.assertFalse(self.route.moves or self.a.writes or self.b.writes)
        self.public.side_effect = lambda a, p: ((503, None, self.a.host) if not self.route.moves else self.healthy(a, p))
        self.assertEqual(self.run_cut(apply=approval, until=self.until)["writer"], self.b.host)
        self.assertEqual(self.public.call_count, 14)

    def test_watch_stops_on_first_promotion(self):
        args = ["failover.py", "promote", "--source", self.a.host, "--target", self.b.host,
                "--route", "test.json", "--on-ingress-failure-until", str(self.until),
                "--apply", "approved", "--watch"]
        with patch("sys.argv", args), patch("failover.connection", side_effect=[self.a, self.b]), \
                patch("failover.Route.load", return_value=self.route), patch("builtins.print"), \
                patch("failover.cutover", side_effect=[{"changed": False}, {"changed": True}]) as cut:
            failover.main()
            self.assertEqual(cut.call_count, 2)
            failover.time.sleep.assert_called_once_with(60)

    def test_unrecognized_tls_certificate_never_triggers(self):
        self.public.side_effect = lambda a, p: (503, None, "unknown")
        with self.assertRaisesRegex(Refused, "Unexpected certificate"):
            self.approved(until=self.until)
        self.assertFalse(self.route.moves or self.a.writes or self.b.writes)

    def test_wrong_anonymous_token_challenge_keeps_both_fenced(self):
        self.public.side_effect = lambda a, p: (401, 'Basic realm="other"', self.b.host)
        with patch("failover.time.monotonic", side_effect=[1, 301]), self.assertRaisesRegex(Refused, "alias"):
            self.approved()
        self.assertTrue(self.a.frozen and self.b.frozen)

    def test_lock_shared_by_both_tools(self):
        with transition_lock("token"), self.assertRaisesRegex(Refused, "Another transition"):
            with transition_lock("token"):
                self.fail("lock bypass")


class SignedDNS(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / "key"
        self.path.touch(mode=0o600)
        sample = Path(__file__).with_name("route.example.json")
        self.route = replace(Route.load(sample), key_file=str(self.path))
        self.reply = """;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 17
;; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
registry.example.org. 30 IN CNAME east.example.org.

;; TSIG PSEUDOSECTION:
registry-cutover. 0 ANY TSIG hmac-sha256. 100 300 32 placeholder 17 NOERROR 0
"""

    def test_signed_query_and_atomic_update(self):
        with patch("route.bind", side_effect=[self.reply, "", self.reply.replace("east", "west")]) as cmd:
            self.assertEqual(self.route.current(), "east.example.org")
            self.route.replace("east.example.org", "west.example.org")
            command, update = cmd.call_args_list[1].args
            self.assertEqual(command, ["nsupdate", "-v", "-k", str(self.path)])
            self.assertEqual(update, """server 192.0.2.53 53
zone example.org.
prereq yxrrset registry.example.org. IN CNAME east.example.org.
update delete registry.example.org. IN CNAME
update add registry.example.org. 30 IN CNAME west.example.org.
send
""")
        self.assertNotIn(str(self.path), json.dumps(self.route.describe()))

    def test_reject_invalid_key_names_aliases_and_query_injection(self):
        for overrides in (dict(alias="evil.org"), dict(ttl=True), dict(primary="dns.example.org"),
                          dict(key_file="relative"), dict(key_name="k\nsend"), dict(alias="example.org")):
            with self.subTest(overrides), self.assertRaises(Refused):
                replace(self.route, **overrides)
        with self.assertRaises(Refused):
            self.route.replace("old.org", "new.org\nsend")
        self.path.chmod(0o644)
        with self.assertRaisesRegex(Refused, "owner-only"):
            self.route.current()

    def test_reject_unsigned_stale_wrong_ttl_or_referral(self):
        for invalid in (self.reply.split(";; TSIG")[0], self.reply.replace("qr aa", "qr"),
                        self.reply.replace("30 IN", "300 IN"), self.reply.replace("17 NO", "21 NO"),
                        self.reply.replace("registry-cutover.", "wrong-key."),
                        ";; Couldn't verify signature\n" + self.reply):
            with patch("route.bind", return_value=invalid), self.assertRaises(Refused):
                self.route.current()


if __name__ == "__main__":
    unittest.main()
