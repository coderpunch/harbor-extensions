"""Exercise the unreachable-source state machine and refusal paths without a live site."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from recover_region import Endpoint, Policy, Refused, digest, main, prepare, recover
from test_failover import Primary
from test_switchover import Fixture


class LostSource(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.policy = replace(Policy.load(Path(__file__).with_name("witnesses.example.json")), journal=self.root)
        self.source = Fixture("east.example.org")
        self.target = Fixture("west.example.org", True)
        self.route = Primary((self.source, self.target))
        self.probe = self.enterContext(patch("recover_region.reachable"))
        self.ticket = prepare(self.source, self.target, self.route, self.policy, int(time.time()) + 600)
        self.plan = self.ticket["plan"]
        self.approval = self.ticket["approval"]
        self.marker = self.root / self.approval
        common = dict(plan=self.approval, incident="1" * 64, watermark=11, state="a" * 64,
                      source=self.source.host, target=self.target.host, inventory=self.plan["inventory"],
                      observed=self.plan["created"], fenced_at=self.plan["created"])
        self.records = {"fence": dict(common, kind="fence", durable_isolation=True),
                        "replica": dict(common, kind="replica", fully_replayed=True)}
        self.observer = self.enterContext(patch.object(Endpoint, "fetch", autospec=True, side_effect=self.fetch))
        # Independent controller now holds a fence the API credentials cannot release.
        self.source.frozen = True

    def fetch(self, endpoint, role, plan):
        self.assertEqual(endpoint, getattr(self.policy, role))
        self.assertEqual(plan, self.approval)
        return self.records[role]

    def run_cut(self):
        return recover(self.target, self.route, self.policy, **self.ticket)

    def untouched(self):
        self.assertFalse(self.source.writes or self.target.writes or self.route.moves or self.marker.exists())

    def test_plan_is_read_only_and_unique(self):
        self.untouched()
        self.assertEqual(self.source.probes + self.target.probes, 0)
        self.assertEqual(self.plan["manifests"], 2)
        self.assertEqual(digest(self.plan), self.approval)
        self.source.frozen = False
        other = prepare(self.source, self.target, self.route, self.policy, self.plan["until"])
        self.assertNotEqual(self.approval, other["approval"])
        self.target.tags.pop("v1")
        with self.assertRaisesRegex(Refused, "Different projects"):
            prepare(self.source, self.target, self.route, self.policy, self.plan["until"])

    def test_requires_independent_pins_hosts_and_safe_journal(self):
        for witness in (replace(self.policy.fence, pin=self.policy.replica.pin),
                        replace(self.policy.fence, host=self.policy.replica.host),
                        replace(self.policy.fence, host=self.source.host)):
            with self.assertRaisesRegex(Refused, "distinct"):
                replace(self.policy, fence=witness).validate(self.route, self.source.host, self.target.host)
        self.root.chmod(0o755)
        with self.assertRaisesRegex(Refused, "private"):
            self.run_cut()
        self.untouched()

    def test_both_proofs_are_required(self):
        for kind in self.records:
            with patch.dict(self.records, {kind: None}):
                self.assertFalse(self.run_cut()["changed"])
        self.observer.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.run_cut()
        self.untouched()

    def test_modified_or_expired_plan(self):
        self.plan["source"] = "new.example.org"
        with self.assertRaisesRegex(Refused, "Incorrect approval"):
            self.run_cut()
        self.plan["source"] = self.source.host
        with patch("recover_region.time.time", return_value=self.plan["until"]), self.assertRaises(Refused):
            self.run_cut()
        self.policy = replace(self.policy, replica=replace(self.policy.replica, pin="9" * 64))
        with self.assertRaisesRegex(Refused, "configuration changed"):
            self.run_cut()
        self.untouched()

    def test_stale_or_mismatched_evidence(self):
        for role, flag in (("fence", "durable_isolation"), ("replica", "fully_replayed")):
            for key, value in ((flag, 1), ("kind", "unknown"), ("plan", "b" * 64),
                               ("observed", int(time.time()) + 100), ("fenced_at", False),
                               ("incident", "5" * 64), ("watermark", True), ("watermark", 12),
                               ("state", "f" * 64), ("source", self.target.host), ("extra", "unsafe"),
                               ("target", self.source.host), ("inventory", "3" * 64)):
                with self.subTest(role=role, key=key), patch.dict(self.records[role], {key: value}), \
                        self.assertRaises(Refused):
                    self.run_cut()
        with patch("recover_region.time.time", return_value=self.plan["created"] + 31), self.assertRaises(Refused):
            self.run_cut()
        self.untouched()

    def test_drifted_unhealthy_or_writable_destination(self):
        for key, value in (("admin", False), ("active", True), ("frozen", False), ("broken_probe", True)):
            with patch.object(self.target, key, value), self.assertRaises(Refused):
                self.run_cut()
        with patch.dict(self.target.blobs, {next(iter(self.target.blobs)): b"bad"}), self.assertRaises(Refused):
            self.run_cut()
        self.target.mutate = True
        with self.assertRaisesRegex(Refused, "inventory changed"):
            self.run_cut()
        self.untouched()

    def test_late_state_drift_before_dns(self):
        def drift(endpoint, kind, plan):
            if self.observer.call_count > 2:
                for record in self.records.values():
                    record["watermark"] += 1
            return self.fetch(endpoint, kind, plan)
        self.observer.side_effect = drift
        with self.assertRaisesRegex(Refused, "checkpoint"):
            self.run_cut()
        self.untouched()

    def test_interrupted_dns_update_consumes_plan_without_opening(self):
        self.route.after_change = lambda: (_ for _ in ()).throw(TimeoutError())
        with self.assertRaises(TimeoutError):
            self.run_cut()
        self.assertTrue(self.marker.is_file())
        self.assertFalse(self.target.writes)
        with self.assertRaisesRegex(Refused, "spent"):
            self.run_cut()

    def test_evidence_removed_after_dns(self):
        self.route.after_change = lambda: self.records.update(replica=None)
        with self.assertRaisesRegex(Refused, "checkpoint"):
            self.run_cut()
        self.assertTrue(self.marker.is_file())
        self.assertTrue(self.target.frozen)
        self.assertFalse(self.target.writes)

    def test_cannot_publish_to_wrong_endpoint(self):
        self.probe.side_effect = Refused("alias")
        with self.assertRaisesRegex(Refused, "alias"):
            self.run_cut()
        self.assertFalse(self.target.writes)

    def test_lost_reply_refences_target(self):
        self.target.lose_response = True
        with self.assertRaisesRegex(Refused, "Re-fenced"):
            self.run_cut()
        self.assertEqual(self.target.writes, [False, True])

    def test_evidence_lost_after_writer_opens(self):
        def withdraw(*args, **kwargs):
            if not self.target.frozen:
                self.records["fence"] = None
        self.probe.side_effect = withdraw
        with self.assertRaisesRegex(Refused, "Re-fenced"):
            self.run_cut()
        self.assertEqual(self.target.writes, [False, True])

    def test_success_requires_fresh_approval_to_repeat(self):
        result = self.run_cut()
        self.assertEqual(result["writer"], self.target.host)
        self.assertFalse(self.source.writes)
        self.assertEqual(self.target.writes, [False])
        self.assertEqual(self.route.moves, [(self.source.host, self.target.host)])
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.marker.read_text())["checkpoint"]["watermark"], 11)
        self.route.target = self.source.host
        self.target.frozen = True
        with self.assertRaisesRegex(Refused, "spent"):
            self.run_cut()

    def test_watch_never_needs_source_credentials_and_stops_once(self):
        file = self.root / "ticket.json"
        file.write_text(json.dumps(self.ticket))
        args = ["recover_region.py", "--route", "route", "--policy", "policy", "recover",
                "--watch", "--plan", str(file), "--apply", self.approval]
        def delay(endpoint, kind, plan):
            return None if self.observer.call_count <= 2 else self.fetch(endpoint, kind, plan)
        self.observer.side_effect = delay
        with patch("sys.argv", args), patch("recover_region.Route.load", return_value=self.route), \
                patch.object(Policy, "load", return_value=self.policy), patch("builtins.print"), \
                patch("recover_region.time.sleep") as sleep, \
                patch("recover_region.connection", return_value=self.target) as auth:
            main()
        auth.assert_called_once_with("TARGET", self.target.host)
        sleep.assert_called_once_with(15)
        self.assertEqual(self.target.writes, [False])


if __name__ == "__main__":
    unittest.main()
