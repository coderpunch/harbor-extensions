"""Exercise the unreachable-source state machine and refusal paths without a live site."""
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from recover_region import (Endpoint, Policy, Refused, consume, digest, inspect_journal,
                            main, marker_path, prepare, recover, resume)
from switchover import transition_lock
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

    def summary(self):
        return inspect_journal(self.route, self.policy, **self.ticket)

    def continue_cut(self, host):
        return resume(self.target, self.route, self.policy, confirm=host, **self.ticket)

    def interrupt_dns(self):
        self.route.after_change = lambda: (_ for _ in ()).throw(TimeoutError())
        with self.assertRaises(TimeoutError):
            self.run_cut()
        self.assertEqual(self.summary()["phase"], "dns-intent")
        self.assertEqual(self.route.current(), self.target.host)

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
        self.interrupt_dns()
        self.assertTrue(self.marker.is_file())
        self.assertFalse(self.target.writes)
        with self.assertRaisesRegex(Refused, "spent"):
            self.run_cut()

    def test_resume_before_dns_commit(self):
        self.assertEqual(self.summary()["phase"], "unused")
        with self.assertRaisesRegex(Refused, "Cannot resume"):
            self.continue_cut(self.source.host)
        self.untouched()
        with patch.object(self.route, "replace", side_effect=TimeoutError()), self.assertRaises(TimeoutError):
            self.run_cut()
        self.assertEqual(self.summary()["phase"], "dns-intent")
        with self.assertRaisesRegex(Refused, "Unexpected DNS"):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes or self.route.moves)
        outcome = self.continue_cut(self.source.host)
        self.assertTrue(outcome["changed"])
        self.assertEqual(self.route.moves, [(self.source.host, self.target.host)])
        self.assertEqual(self.target.writes, [False])
        self.assertEqual(self.summary()["phase"], "verified")
        with self.assertRaisesRegex(Refused, "Cannot resume"):
            self.continue_cut(self.target.host)

    def test_resume_lost_dns_reply_never_repeats_move(self):
        self.interrupt_dns()
        with self.assertRaisesRegex(Refused, "Unexpected DNS"):
            self.continue_cut(self.source.host)
        with self.assertRaisesRegex(Refused, "Confirm"):
            self.continue_cut("other.example.org")
        with patch.object(self.target, "verify_content", wraps=self.target.verify_content) as verify:
            result = self.continue_cut(self.target.host)
        verify.assert_called_once()
        self.assertEqual(result["writer"], self.target.host)
        self.assertEqual(result["incident"], self.records["fence"]["incident"])
        self.assertEqual(self.route.moves, [(self.source.host, self.target.host)])
        self.assertEqual(self.target.writes, [False])

    def test_resume_requires_fresh_identical_checkpoint_and_plan(self):
        self.interrupt_dns()
        with patch.dict(self.plan, {"manifests": 0}), self.assertRaisesRegex(Refused, "approval"):
            self.continue_cut(self.target.host)
        with patch("recover_region.time.time", return_value=self.plan["until"]):
            self.assertFalse(self.summary()["in_window"])
            with self.assertRaisesRegex(Refused, "expired"):
                self.continue_cut(self.target.host)
        for key, value in (("incident", "f" * 64), ("state", "f" * 64), ("watermark", 12)):
            with patch.dict(self.records["fence"], {key: value}), patch.dict(self.records["replica"], {key: value}), \
                    self.assertRaisesRegex(Refused, "checkpoint"):
                self.continue_cut(self.target.host)
        for witness in self.records:
            with patch.dict(self.records, {witness: None}), self.assertRaisesRegex(Refused, "checkpoint"):
                self.continue_cut(self.target.host)
        with patch("recover_region.time.time", return_value=self.plan["created"] + 31), \
                self.assertRaisesRegex(Refused, "Stale"):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)

    def test_resume_rechecks_fence_bytes_and_inventory(self):
        self.interrupt_dns()
        for key, value in (("admin", False), ("frozen", False), ("broken_probe", True), ("active", True)):
            with patch.object(self.target, key, value), self.assertRaises(Refused):
                self.continue_cut(self.target.host)
        with patch.dict(self.target.blobs, {next(iter(self.target.blobs)): b"bad"}), self.assertRaises(Refused):
            self.continue_cut(self.target.host)
        self.target.mutate = True
        with self.assertRaisesRegex(Refused, "inventory changed"):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)
        self.assertEqual(len(self.route.moves), 1)

    def test_routed_phase_cannot_return_to_old_writer(self):
        self.probe.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.run_cut()
        self.assertEqual(self.summary()["phase"], "routed")
        self.probe.side_effect = None
        with patch.object(self.route, "target", self.source.host):
            with self.assertRaisesRegex(Refused, "reverted"):
                self.continue_cut(self.source.host)
            with self.assertRaisesRegex(Refused, "Unexpected DNS"):
                self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)
        self.continue_cut(self.target.host)
        self.assertEqual(len(self.route.moves), 1)
        self.assertEqual(self.target.writes, [False])

    def test_irreversible_writer_intent_precedes_first_write(self):
        def crash(path, record):
            consume(path, record)
            if record["phase"] == "writer-intent":
                raise KeyboardInterrupt()

        with patch("recover_region.consume", side_effect=crash), self.assertRaises(KeyboardInterrupt):
            self.run_cut()
        self.assertEqual(self.summary()["phase"], "writer-intent")
        with self.assertRaisesRegex(Refused, "Cannot resume"):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)

    def test_storage_failure_blocks_writer_and_resume(self):
        def disk_failure(path, record):
            if record["phase"] == "writer-intent":
                with patch("recover_region.os.fsync", side_effect=OSError()):
                    consume(path, record)
            else:
                consume(path, record)

        with patch("recover_region.consume", side_effect=disk_failure), self.assertRaises(OSError):
            self.run_cut()
        with self.assertRaisesRegex(Refused, "Cannot resume"):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)

    def test_writer_intent_readback_precedes_writer_request(self):
        def torn_marker(path, record):
            consume(path, record)
            if record["phase"] == "writer-intent":
                path.write_bytes(b"{")

        with patch("recover_region.consume", side_effect=torn_marker), self.assertRaisesRegex(Refused, "Malformed"):
            self.run_cut()
        with self.assertRaisesRegex(Refused, "Malformed"):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)

    def test_resync_before_resume_and_check_after_approval(self):
        self.interrupt_dns()
        with patch("recover_region.sync_directory", side_effect=OSError()), self.assertRaises(OSError):
            self.continue_cut(self.target.host)
        self.assertEqual(self.summary()["phase"], "dns-intent")
        with patch.object(self.route, "current", side_effect=[self.target.host, self.source.host]), \
                self.assertRaisesRegex(Refused, "Unexpected authoritative DNS"):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)

    def test_failed_final_marker_refences_and_blocks_resume(self):
        def disk_failure(path, record):
            if record["phase"] == "verified":
                raise OSError()
            consume(path, record)

        with patch("recover_region.consume", side_effect=disk_failure), self.assertRaisesRegex(Refused, "Re-fenced"):
            self.run_cut()
        self.assertEqual(self.summary()["phase"], "writer-intent")
        with self.assertRaisesRegex(Refused, "Cannot resume"):
            self.continue_cut(self.target.host)
        self.assertEqual(self.target.writes, [False, True])

    def test_refuse_legacy_malformed_or_unsafe_journal(self):
        self.interrupt_dns()
        data = self.marker.read_bytes()
        legacy = json.loads(data)
        del legacy["phase"], legacy["checksum"]
        changed = json.loads(data)
        changed["checkpoint"]["watermark"] += 1
        for raw in (b"", b"null", b"{", b"x" * 16385, json.dumps(legacy).encode(),
                    json.dumps(changed).encode(), b'{"phase":"dns-intent",' + data[1:]):
            self.marker.write_bytes(raw)
            with self.assertRaises(Refused):
                self.continue_cut(self.target.host)
        self.marker.write_bytes(data)
        self.marker.chmod(0o640)
        with self.assertRaises(Refused):
            self.continue_cut(self.target.host)
        self.marker.chmod(0o600)
        other = self.root / "other"
        os.link(self.marker, other)
        with self.assertRaises(Refused):
            self.continue_cut(self.target.host)
        self.marker.unlink()
        self.marker.symlink_to(other)
        with self.assertRaises(Refused):
            self.continue_cut(self.target.host)
        self.marker.unlink()
        os.mkfifo(self.marker)
        with self.assertRaises(Refused):
            self.continue_cut(self.target.host)
        self.marker.unlink()
        self.marker.mkdir()
        with self.assertRaises(Refused):
            self.continue_cut(self.target.host)
        self.assertFalse(self.target.writes)

    def test_refuse_journal_gap_after_writer_intent(self):
        self.run_cut()
        self.target.frozen = True
        marker_path(self.policy, self.approval, "writer-intent").unlink()
        with self.assertRaisesRegex(Refused, "Incomplete"):
            self.continue_cut(self.target.host)
        self.assertEqual(self.target.writes, [False])

    def test_cli_inspection_is_local_and_resume_uses_only_standby(self):
        self.interrupt_dns()
        file = self.root / "reviewed.json"
        file.write_text(json.dumps(self.ticket))
        command = ["recover_region.py", "--route", "route", "--policy", "policy"]
        with patch("recover_region.Route.load", return_value=self.route), \
                patch.object(Policy, "load", return_value=self.policy), patch("builtins.print") as output, \
                patch("recover_region.connection", return_value=self.target) as auth:
            with patch("sys.argv", command + ["status", "--plan", str(file)]), \
                    patch.object(self.route, "current", side_effect=AssertionError()), \
                    patch("recover_region.evidence", side_effect=AssertionError()):
                main()
            self.assertEqual(json.loads(output.call_args.args[0])["phase"], "dns-intent")
            auth.assert_not_called()
            argv = command + ["resume", "--plan", str(file), "--apply", self.approval,
                              "--confirm", self.target.host]
            with patch("sys.argv", argv):
                with transition_lock(self.approval), self.assertRaisesRegex(Refused, "Another transition"):
                    main()
                self.assertFalse(self.target.writes)
                auth.reset_mock()
                main()
            auth.assert_called_once_with("TARGET", self.target.host)
        self.assertEqual(self.target.writes, [False])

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
        with self.assertRaisesRegex(Refused, "Cannot resume"):
            self.continue_cut(self.target.host)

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
