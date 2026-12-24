"""Deterministic tests of local endpoint selection and workload failure gates."""
from contextlib import ExitStack
from pathlib import Path
import sys
import unittest
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402
from dispatch import LOOPBACK, Pool  # noqa: E402


class PoolTest(unittest.TestCase):
    def setUp(self):
        self.pool = Pool()
        self.pool.route(1001, 1002)

    def test_targets_are_distinct_local_ports(self):
        for ports in ((), (0,), (-1,), (1001, 1001), (65536,)):
            with self.assertRaises(ValueError):
                self.pool.route(*ports)

    @patch("dispatch.socket.create_connection")
    def test_round_robin(self, start):
        for _ in range(4):
            self.pool.connect()
        self.assertEqual(start.call_args_list, [call((LOOPBACK, 1001), timeout=15),
                                                call((LOOPBACK, 1002), timeout=15)] * 2)
        self.assertEqual(check.connection_counts(self.pool, [1001, 1002]), [2, 2])

    @patch("dispatch.socket.create_connection")
    def test_refused_backend_stays_out(self, start):
        start.side_effect = [ConnectionRefusedError(), "B1", "B2", "B3"]
        self.assertEqual([self.pool.connect() for _ in range(3)], ["B1", "B2", "B3"])
        self.assertEqual(self.pool.counts(), ({1002: 3}, {1001: 1}))
        with self.assertRaises(RuntimeError):
            check.connection_counts(self.pool, [1002])

    @patch("dispatch.socket.create_connection")
    def test_all_unavailable(self, start):
        start.side_effect = ConnectionRefusedError()
        for _ in range(2):
            with self.assertRaises(ConnectionRefusedError):
                self.pool.connect()
        self.assertEqual(start.call_count, 2)
        self.assertEqual(self.pool.counts(), ({}, {1001: 1, 1002: 1}))

    @patch("dispatch.socket.create_connection")
    def test_no_replay_on_other_connection_errors(self, start):
        for error in (TimeoutError(), ConnectionResetError()):
            start.side_effect = error
            with self.assertRaises(type(error)):
                self.pool.connect()
        self.assertEqual(start.call_count, 2)
        self.assertEqual(self.pool.counts(), ({}, {}))

    @patch("dispatch.socket.create_connection")
    def test_missing_replica_cannot_pass(self, start):
        self.pool.connect()
        with self.assertRaises(RuntimeError):
            check.connection_counts(self.pool, [1001, 1002])

    def test_unexpected_backend_counts_are_rejected(self):
        # One writer makes five requests per image and two pulls need six.
        expected = 11 * check.PROFILE.projects * check.PROFILE.rounds
        half = expected // 2
        check.confirm_balance([expected], check.PROFILE)
        check.confirm_balance([half, half], check.PROFILE)
        for counts in ([expected + 1], [half, half - 1], [half + 5, half - 5]):
            with self.assertRaises(RuntimeError):
                check.confirm_balance(counts, check.PROFILE)

    def test_mixed_traffic_gates_propagate(self):
        report = {"phases": {}}
        with ExitStack() as stack:
            stack.enter_context(patch.object(check.scale, "mixed", return_value=({}, 42)))
            stack.enter_context(patch.object(check.scale, "summarize", return_value=({}, ["pull_p95"])))
            stack.enter_context(patch.object(check, "connection_counts", return_value=[50, 50]))
            with self.assertRaisesRegex(RuntimeError, "budget"):
                check.measure(report, "dual", [None] * check.PROFILE.projects, self.pool, 1001, 1002)
        self.assertEqual(report["phases"]["dual"]["violations"], ["pull_p95"])


if __name__ == "__main__":
    unittest.main()
