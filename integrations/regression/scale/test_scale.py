"""Exercise the performance gates independently of the runner or a live clock."""
from pathlib import Path
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check import PROFILES, mixed, summarize  # noqa: E402


class Gates(unittest.TestCase):
    def setUp(self):
        self.profile = PROFILES["smoke"]
        self.samples = {"push": [100] * 20, "pull": [10] * 40}

    def test_nearest_rank_and_limits(self):
        self.samples["push"][0] = 5000
        self.samples["push"][1] = self.profile.max_push_p95_ms
        result, violations = summarize(self.samples, 15, self.profile)
        self.assertEqual(violations, [])
        self.assertEqual(result["push"]["p95_ms"], 1500)
        self.assertEqual(result["push"]["p99_ms"], 5000)
        self.assertEqual(result["operations_per_second"], 4)
        self.assertEqual(result["payload_mib_per_second"], 0.25)

    def test_slow_requests_and_throughput_are_independent(self):
        self.samples["push"][:2] = [1501] * 2
        self.samples["pull"][:3] = [1001] * 3
        _, violations = summarize(self.samples, 15.0001, self.profile)
        self.assertEqual(violations, ["push_p95", "pull_p95", "throughput"])

    def test_missed_deadline_is_reported(self):
        _, violations = summarize(self.samples, self.profile.deadline_seconds + 1, self.profile)
        self.assertIn("deadline", violations)

    def test_incomplete_work_is_never_a_pass(self):
        self.samples["pull"].pop()
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            summarize(self.samples, 1, self.profile)

    def test_worker_error_breaks_round_barrier(self):
        class FailedWriter:
            def push(self, *args):
                raise RuntimeError("upload failed")

            def pull(self, *args, **kwargs):
                pass

        worker = FailedWriter()
        tenant = ("project/app", worker, worker, [None] * (self.profile.rounds + 1))
        with self.assertRaises((RuntimeError, threading.BrokenBarrierError)):
            mixed([tenant] * self.profile.projects, self.profile)


if __name__ == "__main__":
    unittest.main()
