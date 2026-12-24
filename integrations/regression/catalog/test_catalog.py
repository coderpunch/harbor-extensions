"""Regression gate tests with in-memory inputs. No registry or network required."""
from contextlib import ExitStack
from pathlib import Path
import sys
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402


def result(entries, total):
    response = Mock(headers={"X-Total-Count": str(total)})
    response.json.return_value = entries
    return response


class CatalogTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.client = check.Worker(stack, "https://127.0.0.1", "/unused", monotonic() + 30, Event())
        self.client.get = Mock(side_effect=AssertionError("unexpected API request"))
        self.client.registry.call = Mock()
        self.project = check.Project("alpha", ("robot", "private"), ("writer", "private"))
        self.repo = check.Repository(self.project, "image", [(b"manifest",)], {"reader": "red", "writer": "blue"})

    def test_cover_every_tenant_in_probe_and_every_tag_in_each_pass(self):
        for profile in check.PROFILES.values():
            self.assertEqual(check.WORKERS % profile.projects, 0)
            self.assertGreater(profile.repositories_per_project, check.PAGE_SIZE)
            self.assertLessEqual(profile.tags, check.PAGE_SIZE)
            self.assertEqual(check.PROBES % (2 * profile.tags), 0)

    def test_pagination_order_count_and_partial_last_page(self):
        expected = [(f"alpha/image-{i}", i) for i in range(check.PAGE_SIZE + 1)]
        rows = [dict(name=name, artifact_count=n) for name, n in expected]

        def pages(first, second, total=len(rows)):
            self.client.get.side_effect = [result(first, total), result(second, total)]
            self.client.pages(self.project, "repositories", "", expected)

        pages(rows[:-1], rows[-1:])
        self.assertEqual(self.client.get.call_count, 2)
        self.assertEqual(self.client.get.call_args.args[-1],
                         {"page": 2, "page_size": check.PAGE_SIZE, "sort": "name"})
        with self.assertRaisesRegex(RuntimeError, "contents"):
            pages(rows[:-1], rows[:1])
        with self.assertRaisesRegex(RuntimeError, "contents"):
            pages(rows[:-1], [])
        with self.assertRaisesRegex(RuntimeError, "total"):
            pages(rows[:-1], rows[-1:], len(rows) - 1)

    def test_digest_tag_and_multiplicity(self):
        def inspect(digest, *tags):
            record = {"tags": [{"name": t} for t in tags], "digest": digest}
            self.client.get.side_effect = [result([record], 1)]
            self.client.artifacts(self.repo)

        expected = check.scale.digest(b"manifest")
        inspect(expected, "v0")
        for digest, tags in [("stale", ["v0"]), (expected, ["v1"]), (expected, []), (expected, ["v0", "extra"])]:
            with self.assertRaises(RuntimeError):
                inspect(digest, *tags)

    def test_isolation_uses_other_project_and_checks_both_apis(self):
        other = check.Repository(check.Project("beta", (), ()), "image")
        self.client.get.side_effect = None
        self.client.deny(self.repo, other)
        self.assertEqual(self.client.get.call_args_list, [
            call("/api/v2.0/projects/beta/repositories", self.project.reader, status=403),
            call("/api/v2.0/projects/beta/repositories/image/artifacts", self.project.reader, status=403)])
        self.assertEqual(self.client.registry.call.call_args_list, [
            call("beta/image/manifests/v0", self.client.deadline, status=401),
            call("alpha/image/blobs/uploads/", self.client.deadline, "POST", 401, b""),
            call("beta/image/blobs/uploads/", self.client.deadline, "POST", 401, b"")])
        self.assertNotIn("private", repr(self.repo))
        self.assertNotIn("red", repr(self.repo))
        with self.assertRaisesRegex(RuntimeError, "isolation"):
            self.client.deny(self.repo, self.repo)

    def test_expired_deadline_and_worker_cancellation(self):
        self.client.deadline = monotonic() - 1
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            self.client.pull(self.repo, 0)
        self.client.deadline = monotonic() + 30
        self.client.stop.set()
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            self.client.push(self.repo, 0)
        self.client.registry.call.assert_not_called()

    def test_parallel_failure_propagates(self):
        def fail(client, lane):
            if lane == 0:
                raise RuntimeError("client rejected")

        with self.assertRaisesRegex(RuntimeError, "client rejected"):
            check.parallel("", "/unused", monotonic() + 30, fail)

    def test_nearest_rank_and_payload_rate(self):
        samples = {"pull": list(range(100, 0, -1)), "large_push": [10], "grant": [1, 2]}
        counts = {k: len(v) for k, v in samples.items()}
        summary = check.summarize(samples, 2, counts, 1, 4)
        self.assertEqual(summary["violations"], [])
        self.assertEqual(summary["pull"], {"completed": 100, "max_ms": 100, "p50_ms": 50, "p95_ms": 95, "p99_ms": 99})
        self.assertEqual(summary["operations_per_second"], 51.5)
        self.assertEqual(summary["payload_mib"], 4 + 100 * 16 / 1024)

    def test_thresholds_do_not_round_before_checking(self):
        for kind, limit in check.MAX_P95_MS.items():
            counts = {kind: 1}
            accepted = check.summarize({kind: [limit]}, 1, counts, 1, 4)
            self.assertEqual(accepted["violations"], [])
            slow = check.summarize({kind: [limit + 0.0001]}, 1.0001, counts, 1, 4)
            self.assertEqual(slow["violations"], ["throughput", kind + "_p95"])

    def test_missing_and_invalid_samples(self):
        for samples in ({"pull": []}, {"artifacts": [1]}, {"pull": [float("nan")]}, {"pull": [-1]}):
            with self.assertRaises(RuntimeError):
                check.summarize(samples, 1, {"pull": 1}, 1, 4)

    @patch("check.scale.image", return_value=(b"unused",))
    @patch("check.provision")
    def test_complete_profiles_check_all_pages_and_declared_transfer_volume(self, provision, _image):
        # Exercise the real phase scheduling and counting without creating the
        # services. Simulate transport operations at one millisecond apiece.
        class Recorder:
            def __init__(self):
                self.samples = check.defaultdict(list)

            def record(self, kind, count=1):
                self.samples[kind].extend([1] * count)

            def populate(self, repo):
                self.record("grant", 2)
                self.record("push", len(repo.images))

            def artifacts(self, repo):
                self.pages(repo.project, "artifacts", "", repo.images)

            def pages(self, project, kind, path, entries):
                self.record(kind, len(entries[::check.PAGE_SIZE]))

            def push(self, repo, index, large):
                self.record("large_push" if large else "push")

            def pull(self, repo, index, large=False, by_digest=False):
                self.record("large_pull" if large else "pull")

            def deny(self, own, other):
                denials.append((own.project.name, other.project.name))

        def parallel(origin, ca, deadline, task):
            client = Recorder()
            for lane in range(check.WORKERS):
                task(client, lane)
            return client.samples, 1

        for name, artifacts, pulls, mib in [("weekly", 1040, 1568, 232), ("extended", 8208, 8736, 648)]:
            profile = check.PROFILES[name]
            projects = [check.Project(str(i), (), ()) for i in range(profile.projects)]
            provision.return_value = [check.Repository(p, str(i)) for i in range(profile.repositories_per_project)
                                      for p in projects]
            report = {"phases": {}}
            denials = []
            with patch("check.parallel", side_effect=parallel):
                check.exercise("", "", "", profile, report, monotonic() + 30)
            phases = report["phases"].values()
            self.assertEqual(report["verified"]["artifacts"], artifacts)
            self.assertEqual(len(set(denials)), profile.projects)
            self.assertTrue(all(a != b for a, b in denials))
            self.assertEqual(sum(p.get(k, {}).get("completed", 0)
                                 for p in phases for k in ("pull", "large_pull")), pulls)
            self.assertEqual(sum(p["payload_mib"] for p in phases), mib)

    @patch("check.scale.image", return_value=())
    @patch("check.provision")
    @patch("check.parallel", return_value=({"grant": [1] * 32, "push": [6000] * 64}, 10))
    def test_slow_phase_stops_the_trial(self, _parallel, provision, _image):
        provision.return_value = [check.Repository(self.project, str(i)) for i in range(check.WORKERS)]
        report = {"phases": {}}
        with self.assertRaisesRegex(RuntimeError, "budget"):
            check.exercise("", "", "", check.PROFILES["weekly"], report, monotonic() + 30)
        self.assertEqual(report["stage"], "seed")
        self.assertEqual(report["phases"]["seed"]["violations"], ["push_p95"])


if __name__ == "__main__":
    unittest.main()
