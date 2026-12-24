"""Offline checks for the HAProxy routing and health assertions."""
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402
from check import pool  # noqa: E402


def response(server, method, status, path="/v2/a/manifests/tag"):
    return SimpleNamespace(headers={pool.HEADER: server}, status_code=status,
                           request=SimpleNamespace(method=method, url="https://127.0.0.1" + path))


STATS = """# pxname,svname,status,check_status,check_code,
registry,FRONTEND,OPEN,,,
guests,a,UP,L7OK,200,
guests,b,UP,L7OK,200,
guests,BACKEND,UP,,,
"""


class Routing(unittest.TestCase):
    def test_private_frontend(self):
        config = pool.configuration(38000, 38001, 38002)
        self.assertIn("bind 127.0.0.1:38000 ssl crt local.pem", config)
        self.assertIn("stats socket unix@health.sock mode 600 level user", config)
        self.assertIn("retries 1", config)
        self.assertIn("option redispatch 1", config)
        self.assertEqual([line.strip() for line in config.splitlines() if "retry-on" in line],
                         ["retry-on conn-failure"])
        self.assertIn("http-check expect status 200", config)
        self.assertIn("server a 127.0.0.1:38001 check", config)
        self.assertIn("server b 127.0.0.1:38002 check", config)

    def test_invalid_ports(self):
        for bad in (80, 38001, 65536, "1234\nbind *:54"):
            with self.assertRaises(ValueError):
                pool.configuration(bad, 38001, 38002)

    def test_require_completed_application_checks(self):
        self.assertEqual(pool.status(STATS), {"a": "UP", "b": "UP"})
        for pending in ("UP,L4OK,", "UP,L7OK,302", "UP,INI,"):
            self.assertEqual(pool.status(STATS.replace("UP,L7OK,200", pending, 1))["a"], "pending")
        self.assertEqual(pool.status(STATS.replace("UP,L7OK,200", "DOWN,L4CON,", 1)),
                         {"a": "DOWN", "b": "UP"})

    def test_missing_or_duplicate(self):
        for bad in ("", STATS.replace("guests,b", "guests,z"), STATS.replace("guests,b", "guests,a")):
            with self.assertRaises(ValueError):
                pool.status(bad)

    def test_wait_observes_both(self):
        process = Mock()
        process.poll.return_value = None
        sequence = [{"a": "DOWN", "b": "DOWN"}, {"a": "DOWN", "b": "UP"}]
        probe = Mock()
        with patch.object(pool, "observe", side_effect=sequence), patch.object(pool.time, "sleep"):
            self.assertEqual(pool.wait(None, process, "DOWN", probe), "DOWN/UP")
        probe.assert_called_once_with()

    def test_deadline_and_failed_process(self):
        process = Mock()
        process.poll.return_value = None
        with patch.object(pool.time, "monotonic", side_effect=(1, 20)), self.assertRaises(RuntimeError):
            pool.wait(None, process, "UP")
        process.poll.return_value = 1
        with self.assertRaises(RuntimeError):
            pool.wait(None, process, "UP")

    def test_unattributed_or_missing_traffic(self):
        counts = pool.Traffic()
        with self.assertRaises(RuntimeError):
            counts.record(response("c", "GET", 200))
        for server in ("a", "b"):
            counts.record(response(server, "GET", 200))
            counts.record(response(server, "GET", 200, "/v2/a/blobs/sha256:0"))
            counts.record(response(server, "PUT", 401))
        counts.record(response("a", "PUT", 201))
        metrics = {"pull": {"completed": 2}, "push": {"completed": 2}}
        with self.assertRaises(RuntimeError):
            counts.verify(metrics)
        counts.record(response("b", "PUT", 201))
        self.assertEqual(counts.verify(metrics), {"a": {"push": 1, "pull": 1}, "b": {"push": 1, "pull": 1}})
        counts.record(response("b", "GET", 200))
        with self.assertRaises(RuntimeError):
            counts.verify(metrics)


class Failover(unittest.TestCase):
    def test_failure_label_redacts_paths_and_private_context(self):
        message = "GET /v2/private/repo/manifests/private-tag returned 500, expected 200"
        self.assertEqual(check.failure_label(RuntimeError(message)), "GET manifests HTTP 500, expected 200")
        self.assertEqual(check.failure_label(RuntimeError("private value")), "RuntimeError")
        self.assertEqual(check.failure_label(ValueError("private value")), "ValueError")
        self.assertEqual(check.failure_label(RuntimeError("blob mismatch")), "blob mismatch")

    def lose_primary(self, first, served=("b", "b", "b")):
        primary = Mock()
        primary.poll.return_value = None
        good = response("b", "GET", 200)
        good.content = b"manifest"

        def wait(work, process, state, probe=None):
            if probe is not None:
                probe()
            return state + "/UP"

        with patch.object(pool, "wait", side_effect=wait), \
                patch.object(check.run.session, "get", side_effect=[first, good]), \
                patch.object(check, "verify_image", return_value=served):
            return check.lose_primary(None, None, primary, "https://127.0.0.1", "test", good.content)

    def test_transient_outage_still_fails(self):
        for status in (502, 503, 504):
            with self.subTest(status=status), self.assertRaisesRegex(RuntimeError, "interruption"):
                self.lose_primary(response(None, "GET", status))

    def test_invalid_read_fails(self):
        for server, status, content in (("a", 200, b"manifest"), ("b", 200, b"wrong"),
                                        ("b", 401, b""), ("b", 302, b"")):
            first = response(server, "GET", status)
            first.content = content
            with self.subTest(server=server, status=status), self.assertRaisesRegex(RuntimeError, "Unexpected"):
                self.lose_primary(first)

    def test_every_blob_requires_surviving_backend(self):
        good = response("b", "GET", 200)
        good.content = b"manifest"
        with self.assertRaisesRegex(RuntimeError, "route mismatch"):
            self.lose_primary(good, served=("b", "a", "b"))


if __name__ == "__main__":
    unittest.main()
