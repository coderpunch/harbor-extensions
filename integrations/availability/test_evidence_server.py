"""Pair the witness client and read-only TLS adapters on loopback."""
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from evidence_server import EvidenceServer, LIMIT
from witness import Endpoint, Refused


def publish(folder, plan, data):
    """Test controller writes its own observation without exposing a partial file."""
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as temp:
        temp.write(data if isinstance(data, bytes) else json.dumps(data).encode())
    os.replace(temp.name, folder / (plan + ".json"))


@contextmanager
def publishers():
    """Private fixtures. Only the two witness names resolve to these ports."""
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        trust = base / "ca.pem"
        endpoints, spools, addresses = {}, {}, {}
        for kind in ("fence", "replica"):
            host = kind + ".example.test"
            cert, key = base / (kind + ".crt"), base / (kind + ".key")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
                            "-out", cert, "-keyout", key], capture_output=True, check=True)
            key.chmod(0o600)
            with trust.open("ab") as out:
                out.write(cert.read_bytes())
            spools[kind] = base / kind
            spools[kind].mkdir(mode=0o700)
            server = stack.enter_context(EvidenceServer(("127.0.0.1", 0), kind, spools[kind], cert, key))
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            addresses[host] = server.server_address
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            endpoints[kind] = Endpoint(host, pin, server.server_address[1])

        original = socket.getaddrinfo

        def local(host, port, *args, **kwargs):
            if host in addresses:
                if addresses[host][1] != port:
                    raise AssertionError("Unexpected witness port")
                return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", addresses[host])]
            return original(host, port, *args, **kwargs)

        stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(trust)))
        stack.enter_context(patch("socket.getaddrinfo", new=local))
        yield endpoints, spools


PLAN = "a" * 64
ROUTE = f"/v1/harbor/fence/{PLAN}?nonce=" + "c" * 64


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.endpoints, cls.spools = cls.enterClassContext(publishers())

    def setUp(self):
        self.sample = dict(kind="fence", plan=PLAN, observed=int(time.time()), generation=5)
        self.path = self.spools["fence"] / (PLAN + ".json")
        self.path.unlink(missing_ok=True)

    def get(self, path=ROUTE, method="GET", headers=None):
        endpoint = self.endpoints["fence"]
        conn = http.client.HTTPSConnection(endpoint.host, endpoint.port, timeout=5)
        try:
            conn.request(method, path, headers=headers or {})
            with conn.getresponse() as response:
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
                return response.status, response.read()
        finally:
            conn.close()

    def test_endpoints(self):
        for role, endpoint in self.endpoints.items():
            self.assertIsNone(endpoint.fetch(role, "b" * 64))
            record = dict(self.sample, kind=role)
            publish(self.spools[role], PLAN, record)
            self.assertEqual(endpoint.fetch(role, PLAN), record)
            updated = dict(record, generation=8)
            publish(self.spools[role], PLAN, updated)
            self.assertEqual(endpoint.fetch(role, PLAN), updated)
            with self.assertRaises(Refused):
                endpoint.fetch("replica" if role == "fence" else "fence", PLAN)

    def test_echo_challenge_without_refreshing_observation(self):
        record = dict(self.sample, observed=int(time.time()) - 12)
        publish(self.spools["fence"], PLAN, record)
        status, body = self.get()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), dict(record, nonce="c" * 64))
        self.assertEqual(json.loads(self.path.read_text()), record)

    def test_exact_get_only(self):
        publish(self.spools["fence"], PLAN, self.sample)
        for path in (ROUTE + "&a=b", "/" + ROUTE, ROUTE[:-1], ROUTE.replace(PLAN, "A" * 64),
                     ROUTE.replace(PLAN, "../" + PLAN), ROUTE.replace("nonce", "secret")):
            with self.subTest(path=path):
                self.assertEqual(self.get(path), (404, b""))
        for method in ("POST", "PUT", "DELETE", "HEAD"):
            status, body = self.get(method=method)
            self.assertGreaterEqual(status, 400)
            self.assertFalse(body)
        for name in ("Transfer-Encoding", "Authorization", "Cookie"):
            self.assertEqual(self.get(headers={name: "secret"}), (400, b""))
        self.assertEqual(json.loads(self.path.read_text()), self.sample)

    def test_refuse_invalid_evidence(self):
        raw = json.dumps(self.sample).encode()[:-1]
        bad = [b"", b"[0]", b"\xff", b"{" + b"x" * LIMIT, raw + b', "plan":"other"}',
               raw + b', "other": NaN}', raw + b', "other": 1e999}', raw + b', "s":"\\ud800"}',
               dict(self.sample, plan="b" * 64), dict(self.sample, kind="replica"),
               dict(self.sample, nonce="x"), dict(self.sample, observed=True),
               dict(self.sample, observed=int(time.time()) + 60),
               dict(self.sample, observed=int(time.time()) - 31)]
        for index, data in enumerate(bad):
            with self.subTest(index=index):
                publish(self.spools["fence"], PLAN, data)
                self.assertEqual(self.get(), (503, b""))
                with self.assertRaises(Refused):
                    self.endpoints["fence"].fetch("fence", PLAN)

    def test_require_private_files(self):
        publish(self.spools["fence"], PLAN, self.sample)
        self.path.chmod(0o640)
        self.assertEqual(self.get(), (503, b""))
        self.path.chmod(0o600)
        self.path.parent.chmod(0o750)
        try:
            self.assertEqual(self.get(), (503, b""))
        finally:
            self.path.parent.chmod(0o700)
        extra = self.path.with_suffix(".extra")
        os.link(self.path, extra)
        self.assertEqual(self.get(), (503, b""))
        self.path.unlink()
        self.path.symlink_to(extra)
        self.assertEqual(self.get(), (503, b""))
        self.path.unlink()
        os.mkfifo(self.path)
        self.assertEqual(self.get(), (503, b""))

    def test_server_configuration(self):
        root = self.path.parent.parent
        key, cert = root / "fence.key", root / "fence.crt"
        for address, kind in (("0.0.0.0", "fence"), ("127.0.0.1", "other")):
            with self.assertRaises(ValueError):
                EvidenceServer((address, 0), kind, self.path.parent, cert, key)
        key.chmod(0o644)
        try:
            with self.assertRaises(ValueError):
                EvidenceServer(("127.0.0.1", 0), "fence", self.path.parent, cert, key)
        finally:
            key.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
