"""Use a temporary local TLS service to exercise the production evidence client."""
from dataclasses import replace
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from witness import Endpoint, LIMIT, Refused

PLAN = "1" * 64
HOST = "witness.example.test"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.calls.append((self.path, self.headers))
        nonce = self.path.split("?nonce=")[-1]
        body = self.server.body.replace(b"@nonce", nonce.encode())
        self.send_response(self.server.code)
        for name, value in self.server.headers:
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)


class Witness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                        "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                        "-out", cert, "-keyout", key], capture_output=True, check=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        cls.server = server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.addClassCleanup(server.server_close)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(server.shutdown)
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        cls.endpoint = Endpoint(HOST, pin, server.server_port)
        cls.enterClassContext(patch.dict(os.environ, SSL_CERT_FILE=str(cert)))
        cls.enterClassContext(patch("socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", server.server_address)]))

    def setUp(self):
        self.server.code = 200
        self.server.calls = []
        self.server.body = b'{"nonce":"@nonce","epoch":17,"durable":true}'
        self.server.headers = [("Content-Type", "application/json; charset=utf-8"),
                               ("Content-Length", str(len(self.server.body) - 6 + 64))]

    def fetch(self):
        return self.endpoint.fetch("fence", PLAN)

    def rejected(self):
        with self.assertRaises(Refused) as caught:
            self.fetch()
        self.assertNotIn("sensitive", str(caught.exception))

    def test_both_paths_use_distinct_challenges_without_credentials(self):
        self.assertEqual(Endpoint(HOST, "a" * 64).describe(), {"host": HOST, "port": 443, "pin": "a" * 64})
        challenges = set()
        for role in ("fence", "replica"):
            fields = self.endpoint.fetch(role, PLAN)
            self.assertEqual(fields, {"epoch": 17, "durable": True})
            path, headers = self.server.calls[-1]
            self.assertRegex(path, rf"^/v1/harbor/{role}/{PLAN}\?nonce=[0-9a-f]{{64}}$")
            challenges.add(path.split("?nonce=")[1])
            self.assertEqual(headers["Host"], f"{HOST}:{self.server.server_port}")
            self.assertIn("no-store", headers["Cache-Control"])
            self.assertNotIn("Authorization", headers)
            self.assertNotIn("Cookie", headers)
        self.assertEqual(len(challenges), 2)

    def test_no_evidence(self):
        self.server.code, self.server.body, self.server.headers = 204, b"", []
        self.assertIsNone(self.fetch())
        self.server.headers = [("Content-Length", "1")]
        self.rejected()

    def test_host_pin_and_trust_all_required_before_sending_request(self):
        for endpoint in (replace(self.endpoint, host="other.example.test"),
                         replace(self.endpoint, pin="0" * 64)):
            with self.assertRaises(Refused):
                endpoint.fetch("replica", PLAN)
        with patch.dict(os.environ, SSL_CERT_FILE="/dev/null"):
            self.rejected()
        self.assertEqual(self.server.calls, [])

    def test_invalid_endpoints_and_paths(self):
        for args in ({"host": "https://user@example.test"}, {"host": "localhost"},
                     {"host": "127.0.0.1"}, {"host": "a.example.test\n"},
                     {"pin": "A" * 64}, {"pin": None}, {"port": True}, {"port": 65536}, {"port": 0}):
            with self.assertRaises(Refused):
                replace(self.endpoint, **args)
        for kind, plan in (("../fence", PLAN), ("fence", PLAN + "?"), ("replica", None), ("replica", "1")):
            with self.assertRaises(Refused):
                self.endpoint.fetch(kind, plan)
        self.assertEqual(self.server.calls, [])

    def test_no_redirect_or_status_fallback(self):
        self.server.headers.append(("Location", "/sensitive"))
        for status in (201, 302, 307, 403, 500):
            self.server.code = status
            self.rejected()
        self.assertEqual(len(self.server.calls), 5)

    def test_reject_bad_or_ambiguous_framing(self):
        for headers in ([("Content-Length", "700")], [("Content-Length", "bogus")],
                        [("Content-Type", "text/html")], [("Content-Encoding", "gzip")],
                        [("Transfer-Encoding", "chunked")]):
            self.server.headers.extend(headers)
            self.rejected()
            self.server.headers.pop()
        self.server.headers.pop()
        self.rejected()
        self.server.headers.append(("Content-Length", "700"))
        self.rejected()
        self.server.headers.pop()
        self.server.headers.append(("Transfer-Encoding", "chunked"))
        body = self.server.body.replace(b"@nonce", b"A" * 64)
        self.server.body = f"{len(body):x}\r\n".encode() + self.server.body + b"\r\n0\r\n\r\n"
        self.assertTrue(self.fetch()["durable"])

    def test_invalid_json_replay_and_response_limits(self):
        for body in (b'{"nonce":"@nonce","token":"sensitive","token":"sensitive"}',
                     b'{"nonce":"@nonce","proof":{"a":1,"a":2}}',
                     b'{"nonce":"@nonce","value":NaN}', b'{"nonce":"@nonce","value":1e900}',
                     b'{"nonce":"@nonce","value":"\\ud900"}', b'{"nonce":"@nonce","value":"\xff"}',
                     b'{"nonce":"sensitive"}', b'{"nonce":"@nonce","nonce":"@nonce"}',
                     b'{"nonce":"@nonce"} trailing', b"[]", b"{}", b"{",
                     b'{"nonce":"@nonce"}' + b" " * LIMIT):
            self.server.body = body
            self.server.headers[1] = ("Content-Length", str(len(body.replace(b"@nonce", b"A" * 64))))
            self.rejected()

    def test_slow_witness_response(self):
        with patch("witness.time.monotonic", side_effect=[0.0, 9.0]):
            self.rejected()


if __name__ == "__main__":
    unittest.main()
