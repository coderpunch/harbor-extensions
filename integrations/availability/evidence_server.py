#!/usr/bin/env python3
"""Publish fresh controller records on a private TLS listener. Never decide failover."""
import argparse
from http.server import BaseHTTPRequestHandler
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
from socketserver import TCPServer, ThreadingMixIn
import ssl
import stat
import sys
import threading
import time


LIMIT = 16 * 1024
REQUEST = re.compile(rb"GET /v1/harbor/(fence|replica)/([0-9a-f]{64})\?nonce=([0-9a-f]{64}) HTTP/1\.1\r\n")


def private_file(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}):
        raise ValueError("Expected a private file")


def private_directory(fd):
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Expected a private directory")


def distinct(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs) or "nonce" in obj:
        raise ValueError("Duplicate or reserved property")
    return obj


def record(directory, kind, plan, nonce):
    # All input names arrive via the fixed hex-only route. Anchor the file
    # open to the verified directory and refuse link and FIFO substitution.
    folder = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        private_directory(folder)
        name = plan + ".json"
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(fd)
            private_file(info)
            raw = os.read(fd, LIMIT + 1)
            current = os.stat(name, dir_fd=folder, follow_symlinks=False)
            if (len(raw) > LIMIT or len(raw) != info.st_size or not os.path.samestat(info, current)
                    or info.st_ctime_ns != current.st_ctime_ns):
                raise ValueError("Oversized or changing record")
        finally:
            os.close(fd)
    finally:
        os.close(folder)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct)
    if (not isinstance(data, dict) or data.get("kind") != kind or data.get("plan") != plan
            or type(data.get("observed")) is not int or not 0 <= int(time.time()) - data["observed"] <= 30):
        raise ValueError("Unexpected or stale record")
    # The nonce proves a fresh response, never a new observation.
    data["nonce"] = nonce
    body = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(body) > LIMIT:
        raise ValueError("Oversized response")
    return body


class Handler(BaseHTTPRequestHandler):
    # No request or error logging. Even a rejected URL can contain secrets.
    def log_message(self, *args):
        pass

    def send_error(self, code, *args, **kwargs):
        self.reply(code)

    def reply(self, code, body=b""):
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        if code != 204:
            self.send_header("Content-Length", str(len(body)))
        if body:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        match = REQUEST.fullmatch(self.raw_requestline)
        if not match or match[1].decode() != self.server.kind:
            return self.reply(404)
        if (len(self.headers.get_all("Host", [])) != 1 or not self.headers["Host"]
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
                or any(key in self.headers for key in ("Transfer-Encoding", "Authorization", "Cookie", "Expect"))):
            return self.reply(400)
        try:
            body = record(self.server.directory, self.server.kind, match[2].decode(), match[3].decode())
        except (OSError, ValueError, RecursionError):
            return self.reply(503)
        if body is None:
            return self.reply(204)
        self.reply(200, body)


class EvidenceServer(ThreadingMixIn, TCPServer):
    """One TLS origin, certificate and protected spool per witness role."""
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, kind, directory, cert, key):
        if kind not in ("fence", "replica"):
            raise ValueError("Unknown witness role")
        host = IPv4Address(address[0])
        if host.is_unspecified or host.is_multicast or not host.is_private:
            raise ValueError("Bind a private address")
        self.kind = kind
        self.directory = Path(directory)
        folder = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            private_directory(folder)
        finally:
            os.close(folder)
        private_file(Path(key).lstat())
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(cert, key, password=b"")
        self.capacity = threading.BoundedSemaphore(8)
        super().__init__(address, Handler)

    def process_request(self, request, address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.capacity.release()
            raise

    def finish_request(self, request, address):
        # Keep the handshake in a bounded worker so new clients can connect.
        try:
            request.settimeout(5)
            with self.tls.wrap_socket(request, server_side=True) as secure:
                super().finish_request(secure, address)
        except OSError:
            pass  # Close on handshake failure, timeout or disconnect.
        finally:
            self.capacity.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--kind", choices=("fence", "replica"), required=True)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--cert", required=True, type=Path)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Use an unprivileged service account")
    if not all(p.is_absolute() for p in (args.cert, args.key, args.directory)) or not 1024 <= args.port <= 65535:
        parser.error("Use absolute paths and an unprivileged port")
    try:
        with EvidenceServer((args.bind, args.port), args.kind, args.directory, args.cert, args.key) as server:
            server.serve_forever()
    except (OSError, ValueError):
        sys.exit("Cannot run evidence listener. Check files, permissions and private bind address")


if __name__ == "__main__":
    main()
