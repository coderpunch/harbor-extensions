"""Offline model corpus and HTTPS fixtures for a disposable Jobservice."""
from collections import Counter
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import threading
from unittest.mock import patch
from urllib.parse import unquote, urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "registry"), str(HERE.parents[1] / "model-sync")]
from fixture import run  # noqa: E402
import model_sync as cli  # noqa: E402

MODEL = "test/tiny"
COMMIT = "c" * 40
REPO = "private/models/tiny"
HOST = "harbor.example.test"
DEST = HOST + "/" + REPO
INCLUDE = ["weights/*.gguf", "assets/*.json", "docs/*.md"]
EXCLUDE = ["*/retired/*", "weights/*/test?.gguf"]
SELECTED = {
    "assets/nested/model config.json": b'{"fixture":true}',
    "docs/README.md": b"Disposable model",
    "weights/a/b/tiny.gguf": b"GGUF" + bytes(range(256)),
}
SKIPPED = ["assets/retired/config.json", "weights/a/b/test1.gguf", "training/source.py"]
METADATA = f"/api/models/{MODEL}/revision/{COMMIT}?blobs=true"
DOWNLOAD = f"/{MODEL}/resolve/{COMMIT}/"


def entry(name, data):
    item = {"rfilename": name, "size": len(data)}
    if name.endswith(".gguf"):
        item["lfs"] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    else:
        blob = f"blob {len(data)}\0".encode() + data
        item["blobId"] = hashlib.sha1(blob, usedforsecurity=False).hexdigest()
    return item


def metadata():
    # Mix selected and excluded files in reverse order. The preview must sort them.
    files = SELECTED | dict.fromkeys(SKIPPED, b"ignored")
    return {"id": MODEL, "sha": COMMIT, "cardData": {"license": "mit"},
            "siblings": [entry(name, files[name]) for name in sorted(files, reverse=True)]}


def certificates(ca, key):
    # Private to this fixture. Only disposable processes receive this certificate.
    run.run("openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-sha256",
            "-days", "1", "-nodes", "-subj", "/CN=localhost", "-addext",
            f"subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:{HOST},DNS:huggingface.co",
            "-keyout", key, "-out", ca)


@contextmanager
def isolated_services(ca, key, origin, secret):
    """Terminate the synthetic Hub and tunnel only to our own local Harbor HTTPS."""
    host = urlsplit(origin)
    run.check(host.hostname == run.IP and host.port and host.scheme == "https", "expected local Core")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(ca, key)
    calls = Counter()
    catalog = metadata()

    class Quiet(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

    class Hub(Quiet):
        def do_GET(self):
            name = unquote(self.path)
            if self.headers.get("Host") != "huggingface.co" or self.headers.get("Authorization") != "Bearer " + secret:
                calls["unauthorized"] += 1
                return self.send_error(403)
            if name == METADATA:
                calls["metadata"] += 1
                response = json.dumps(catalog).encode()
            elif name.startswith(DOWNLOAD) and name[len(DOWNLOAD):] in SELECTED:
                file = name[len(DOWNLOAD):]
                calls[file] += 1
                response = SELECTED[file]
            else:
                calls["unexpected"] += 1
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    class Proxy(Quiet):
        def do_CONNECT(self):
            if self.path not in ("huggingface.co:443", HOST + ":443"):
                calls["other"] += 1
                return self.send_error(403)
            self.send_response_only(200)
            self.end_headers()
            self.connection.settimeout(15)
            if self.path == "huggingface.co:443":
                with tls.wrap_socket(self.connection, server_side=True) as incoming:
                    Hub(incoming, self.client_address, self.server)
                return
            # Keep the registry hostname and original end-to-end TLS handshake.
            # Never connect to an address chosen by the client.
            calls["registry"] += 1
            with socket.create_connection((run.IP, host.port), timeout=15) as remote:
                peers = {self.connection: remote, remote: self.connection}
                while True:
                    active, _, _ = select.select(list(peers), [], [], 15)
                    if not active:
                        return
                    for source in active:
                        data = source.recv(65536)
                        if not data:
                            return
                        peers[source].sendall(data)

    with ThreadingHTTPServer((run.IP, 0), Proxy) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{run.IP}:{server.server_port}", calls, catalog
        finally:
            server.shutdown()
            thread.join()


def preview(work, env, token):
    """Run the real preview CLI, then compute its expected OCI digest offline."""
    flags = [MODEL, DEST, "--revision", COMMIT, "--allow-license", "mit", "--hf-token-file", str(token)]
    for name, values in [("--include", INCLUDE), ("--exclude", EXCLUDE)]:
        for item in values:
            flags += [name, item]
    proc = subprocess.run([sys.executable, "-I", "-B", cli.__file__, *flags], check=True, env=env,
                          capture_output=True, timeout=20)
    review = json.loads(proc.stdout)
    approved = review["approved_manifest"]
    files = sorted((entry(k, v) for k, v in SELECTED.items()), key=lambda item: item["rfilename"])
    run.check(review["files"] == sorted(SELECTED) and review["bytes"] == sum(map(len, SELECTED.values()))
              and approved["licenses"] == ["mit"] and [f["path"] for f in approved["files"]] == sorted(SELECTED),
              "CLI selected incorrect model files or licenses")
    # No ORAS, credentials or network are needed for the reference layout.
    def local(path, _):
        run.check(path.startswith(DOWNLOAD), "unexpected CLI reference download")
        return io.BytesIO(SELECTED[unquote(path[len(DOWNLOAD):])])

    with patch.object(cli, "fetch", local):
        expected = cli.prepare(work / "reference", cli.parse_args(flags), COMMIT, ["mit"], files)
    return approved, expected
