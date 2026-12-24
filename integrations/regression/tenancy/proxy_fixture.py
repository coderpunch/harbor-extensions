"""Loopback scheduler stub for disposable Harbor proxy cache projects."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import threading


@contextmanager
def scheduler():
    """Accept the required retention job registration without running a cleanup."""
    class Scheduler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if self.path != "/api/v1/jobs":
                return self.send_error(404)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 65536:
                    return self.send_error(400)
                if json.loads(self.rfile.read(size))["job"]["name"] != "SCHEDULER":
                    return self.send_error(400)
            except (KeyError, TypeError, ValueError):
                return self.send_error(400)
            response = json.dumps({"job": {"id": secrets.token_hex(16)}}).encode()
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    with HTTPServer(("127.0.0.1", 0), Scheduler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()
