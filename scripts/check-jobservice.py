"""Run the packaged binary through config fetch and flag handling, without a live Core."""
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class Core(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/api/v2.0/internalconfig":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"auth_mode":{"value":"db_auth","editable":false}}')


with HTTPServer(("127.0.0.1", 0), Core) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    response = subprocess.run(
        [*sys.argv[1:], "-help"],
        capture_output=True,
        timeout=15,
        env={"CORE_URL": f"http://127.0.0.1:{server.server_port}", "JOBSERVICE_SECRET": "fixture"},
    )
    server.shutdown()
    if response.returncode or b"-c string" not in response.stderr:
        sys.exit("Jobservice did not load its isolated Core configuration and display usage")
