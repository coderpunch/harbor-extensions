"""Minimal TLS client shared by availability commands. Never print a response body."""
import base64
import http.client
import json
import os
from pathlib import Path
import ssl
import sys

from values import hostname


class Refused(Exception):
    """A safe diagnostic that contains no endpoint credentials or HTTP response body."""


class Harbor:
    def __init__(self, host, user, password_file):
        if not hostname(host):
            raise Refused("Expected a DNS hostname")
        password = password_file.read_bytes().rstrip(b"\r\n")
        if not user or ":" in user or not password:
            raise Refused("Invalid API user or empty password file")
        self.host = host
        self.auth = base64.b64encode(user.encode() + b":" + password).decode()

    def connect(self):
        return http.client.HTTPSConnection(self.host, context=ssl.create_default_context(), timeout=20)

    def __call__(self, path, method="GET", body=None):
        # No redirects, proxy configuration, cookies or credential-bearing URLs.
        conn = self.connect()
        try:
            headers = {"Authorization": "Basic " + self.auth, "Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, "/api/v2.0" + path, json.dumps(body) if body else None, headers)
            response = conn.getresponse()
            if response.status != (201 if method == "POST" else 200):
                raise Refused(f"Harbor returned HTTP {response.status} for {method}")
            if method == "GET":
                return json.load(response)
        finally:
            conn.close()


def run(host, command, args):
    try:
        api = Harbor(host, os.environ["HARBOR_USER"], Path(os.environ["HARBOR_PASSWORD_FILE"]))
        return command(api, **vars(args))
    except Refused as exc:
        sys.exit(str(exc))
    except (KeyError, OSError, ValueError, TypeError, AttributeError, http.client.HTTPException):
        sys.exit("Check HARBOR_USER, HARBOR_PASSWORD_FILE, TLS trust and JSON inputs or API response")
