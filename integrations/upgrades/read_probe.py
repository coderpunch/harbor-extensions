"""Verify a selected private OCI digest through a pinned Harbor alias."""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
from urllib.parse import urlencode

import rollout as r
from switchover import DIGEST, MANIFEST_TYPES, NAME, require


class ReadProbe:
    def __init__(self, alias, repository, digest, user, password):
        parts = repository.split("/")
        require(2 <= len(parts) and len(repository) <= 255
                and all(NAME.fullmatch(name) and name not in (".", "..") for name in parts)
                and DIGEST.fullmatch(digest), "Invalid reader probe repository or digest")
        require(user and ":" not in user and password, "Missing reader probe credentials")
        self.alias, self.repository, self.digest = alias, repository, digest
        self.basic = "Basic " + base64.b64encode(user.encode() + b":" + password).decode()
        self.subject = hashlib.sha256(user.encode()).hexdigest()

    @classmethod
    def load(cls, path, alias):
        spec = r.read_json(path)
        require(set(spec) == {"alias", "repository", "digest"} and spec["alias"] == alias,
                "Reader probe must name the traffic alias")
        user = os.environ["HARBOR_READ_USER"]
        require(user.casefold() not in {"admin", os.environ["HARBOR_USER"].casefold(),
                                        os.environ["HARBOR_STANDBY_USER"].casefold()},
                "Use a separate pull-only principal for the reader probe")
        with r.private_file(Path(os.environ["HARBOR_READ_PASSWORD_FILE"])) as credential:
            password = credential.read(8193)
            require(len(password) <= 8192, "Reader probe credential too long")
        return cls(**spec, user=user, password=password.rstrip(b"\r\n"))

    def describe(self):
        return {"subjectSHA256": self.subject, "repositorySHA256": r.fingerprint(self.repository),
                "digest": self.digest}

    def included(self, contents):
        group = contents.get(self.repository.split("/")[0], {}).get(self.repository, {})
        require(self.digest in group, "Reader probe digest missing from reviewed inventory")

    def connect(self):
        return http.client.HTTPSConnection(self.alias, context=ssl.create_default_context(), timeout=10)

    def get(self, pin, path, auth, limit, denied=False):
        headers = {"Host": self.alias, "Accept": MANIFEST_TYPES, "Cache-Control": "no-cache"}
        if auth:
            headers["Authorization"] = auth
        conn = self.connect()
        try:
            conn.connect()
            require(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() == pin,
                    "Unexpected reader probe certificate")
            # http.client must never reconnect without another certificate check.
            conn.auto_open = False
            conn.request("GET", path, headers=headers)
            result = conn.getresponse()
            if denied:
                require(result.status in (401, 403), "Expected anonymous pull denial")
                return
            require(result.status == 200, "Reader probe request failed")
            data = result.read(limit + 1)
            require(len(data) <= limit, "Oversized reader probe response")
            return data
        finally:
            conn.close()

    def verify(self, pin):
        query = urlencode({"service": "harbor-registry", "scope": f"repository:{self.repository}:pull"})
        token_path = "/service/token?" + query
        manifest_path = "/v2/" + self.repository + "/manifests/" + self.digest

        def bearer(auth=None):
            data = self.get(pin, token_path, auth, 1024 * 1024)
            token = json.loads(data)["token"]
            require(isinstance(token, str) and token and token.isascii() and token.isprintable(),
                    "Invalid Harbor reader token")
            return "Bearer " + token

        self.get(pin, manifest_path, bearer(), 0, denied=True)
        data = self.get(pin, manifest_path, bearer(self.basic), 16 * 1024 * 1024)
        require("sha256:" + hashlib.sha256(data).hexdigest() == self.digest,
                "Reader probe manifest content changed")
