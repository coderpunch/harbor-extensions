# SPDX-License-Identifier: Apache-2.0
"""Narrow Harbor TLS client. All remote paths are relative to one pinned origin."""

import base64
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
import re
import ssl
import stat
from urllib.parse import quote, urlencode, urlsplit

COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
INDEXES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
IMAGES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
ACCEPT = ", ".join(INDEXES + IMAGES)
MAX_DOCUMENT = 8 << 20
MAX_BLOB = 8 << 30


class Refused(Exception):
    """Safe to print without including secrets or remote error text."""


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def parse(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(pairs) == len(obj), "Duplicate JSON key")
        return obj

    return json.loads(raw, object_pairs_hook=unique)


def document(raw):
    result = parse(raw)
    require(isinstance(result, dict), "Expected JSON object")
    return result


def private_auth(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_size <= 65536,
                "Use a private, operator-owned regular credentials file (0400 or 0600)")
        obj = document(f.read(65536))
    require(obj.keys() == {"username", "password"}
            and all(isinstance(v, str) and v and v.isprintable() for v in obj.values())
            and ":" not in obj["username"], "Expected username and password fields")
    auth = (obj["username"] + ":" + obj["password"]).encode()
    return obj["username"], "Basic " + base64.b64encode(auth).decode()


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def authority(origin):
    host = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    require(re.fullmatch(rf"https://{host}(?:[.]{host})*(?::[1-9][0-9]{{0,4}})?", origin),
            "Expected https://hostname with optional port")
    if ":" in origin[8:]:
        require(int(origin.rsplit(":", 1)[1]) <= 65535, "Invalid port")
    return urlsplit(origin).netloc


def artifact(repo, reference):
    project, suffix = repo.split("/", 1)
    name = quote(quote(suffix, safe=""), safe="")
    return f"/api/v2.0/projects/{project}/repositories/{name}/artifacts/{reference}"


def upload_path(origin, prefix, location, digest):
    # No external redirects, alternate hosts, arbitrary requests or pre-set digests.
    require(location and location.isascii() and location.isprintable(), "Invalid upload location")
    url = urlsplit(location)
    require((not url.scheme and not url.netloc or url.scheme + "://" + url.netloc == origin)
            and url.path.startswith(prefix) and re.fullmatch(r"[a-zA-Z0-9_-]+", url.path[len(prefix):])
            and not url.fragment and (not url.query or re.fullmatch(r"_state=[A-Za-z0-9_%=-]+", url.query)),
            "Unexpected upload destination")
    return url.path + "?" + (url.query + "&" if url.query else "") + "digest=" + digest


def payload(token):
    # This is only an early consistency check. Harbor authenticates each request.
    pieces = token.split(".")
    require(len(pieces) == 3, "Expected Harbor registry grant")
    return document(base64.urlsafe_b64decode(pieces[1] + "==="))


def read_body(response):
    raw = response.read(MAX_DOCUMENT + 1)
    require(len(raw) <= MAX_DOCUMENT, "Oversize API response or manifest")
    return raw


class Harbor:
    def __init__(self, origin, auth, ca=None):
        self.origin = origin
        self.host = authority(origin)
        self.user, self.basic = private_auth(auth)
        trust = ca.read_bytes() if ca else None
        require(trust is None or trust, "Empty trust bundle")
        self.context = ssl.create_default_context(cadata=trust.decode("ascii") if trust else None)
        self.identity = {"origin": origin, "user": self.user, "ca": sha(trust) if trust else "system"}

    @contextmanager
    def request(self, method, path, *, bearer=None, expected=(200,), accept="application/json",
                content="application/json", data=None, size=None):
        headers = {"Authorization": "Bearer " + bearer if bearer else self.basic,
                   "Accept": accept, "User-Agent": "harbor-linked-replication/1",
                   "X-Is-Resource-Name": "true"}
        if data is not None:
            headers.update({"Content-Type": content, "Content-Length": str(size if size is not None else len(data))})
        conn = http.client.HTTPSConnection(self.host, context=self.context, timeout=60)
        try:
            conn.request(method, path, body=data, headers=headers)
            with conn.getresponse() as res:
                require(res.status in expected, f"Harbor {method} {path.split('?', 1)[0]} returned HTTP {res.status}")
                yield res
        finally:
            conn.close()

    def project(self, name):
        with self.request("GET", "/api/v2.0/projects/" + name) as res:
            item = document(read_body(res))
        require(item["name"] == name and type(item["project_id"]) is int and item["project_id"] > 0,
                "Harbor project name or ID mismatch")
        return {"id": item["project_id"], "public": item["metadata"]["public"],
                "proxy": item.get("registry_id", 0) != 0}

    def pages(self, path, artifacts=False):
        total, seen = None, set()
        page = 1
        while True:
            query = f"?page={page}&page_size=100&sort=id"
            if artifacts:
                query += "&with_tag=true"
            expected = (200, 404) if artifacts and page == 1 else (200,)
            with self.request("GET", path + query, expected=expected) as res:
                if res.status == 404:
                    return
                count = int(res.getheader("X-Total-Count"))
                require(0 <= count <= 4096 and total in (None, count), "Unstable or oversized listing")
                total = count
                rows = parse(read_body(res))
                if rows is None:
                    rows = []
            require(isinstance(rows, list) and len(rows) == min(100, count - len(seen)),
                    "Incomplete listing")
            for row in rows:
                require(type(row["id"]) is int and row["id"] > 0 and row["id"] not in seen,
                        "Duplicate or invalid inventory record")
                seen.add(row["id"])
                yield row
            if len(seen) == total:
                return
            page += 1

    def repositories(self, project):
        for row in self.pages(f"/api/v2.0/projects/{project}/repositories"):
            require(row["name"].startswith(project + "/"), "Unexpected project in repository inventory")
            yield row["name"].split("/", 1)[1]

    def tags(self, repo):
        seen = set()
        for row in self.pages(artifact(repo, "").rstrip("/"), artifacts=True):
            for tag in row.get("tags") or []:
                value = tag["name"]
                require(TAG.fullmatch(value) and value not in seen, "Duplicate or invalid tag in inventory")
                seen.add(value)
                require(len(seen) <= 1024, "Too many tags, select an explicit subset")
                yield value

    def resolve(self, repo, tag):
        # The Harbor management API always describes the project's own content.
        with self.request("GET", artifact(repo, tag), expected=(200, 404)) as res:
            if res.status == 404:
                return None
            digest = document(read_body(res))["digest"]
        require(DIGEST.fullmatch(digest), "Expected SHA-256 artifact digest")
        return digest

    def grant(self, repo, *, write=False, links=None):
        actions = "pull,push" if write else "pull"
        query = urlencode({"service": "harbor-registry", "scope": f"repository:{repo}:{actions}"})
        with self.request("GET", "/service/token?" + query) as res:
            token = document(read_body(res))["token"]
        claims = payload(token)
        require(any(a.get("type") == "repository" and a.get("name") == repo
                    and set(actions.split(",")) <= set(a.get("actions") or [])
                    for a in claims.get("access") or []), f"Insufficient {actions} grant for {repo}")
        if links is not None:
            require((claims.get("cp_links") or {}).get(repo) == links,
                    "Linked grants differ from the supplied graph or a project is unreadable")
        return token

    def manifest(self, repo, ref, token):
        with self.request("GET", f"/v2/{repo}/manifests/{ref}", bearer=token, accept=ACCEPT) as res:
            raw = read_body(res)
            digest = sha(raw)
            require(res.getheader("Docker-Content-Digest") == digest
                    and (":" not in ref or digest == ref), "Manifest digest mismatch")
            content = res.headers.get_content_type()
        require(content in INDEXES + IMAGES, "Unsupported manifest media type")
        return digest, content, raw

    def read_blob(self, repo, digest, size, token, out=None):
        with self.request("GET", f"/v2/{repo}/blobs/{digest}", bearer=token) as res:
            check = hashlib.sha256()
            total = 0
            while chunk := res.read(1 << 20):
                total += len(chunk)
                require(total <= size, "Blob larger than expected")
                check.update(chunk)
                if out is not None:
                    out.write(chunk)
            require(total == size and "sha256:" + check.hexdigest() == digest, "Blob checksum mismatch")

    def push_blob(self, repo, digest, size, token, stream):
        prefix = f"/v2/{repo}/blobs/uploads/"
        with self.request("POST", prefix, bearer=token, data=b"", expected=(202,)) as res:
            path = upload_path(self.origin, prefix, res.getheader("Location"), digest)
        with self.request("PUT", path, bearer=token, data=stream, size=size,
                          content="application/octet-stream", expected=(201,)) as res:
            require(res.getheader("Docker-Content-Digest") == digest, "Blob commit mismatch")

    def push_manifest(self, repo, digest, content, raw, token):
        # A digest reference cannot move an existing mutable tag.
        with self.request("PUT", f"/v2/{repo}/manifests/{digest}", bearer=token,
                          data=raw, content=content, expected=(201,)) as res:
            require(res.getheader("Docker-Content-Digest") == digest, "Manifest commit mismatch")

    def add_tag(self, repo, digest, tag):
        # Harbor creates a new tag or returns a conflict. Never PUT /manifests/<tag>.
        with self.request("POST", artifact(repo, digest) + "/tags",
                          data=json.dumps({"name": tag}).encode(), expected=(201,)):
            pass
