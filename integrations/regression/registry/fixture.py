"""Disposable Distribution service behind Harbor Core. All clients stay on loopback."""
import contextlib
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import time
from urllib.parse import urlsplit

import bcrypt
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "access/acceptance"))
import run  # noqa: E402

MANIFEST = "application/vnd.oci.image.manifest.v1+json"


@contextlib.contextmanager
def registry(work, args, env, ca, key, *, core_started=None, **settings):
    """Start an independent site. Only Core receives the storage password."""
    host = f"{run.IP}:{run.port()}"
    url = "http://" + host
    password = run.random_value()
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(4))
    users = run.local_file(work / "htpasswd", "local:" + hashed.decode() + "\n")
    config = run.local_file(work / "registry.yml", json.dumps({
        "version": "0.1", "log": {"level": "error"},
        "storage": {"filesystem": {"rootdirectory": str(work / "data")},
                    "redirect": {"disable": True}, "delete": {"enabled": True}},
        "http": {"addr": host, "secret": run.random_value(), "relativeurls": True},
        "auth": {"htpasswd": {"realm": "local", "path": str(users)}},
    }))
    registry_env = dict(env, OTEL_TRACES_EXPORTER="none")
    with run.process("registry", work, registry_env, "docker-registry", "serve", config) as backend:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            run.check(backend.poll() is None, "Distribution exited before readiness")
            try:
                run.call(run.session, "GET", url + "/v2/", 401)
                break
            except requests.ConnectionError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Distribution readiness timeout")
        run.loopback_only(backend.pid, "Distribution")
        settings.update(REGISTRY_URL=url, REGISTRY_CREDENTIAL_USERNAME="local",
                        REGISTRY_CREDENTIAL_PASSWORD=password)
        with run.services(work, args, env, ca, key, core_overrides=settings, core_started=core_started) as site:
            yield site


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def token(origin, auth, repo):
    return run.call(run.session, "GET", origin + "/service/token", auth=auth, params={
        "service": "harbor-registry", "scope": f"repository:{repo}:pull,push",
    }).json()["token"]


def request(origin, grant, method, path, expected=200, body=None, content_type="application/octet-stream"):
    headers = {"Authorization": "Bearer " + grant, "Accept": MANIFEST, "User-Agent": "docker/28",
               "Content-Type": content_type, "Origin": origin, "Sec-Fetch-Site": "same-origin"}
    return run.call(run.session, method, origin + "/v2/" + path, expected, headers=headers, data=body)


def push(origin, admin, repo="private/app", tag="latest", payload=b"fixture", *, filename="sample"):
    """Build a deterministic single-layer OCI image and push it through Core."""
    grant = token(origin, ("admin", admin), repo)

    def upload(data, media):
        prefix = repo + "/blobs/uploads/"
        accepted = request(origin, grant, "POST", prefix, 202, b"")
        location = urlsplit(accepted.headers["Location"])
        # Keep the upload on our own TLS endpoint regardless of the advertised host.
        run.check(location.path.startswith("/v2/" + prefix), "unexpected upload destination")
        result = request(origin, grant, "PUT", location.path[4:] + "?" + location.query +
                         "&digest=" + digest(data), 201, data)
        run.check(result.headers["Docker-Content-Digest"] == digest(data), "upload digest mismatch")
        return {"mediaType": media, "size": len(data), "digest": digest(data)}

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        info = tarfile.TarInfo(filename)
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {},
                         "rootfs": {"type": "layers", "diff_ids": [digest(raw.getvalue())]}}).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": MANIFEST,
        "config": upload(config, "application/vnd.oci.image.config.v1+json"),
        "layers": [upload(gzip.compress(raw.getvalue(), mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip")],
    }).encode()
    result = request(origin, grant, "PUT", repo + "/manifests/" + tag, 201, manifest, MANIFEST)
    run.check(result.headers["Docker-Content-Digest"] == digest(manifest), "push digest mismatch")
    return manifest
