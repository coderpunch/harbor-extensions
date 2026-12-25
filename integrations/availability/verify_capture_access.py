"""Optional private image probe for verify_capture.py in a disposable network."""
from contextlib import redirect_stdout
import hashlib
import json
import os
import re
import stat
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import backup
import capture
from switchover import DIGEST, NAME, TAG, Refused, require


PRIVATE = """SELECT p.name FROM public.project p JOIN public.project_metadata m
             ON m.project_id = p.project_id WHERE NOT p.deleted
             AND m.name = 'public' AND m.value = 'false' AND COALESCE(p.registry_id,0) = 0"""


def settings(probe):
    require(isinstance(probe, dict) and set(probe) == {
        "core", "coreSHA256", "migrations", "repository", "tag", "digest", "user", "passwordFile"
    } and all(isinstance(value, str) and value for value in probe.values()), "Invalid access probe fields")
    probe = SimpleNamespace(**probe)
    require("/" in probe.repository and all(NAME.fullmatch(part) for part in probe.repository.split("/"))
            and TAG.fullmatch(probe.tag) and DIGEST.fullmatch(probe.digest)
            and re.fullmatch(backup.HEX, probe.coreSHA256)
            and not re.search(r"[:\s]", probe.user), "Invalid private image, reader or Core digest")
    probe.core = backup.absolute(probe.core)
    probe.migrations = backup.absolute(probe.migrations)
    probe.passwordFile = backup.absolute(probe.passwordFile)
    require(probe.migrations.is_dir() and os.access(probe.core, os.X_OK)
            and capture.file_digest(probe.core) == probe.coreSHA256, "Incorrect Core binary or migrations")
    info = probe.passwordFile.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
            and info.st_uid == os.geteuid() and 0 < info.st_size <= 4096,
            "Use a private reader credential file owned by the recovery account")
    return probe


def verify_image(probe, target, db, records):
    """Require the exact hosted private tag and all its blobs in the restored inventory."""
    require(probe.repository.split("/", 1)[0] in db.query(PRIVATE).splitlines()
            and any(json.loads(row) == [probe.repository, probe.digest, probe.tag] for row in records.splitlines()),
            "Missing private hosted project or approved tag and digest in the recovered database")
    manifest = capture.blob(target / "registry", probe.digest).read_bytes()
    require("sha256:" + hashlib.sha256(manifest).hexdigest() == probe.digest, "Recovered manifest changed")
    doc = json.loads(manifest)
    require(doc.get("mediaType") == "application/vnd.oci.image.manifest.v1+json"
            and doc["config"].get("mediaType") == "application/vnd.oci.image.config.v1+json"
            and isinstance(doc["layers"], list) and doc["layers"],
            "Select a single-platform OCI image with at least one layer")
    return manifest, [doc["config"], *doc["layers"]]


def pull(drill, origin, probe, target, manifest, blobs):
    """Try anonymous access first, then require a signed pull-only grant and every byte."""
    import jwt
    from cryptography.hazmat.primitives import serialization
    host = urlsplit(origin)
    require(host.scheme == "https" and host.hostname == "127.0.0.1" and host.port
            and origin == f"https://127.0.0.1:{host.port}", "Invalid isolated Core endpoint")
    key = (target / "configuration/private_key.pem").read_bytes()
    public = serialization.load_pem_private_key(key, password=None).public_key()
    session = drill.harness.session
    repo = probe.repository
    tag = repo + "/manifests/" + probe.tag
    session.cookies.clear()
    anonymous = drill.token(origin, None, repo)
    for reference in (tag, repo + "/blobs/" + blobs[-1]["digest"]):
        drill.request(origin, anonymous, "GET", reference, 401)
    session.cookies.clear()
    with open(probe.passwordFile, "r", opener=backup.no_follow) as handle:
        password = handle.read().rstrip("\r\n")
    require(password, "Empty reader credential")
    token = drill.token(origin, (probe.user, password), repo)
    claims = jwt.decode(token, public, algorithms=["RS256"], audience="harbor-registry")
    grants = claims.get("access")
    require(claims.get("sub") == probe.user and isinstance(grants, list) and len(grants) == 1
            and grants[0].get("name") == repo and grants[0].get("type") == "repository"
            and grants[0].get("actions") == ["pull"], "Expected only the approved private pull grant")
    for reference in (tag, repo + "/manifests/" + probe.digest):
        response = drill.request(origin, token, "GET", reference)
        require(response.content == manifest, "Private pull differed from recovered manifest")
    for item in blobs:
        with drill.harness.call(session, "GET", origin + "/v2/" + repo + "/blobs/" + item["digest"],
                                stream=True, headers={"Authorization": "Bearer " + token}) as response:
            observed = hashlib.sha256()
            size = 0
            for chunk in response.iter_content(1024 * 1024):
                size += len(chunk)
                require(size <= item["size"], "Oversized recovered blob")
                observed.update(chunk)
            require(size == item["size"] and "sha256:" + observed.hexdigest() == item["digest"],
                    "Private pull differed from the recovered blob descriptor")


def prove(config, selected, archive, root, probe, restore):
    """Start only isolated services. Neither the archive nor the caller supplies a live URL."""
    import drill
    require(os.geteuid() != 0, "Run recovery as an unprivileged account")
    try:
        with drill.harness.fixture() as (_, env, ca, key), drill.database(root, env, ca, key) as (port, password):
            service = drill.harness.local_file(root / "restore.ini",
                                              f"[trial]\nhost={root}\nport={port}\nuser=trial_owner\n")
            postgres = dict(serviceFile=str(service), service="trial", database="recovered")
            receipt, target, db, records = restore(config, selected, archive, root, postgres)
            manifest, blobs = verify_image(probe, target, db, records)
            drill.harness.run("psql", "-Xw", "-h", root, "-p", str(port), "-U", "drill", "-d", "postgres",
                              "-v", "ON_ERROR_STOP=1", "-c", "ALTER ROLE trial_owner NOCREATEDB", env=env)
            # The fixture logs service startup. Keep CLI stdout as a single JSON document.
            with redirect_stdout(sys.stderr), drill.auxiliary_health() as health, \
                    drill.boot(probe, target, ca, key, env, health, port, password) as origin:
                held = capture.gate(db, "")
                pull(drill, origin, probe, target, manifest, blobs)
                capture.gate(db, held)
                require(db.query(capture.INVENTORY) == records, "Inventory changed during the access probe")
            require(capture.file_digest(probe.core) == probe.coreSHA256, "Core changed during the access probe")
    except Refused:
        raise
    except Exception:
        # Never expose paths, connection details, tokens or the contents of registry responses.
        raise Refused("Isolated Core startup, private pull, access denial or teardown failed") from None
    return backup.readiness(dict(receipt, restored=int(time.time())),
                            graph_sha256=hashlib.sha256(records.encode()).hexdigest(), image=probe.digest,
                            core_sha256=probe.coreSHA256, blobs=len(blobs))
