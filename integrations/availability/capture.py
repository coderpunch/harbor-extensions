#!/usr/bin/env python3
"""Preview or run a coordinated Harbor backup on the designated maintenance host."""
import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tarfile
import tempfile
import time

import backup
from switchover import DIGEST, NAME, TAG, Refused, Site, preflight, require, set_mode, transition_lock
from values import read_json

SCHEMA = "coderpunch.harbor/capture-v1"
TABLES = """SELECT oid, relname FROM pg_catalog.pg_class
WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p')"""
IDLE = f"""
SELECT NOT EXISTS (
    SELECT 1 FROM public.execution WHERE status IS NULL OR status NOT IN ('Success','Stopped','Error')
    UNION ALL
    SELECT 1 FROM public.task WHERE status NOT IN ('Success','Stopped','Error')
) AND NOT pg_catalog.pg_is_in_recovery()
AND (SELECT bool_and(pg_catalog.has_table_privilege(oid, 'SELECT')
                     AND pg_catalog.has_table_privilege(oid, 'UPDATE,DELETE,TRUNCATE'))
     FROM ({TABLES}) AS protected)"""
READ_ONLY = "SELECT v || ':' || xmin::text FROM public.properties WHERE k = 'read_only'"
INVENTORY = """SELECT json_build_array(a.repository_name, a.digest, t.name)
FROM public.artifact a LEFT JOIN public.tag t ON a.id=t.artifact_id
ORDER BY a.repository_name, a.digest, t.name"""
# Pin the transaction that holds all write barriers, even if the tool reconnects.
LOCK = f"""
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL statement_timeout = '20s';
SET LOCAL idle_in_transaction_session_timeout = '4h';
DO $capture$
DECLARE item RECORD;
BEGIN
 FOR item IN {TABLES} ORDER BY oid LOOP
   EXECUTE format('LOCK TABLE ONLY public.%I IN SHARE MODE NOWAIT', item.relname);
 END LOOP;
END $capture$;
"""
LOCK_CHECK = rf"""
SELECT pg_backend_pid()::text || ':' || txid_current()::text
WHERE NOT EXISTS (
 SELECT oid FROM ({TABLES}) AS wanted
 EXCEPT
 SELECT relation FROM pg_locks WHERE pid=pg_backend_pid() AND mode='ShareLock' AND granted
);
\echo end
"""


def heartbeat(connection, sql):
    connection.stdin.write((sql + LOCK_CHECK).encode())
    connection.stdin.flush()
    received = b""
    deadline = time.monotonic() + 30
    while not received.endswith(b"end\n"):
        wait = deadline - time.monotonic()
        require(wait > 0 and select.select([connection.stdout], [], [], wait)[0],
                "Timed out checking the PostgreSQL write barrier")
        data = os.read(connection.stdout.fileno(), 256)
        require(data and len(received) < 256, "Database lock failed. Check concurrent activity and privileges")
        received += data
    require(re.fullmatch(rb"[0-9]+:[0-9]+\nend\n", received), "Database transaction lost its locks")
    return received


@contextmanager
def barrier(db):
    # A private psql process owns the transaction. Closing its input releases all
    # locks on any error, including termination of the capture process.
    command = ["psql", "-XwqAt", "--set=ON_ERROR_STOP=1", "-d", db.database]
    with subprocess.Popen(command, env=db.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            transaction = heartbeat(proc, LOCK)
            yield
            require(heartbeat(proc, "") == transaction, "PostgreSQL snapshot barrier changed")
        finally:
            if proc.poll() is None:
                proc.stdin.close()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def private_dir(path):
    st = path.stat()
    require(path.is_dir() and path.resolve() == path and st.st_uid == os.geteuid() and not st.st_mode & 0o077,
            "Use a real, private directory owned by the capture account")


def file_digest(path, dst=None):
    require(path.resolve(strict=True) == path, "Use files without symbolic links")
    with open(path, "rb", opener=backup.no_follow) as stream:
        if dst is None:
            return backup.file_hash(stream)
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with dst.open("xb") as output:
            return backup.file_hash(stream, output)


def settings(config):
    source = {k: v for k, v in config.items() if k not in ("coordination", "s3")}
    paths = backup.validate(source, True)
    options = config["coordination"]
    require(set(options) == {"state", "quietSeconds", "resumeWrites", "extraFiles"}
            and type(options["resumeWrites"]) is bool and isinstance(options["extraFiles"], dict)
            and type(options["quietSeconds"]) is int and 6 <= options["quietSeconds"] <= 600,
            "Expected state, extraFiles, resumeWrites and 6–600 quietSeconds")
    paths["state"] = backup.absolute(options["state"])
    for key in ("scratch", "state", "output"):
        private_dir(paths[key])
    for name, path in paths.items():
        require(path.resolve(strict=True) == path and all(
            not path.is_relative_to(other) for key, other in paths.items() if key != name),
            "Use disjoint real capture paths")
    storage = None
    if "s3" in config:
        import s3_export
        private_dir(paths["registry"])
        require(not any(paths["registry"].iterdir()), "S3 staging parent must be empty")
        storage = s3_export.load_config(config["s3"])
    return source, paths, storage


def approved_inputs(config, paths, stage=None):
    sources = {name.split("/", 1)[1]: paths["configuration"] / name.split("/", 1)[1]
               for name in backup.snapshot(paths, ("configuration",))}
    for name, path in config["coordination"]["extraFiles"].items():
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,126}", name) and name not in sources
                and not os.path.lexists(paths["configuration"] / name), "Invalid or conflicting extra file")
        sources[name] = backup.absolute(path)
    hashes = {key: file_digest(path, stage / key if stage else None) for key, path in sources.items()}
    identity = {k: [p.stat().st_dev, p.stat().st_ino] for k, p in paths.items() if p.is_dir()}
    version = [SCHEMA, config, hashes, identity, file_digest(paths["recipient"]),
               file_digest(backup.absolute(config["postgres"]["serviceFile"]))]
    return hashlib.sha256(json.dumps(version, sort_keys=True).encode()).hexdigest()


def gate(db, held=None):
    require(db.query(IDLE) == "t", "Check primary, lock privileges and drained job status")
    mode = db.query(READ_ONLY)
    if held is None:
        require(not mode or re.fullmatch(r"false:[0-9]+", mode), "Source database is not writable")
    else:
        require(re.fullmatch(r"true:[0-9]+", mode) and (not held or mode == held),
                "Database fence changed or does not match the source")
    return mode


def content(db):
    return db.state(), db.query(INVENTORY)


def blob(registry, digest):
    require(DIGEST.fullmatch(digest), "Unsupported registry digest")
    return registry / "blobs/sha256" / digest[7:9] / digest[7:] / "data"


def expect_link(path, digest):
    with open(path, "rb", opener=backup.no_follow) as stream:
        require(stream.read(128) == digest.encode(), "Registry link differs from its descriptor")


def check_links(registry, records):
    """A global blob file alone cannot be pulled without its repository links."""
    require(records, "Missing registry inventory")
    revisions = set()
    for record in records.splitlines():
        repo, digest, tag = json.loads(record)
        require("/" in repo and all(NAME.fullmatch(name) for name in repo.split("/"))
                and DIGEST.fullmatch(digest) and (tag is None or TAG.fullmatch(tag)),
                "Unexpected registry inventory entry")
        revisions.add((repo, digest))
        # Harbor stores tags in PostgreSQL. Check Distribution copies if present.
        if tag is not None:
            link = registry / "repositories" / repo / "_manifests/tags" / tag / "current/link"
            if os.path.lexists(link):
                expect_link(link, digest)

    for repo, digest in revisions:
        base = registry / "repositories" / repo
        expect_link(base / "_manifests/revisions/sha256" / digest[7:] / "link", digest)
        with open(blob(registry, digest), "rb", opener=backup.no_follow) as stream:
            raw = stream.read(16 * 1024 * 1024 + 1)
        require(len(raw) <= 16 * 1024 * 1024 and hashlib.sha256(raw).hexdigest() == digest[7:],
                "Invalid registry manifest")
        doc = json.loads(raw)
        require(doc["schemaVersion"] == 2 and ("manifests" in doc) != ("layers" in doc),
                "Expected an OCI or Docker v2 image or index")
        children = [doc["subject"]] if "subject" in doc else []
        if "manifests" in doc:
            children.extend(doc["manifests"])
            layers = []
        else:
            layers = [doc["config"], *doc["layers"]]
        for item in children + layers:
            require(type(item["size"]) is int and item["size"] >= 0
                    and blob(registry, item["digest"]).stat().st_size == item["size"],
                    "Referenced object size differs from manifest")
        for item in children:
            require((repo, item["digest"]) in revisions, "Missing child or subject manifest")
        for item in layers:
            key = item["digest"]
            expect_link(base / "_layers/sha256" / key[7:] / "link", key)


def tree(paths):
    files = backup.snapshot(paths, ("registry",))
    require(not any("/_uploads/" in name for name in files), "Drain or clear pending registry uploads")
    return files


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def record(path, data):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=".record-") as output:
        os.fchmod(output.fileno(), 0o600)
        json.dump(data, output, sort_keys=True)
        output.flush()
        os.fsync(output.fileno())
        os.link(output.name, path)
    sync_dir(path.parent)


def stage_registry(storage, registry):
    if storage is None:
        return nullcontext(registry)
    import s3_export
    return s3_export.stage(storage, registry)


def capture(config, source, paths, storage, site, db, approval):
    options = config["coordination"]
    set_mode(site, True)
    held = gate(db, "")
    initial = content(db)
    before = tree(paths) if storage is None else None
    time.sleep(options["quietSeconds"])
    backup.fence(site)
    gate(db, held)
    with tempfile.TemporaryDirectory(dir=paths["scratch"]) as work, \
            tempfile.TemporaryDirectory(dir=paths["output"], prefix=".capture-") as staging:
        data = dict(paths, output=Path(staging), configuration=Path(work) / "configuration")
        require(approved_inputs(config, paths, data["configuration"]) == approval,
                "Configuration changed during staging")
        with stage_registry(storage, paths["registry"]) as data["registry"]:
            files = tree(data)
            require((before is None or before == files) and content(db) == initial,
                    "Activity detected after closing writes")
            check_links(data["registry"], initial[1])
            with tempfile.TemporaryDirectory(dir=work) as scratch:
                result = backup.create(source, data, Path(scratch), site=site, barrier=barrier(db))
            require(files == tree(data), "Registry changed during capture")
        archive = Path(result["archive"])
        require(file_digest(archive) == result["sha256"], "Encrypted archive readback failed")
        require(approved_inputs(config, paths) == approval and content(db) == initial,
                "Configuration or database changed during capture")
        backup.fence(site)
        gate(db, held)
        destination = paths["output"] / archive.name
        os.link(archive, destination)
        sync_dir(paths["output"])
        result["archive"] = str(destination)
        record(paths["state"] / (result["sha256"] + ".json"), result)
    if options["resumeWrites"]:
        backup.fence(site)
        gate(db, held)
        set_mode(site, False)
        require(not preflight(site), "Writer did not resume")
        gate(db)
    return dict(result, dry_run=False, read_only=not options["resumeWrites"])


def run(config, site, apply=None):
    with transition_lock(apply):
        source, paths, storage = settings(config)
        approval = approved_inputs(config, paths)
        require(apply is None or apply == approval, "Capture settings changed. Review a new preview")
        require(site.host == source["source"] and not preflight(site), "Expected the configured writable origin")
        pending = paths["state"] / (site.host + ".pending.json")
        require(not os.path.lexists(pending), "Inspect the previous incomplete capture before retrying")
        db = backup.Database(source)
        gate(db)
        db.state()
        if storage is None:
            tree(paths)
        else:
            import s3_export
            s3_export.probe(storage)
        if apply is None:
            return dict(dry_run=True, approval=approval, source=site.host, revision=source["revision"],
                        resumeWrites=config["coordination"]["resumeWrites"], storage="s3" if storage else "posix")
        require(not preflight(site), "Origin stopped accepting writes during preflight")
        gate(db)
        record(pending, dict(schema=SCHEMA, source=site.host, approval=approval, started=int(time.time())))
        try:
            result = capture(config, source, paths, storage, site, db, approval)
            pending.unlink()
            sync_dir(pending.parent)
            return result
        except BaseException:
            try:
                set_mode(site, True)
            except BaseException:
                raise Refused("Fence uncertain. Isolate writes immediately and inspect the origin") from None
            raise Refused("Capture failed. Origin fenced. Inspect archives and the pending record") from None


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--apply", metavar="APPROVAL", help="allow this exact recurring capture policy")
    args = parser.parse_args()
    try:
        require(os.geteuid() != 0, "Use a dedicated unprivileged capture account")
        config = read_json(args.config)
        site = Site(config["source"], os.environ["HARBOR_USER"], Path(os.environ["HARBOR_PASSWORD_FILE"]))
        print(json.dumps(run(config, site, args.apply), sort_keys=True))
    except Refused as error:
        sys.exit(str(error))
    except (ValueError, KeyError, AttributeError, TypeError, OSError, EOFError, tarfile.TarError,
            http.client.HTTPException, ImportError, subprocess.SubprocessError):
        sys.exit("Check capture settings, prerequisites, source connectivity and recovery records")


if __name__ == "__main__":
    main()
