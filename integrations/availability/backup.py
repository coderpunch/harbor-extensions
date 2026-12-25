#!/usr/bin/env python3
"""Back up a fenced Harbor and recover into a fresh, isolated database and directory."""
import argparse
from contextlib import nullcontext
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from switchover import Refused, Site, confirm_fence, preflight, require, transition_lock
from values import hostname, read_json

SCHEMA = "coderpunch.harbor/backup-v1"
RESTORE = "coderpunch.harbor/restore-v1"
READY = "coderpunch.harbor/upgrade-readiness-v1"
DUMP = "registry.dump"
HEX = r"[0-9a-f]{64}"
GPG = ["gpg", "--no-options", "--batch", "--no-tty", "--quiet"]
TABLES = ("project", "repository", "artifact", "blob")
COUNTS = "SELECT " + ", ".join(f"(SELECT count(*) FROM public.{table})" for table in TABLES)
DIGESTS = """SELECT digest FROM public.artifact
             UNION SELECT digest_blob FROM public.artifact_blob ORDER BY 1"""


def readiness(receipt, *, graph_sha256, image, core_sha256, blobs):
    """Encode completed checks for one trusted, freshly restored archive."""
    require(isinstance(receipt, dict)
            and set(receipt) == {"schema", "source", "revision", "created", "restored", "sha256"}
            and receipt["schema"] == RESTORE and hostname(receipt["source"])
            and isinstance(receipt["revision"], str) and re.fullmatch("[1-9][0-9]*", receipt["revision"])
            and type(receipt["created"]) is int and type(receipt["restored"]) is int
            and 0 < receipt["created"] <= receipt["restored"]
            and all(isinstance(d, str) and re.fullmatch(HEX, d)
                    for d in (receipt["sha256"], graph_sha256, core_sha256))
            and isinstance(image, str) and re.fullmatch("sha256:" + HEX, image)
            and type(blobs) is int and blobs >= 2, "Invalid restore or private pull evidence")
    result = dict(receipt, schema=READY, checks={
        "repositoryGraph": graph_sha256, "coreSHA256": core_sha256,
        "image": image, "verifiedBlobs": blobs, "privatePull": True, "anonymousDenied": True,
    })
    # Detect accidental mixing of evidence from different runs. Like the
    # archive checksum this requires independently trusted receipt delivery.
    result["binding"] = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    return result


def require_readiness(receipt):
    """A file restore or database-only drill cannot approve a deployment."""
    require(isinstance(receipt, dict) and receipt.get("schema") == READY
            and isinstance(receipt.get("checks"), dict),
            "Require a private pull rehearsal with verify_capture.py --probe")
    checks = receipt["checks"]
    base = {k: v for k, v in receipt.items() if k not in ("binding", "checks")}
    expected = readiness(dict(base, schema=RESTORE), graph_sha256=checks.get("repositoryGraph"),
                         image=checks.get("image"), core_sha256=checks.get("coreSHA256"),
                         blobs=checks.get("verifiedBlobs"))
    require(checks.get("privatePull") is True and checks.get("anonymousDenied") is True
            and receipt == expected, "Incomplete or inconsistent upgrade evidence")


def execute(command, stdout=subprocess.PIPE, **options):
    process = subprocess.run(command, stdout=stdout, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, check=False, **options)
    require(process.returncode == 0, f"{command[0]} failed. Check permissions, inputs and available space")
    return process.stdout


def file_hash(stream, copy=None):
    sha = hashlib.sha256()
    while chunk := stream.read(1024 * 1024):
        sha.update(chunk)
        if copy is not None:
            copy.write(chunk)
    return sha.hexdigest()


class HashingReader:
    """Hash exactly the bytes written by tarfile in one read of the mounted store."""
    def __init__(self, stream):
        self.stream = stream
        self.sha = hashlib.sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.sha.update(data)
        return data


def absolute(path):
    value = Path(path)
    require(value.is_absolute() and ".." not in value.parts, "Use absolute paths without parent references")
    return value


def validate(config, creating):
    common = {"source", "revision", "scratch", "postgres"}
    expected = {"registry", "configuration", "recipient", "output"} if creating else {"keyring", "target"}
    require(set(config) == common | expected and hostname(config["source"])
            and re.fullmatch("[1-9][0-9]*", config["revision"]), "Check source, revision and config keys")
    pg = config["postgres"]
    require(set(pg) == {"database", "service", "serviceFile"}
            and re.fullmatch("[a-z_][a-z_0-9]{0,62}", pg["database"])
            and re.fullmatch("[a-zA-Z][a-zA-Z0-9_-]*", pg["service"])
            and absolute(pg["serviceFile"]).is_file(), "Check PostgreSQL service and database")
    paths = {key: absolute(config[key]) for key in expected | {"scratch"}}
    for name, path in paths.items():
        if name != "target":
            require(path.is_file() if name == "recipient" else path.is_dir(), "Missing input path")
    if creating:
        for key in ("registry", "configuration"):
            root = paths[key].resolve()
            require(not paths[key].is_symlink(), "Use real snapshot directories")
            for other, path in paths.items():
                if other != key:
                    require(not path.resolve().is_relative_to(root) and not root.is_relative_to(path.resolve()),
                            "Keep data, configuration, scratch and output paths separate")
    return paths


class Database:
    def __init__(self, config):
        pg = config["postgres"]
        self.database = pg["database"]
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        self.env.update(PGSERVICE=pg["service"], PGSERVICEFILE=pg["serviceFile"], PGCONNECT_TIMEOUT="15")

    def query(self, sql):
        return execute(["psql", "-XwAt", "--set=ON_ERROR_STOP=1", "-d", self.database, "-c", sql],
                       env=self.env).decode().strip()

    def state(self):
        counts = self.query(COUNTS)
        digests = sorted(self.query(DIGESTS).splitlines())
        require(re.fullmatch(r"[0-9]+(?:\|[0-9]+){3}", counts) and digests
                and all(re.fullmatch("sha256:" + HEX, d) for d in digests),
                "Expected nonempty Harbor metadata with SHA-256 digests")
        return {"counts": counts, "digests": digests}

    def dump(self, path):
        execute(["pg_dump", "-w", "-Fc", "--file", path, "-d", self.database], env=self.env)
        inspect_dump(path)

    def restore(self, path):
        # Never attach to a pre-existing database, even one that appears empty.
        execute(["createdb", "-w", "--maintenance-db=postgres", "--template=template0", self.database],
                env=self.env)
        execute(["pg_restore", "-w", "--exit-on-error", "--single-transaction", "--no-owner",
                 "--no-privileges", "--no-tablespaces", "-d", self.database, path], env=self.env)


def inspect_dump(path):
    # Read the payload as well as the dump table of contents. No database connection.
    execute(["pg_restore", "-w", "--file=-", path], stdout=subprocess.DEVNULL)


def snapshot(paths, keys=("registry", "configuration")):
    result = {}
    for key in keys:
        root = paths[key]
        for directory, folders, files in os.walk(root, onerror=raise_error):
            for name in folders + files:
                path = Path(directory) / name
                info = path.lstat()
                if stat.S_ISDIR(info.st_mode):
                    continue
                require(stat.S_ISREG(info.st_mode), "Special files and symbolic links are unsupported")
                result[f"{key}/{path.relative_to(root)}"] = (
                    info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    require(all(any(name.startswith(key + "/") for name in result) for key in keys),
            "Expected files in snapshot trees")
    return result


def raise_error(error):
    raise error


def check_blobs(files, state):
    for name, actual in files.items():
        if name.startswith("registry/blobs/sha256/"):
            require(name == f"registry/blobs/sha256/{actual[:2]}/{actual}/data",
                    "Invalid SHA-256 blob path or digest")
    for digest in state["digests"]:
        require(re.fullmatch("sha256:" + HEX, digest), "Unsupported artifact digest")
        key = digest[7:]
        require(files.get(f"registry/blobs/sha256/{key[:2]}/{key}/data") == key,
                "A referenced registry object is missing or corrupt")


def fence(site):
    require(preflight(site), "Fence the source before capture")
    confirm_fence(site)


def capture_tar(config, paths, work):
    source = config["source"]
    created = int(time.time())
    db = Database(config)
    state = db.state()
    before = snapshot(paths)
    db.dump(work / DUMP)
    files = {}
    archive = work / "snapshot.tar"
    with tarfile.open(archive, "w") as tar:
        for name in [DUMP, *sorted(before)]:
            key, _, relative = name.partition("/")
            path = work / DUMP if name == DUMP else paths[key] / relative
            with open(path, "rb", opener=no_follow) as stream:
                item = tarfile.TarInfo(name)
                item.size = os.fstat(stream.fileno()).st_size
                reader = HashingReader(stream)
                tar.addfile(item, reader)
                files[name] = reader.sha.hexdigest()
        check_blobs(files, state)
        manifest = dict(schema=SCHEMA, source=source, created=created, revision=config["revision"],
                        files=files, state=state)
        content = json.dumps(manifest, sort_keys=True).encode()
        item = tarfile.TarInfo("manifest.json")
        item.size = len(content)
        tar.addfile(item, io.BytesIO(content))
    require(snapshot(paths) == before and state == db.state(), "Source changed during capture")
    return archive, manifest


def create(config, paths, work, *, site=None, barrier=None):
    source = config["source"]
    if site is None:
        site = Site(source, os.environ["HARBOR_USER"], Path(os.environ["HARBOR_PASSWORD_FILE"]))
    fence(site)
    with barrier if barrier is not None else nullcontext():
        archive, manifest = capture_tar(config, paths, work)
    created = manifest["created"]
    if barrier is not None:
        # The automatic workflow checks the exact assembled tar before encryption.
        with tarfile.open(archive, "r:") as tar:
            require(unpack(tar, None) == manifest, "Staged capture validation failed")
    fence(site)
    with tempfile.NamedTemporaryFile(dir=paths["output"], prefix=".partial-") as staged:
        execute([*GPG, "--homedir", work, "--no-autostart", "--trust-model", "always", "--compress-algo",
                 "none", "--recipient-file", paths["recipient"], "--output", "-",
                 "--encrypt", archive], stdout=staged)
        staged.seek(0)
        os.fchmod(staged.fileno(), 0o600)
        os.fsync(staged.fileno())
        sha256 = file_hash(staged)
        dest = paths["output"] / f"{source}-{created}-{sha256[:12]}.tar.gpg"
        os.link(staged.name, dest)
    return dict(archive=str(dest), sha256=sha256, source=source, created=created, revision=config["revision"])


def no_follow(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise Refused("Expected regular file")
    return fd


def unpack(tar, destination):
    files = {}
    manifest = None
    for item in tar:
        name = item.name
        require(item.type == tarfile.REGTYPE and item.sparse is None and manifest is None and name not in files
                and not set(name.split("/")).intersection({"", ".", ".."}), "Unsafe archive member")
        with tar.extractfile(item) as stream:
            if name == "manifest.json":
                manifest = json.load(stream)
                continue
            require(name == DUMP or name.startswith(("registry/", "configuration/")),
                    "Unexpected archive member")
            if destination is None:
                files[name] = file_hash(stream)
                continue
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as output:
                files[name] = file_hash(stream, output)
    require(manifest and manifest["schema"] == SCHEMA and manifest["files"] == files
            and DUMP in files and any(name.startswith("configuration/") for name in files)
            and manifest["state"]["digests"], "Incomplete backup or checksum mismatch")
    check_blobs(files, manifest["state"])
    return manifest


def recover(config, paths, work, archive, sha256, receipt):
    require(re.fullmatch(HEX, sha256), "Supply the trusted ciphertext digest")
    if receipt:
        require(not os.path.lexists(paths["target"]) and not os.path.lexists(receipt)
                and receipt.parent.is_dir(), "Choose an absent destination and receipt")
    # Stage the exact bytes verified against an independent, trusted checksum.
    encrypted = work / "encrypted.gpg"
    with open(archive, "rb", opener=no_follow) as stream, encrypted.open("xb") as staged:
        require(file_hash(stream, staged) == sha256, "Ciphertext checksum mismatch")
    decrypted = work / "decrypted.tar"
    execute([*GPG, "--homedir", paths["keyring"], "--pinentry-mode", "error",
             "--output", decrypted, "--decrypt", encrypted])
    encrypted.unlink()
    with tarfile.open(decrypted, "r:") as tar:
        manifest = unpack(tar, work)
    decrypted.unlink()
    require(manifest["source"] == config["source"] and manifest["revision"] == config["revision"]
            and type(manifest["created"]) is int and 0 < manifest["created"] <= time.time(),
            "Wrong source, revision or creation time")
    inspect_dump(work / DUMP)
    result = {key: manifest[key] for key in ("source", "revision", "created")}
    result.update(sha256=sha256)
    if receipt is None:
        return dict(result, verified=True)
    target = paths["target"]
    target.mkdir(mode=0o700)
    db = Database(config)
    db.restore(work / DUMP)
    require(db.state() == manifest["state"], "Restored database mismatch")
    for name, digest in manifest["files"].items():
        if name == DUMP:
            continue
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with (work / name).open("rb") as src, path.open("xb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
            dst.flush()
            os.fsync(dst.fileno())
        with path.open("rb") as restored:
            require(file_hash(restored) == digest, "Restored file mismatch")
    result.update(schema=RESTORE, restored=int(time.time()))
    with tempfile.NamedTemporaryFile("w", dir=receipt.parent, prefix=".receipt-") as output:
        os.fchmod(output.fileno(), 0o600)
        json.dump(result, output)
        output.flush()
        os.fsync(output.fileno())
        os.link(output.name, receipt)
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("create", "verify", "restore"):
        command = actions.add_parser(action, allow_abbrev=False)
        command.add_argument("--config", type=Path, required=True)
        if action != "create":
            command.add_argument("--archive", type=Path, required=True)
            command.add_argument("--sha256", required=True)
        if action == "restore":
            command.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    try:
        config = read_json(args.config)
        paths = validate(config, args.action == "create")
        with tempfile.TemporaryDirectory(dir=paths["scratch"]) as folder:
            work = Path(folder)
            if args.action == "create":
                with transition_lock("capture"):
                    result = create(config, paths, work)
            else:
                result = recover(config, paths, work, args.archive, args.sha256, getattr(args, "receipt", None))
        print(json.dumps(result, sort_keys=True))
    except Refused as exc:
        sys.exit(str(exc))
    except (KeyError, TypeError, ValueError, AttributeError, OSError, EOFError, tarfile.TarError,
            http.client.HTTPException):
        sys.exit("Backup operation failed. Check inputs, API, storage, scratch space and permissions")


if __name__ == "__main__":
    main()
