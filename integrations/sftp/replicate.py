#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mirror one Harbor repository to a dedicated SFTP directory."""

import argparse
import fnmatch
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
HOST = r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?"
COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
METADATA_LIMIT = 16 * 1024 * 1024


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def checksum(stream):
    return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return checksum(stream)


def verify_archive(path, expected):
    """Verify the complete OCI graph without unpacking registry content."""
    require(DIGEST.fullmatch(expected), "expected a sha256 manifest digest")
    with tarfile.open(path, "r:") as archive:
        files = {}
        for member in archive:
            name = member.name.removeprefix("./")
            require(not name.startswith("/") and ".." not in name.split("/"),
                    "unsafe archive path")
            if member.isdir():
                continue
            require(member.isfile() and name not in files, "unexpected archive entry")
            files[name] = member

        def document(name):
            require(files[name].size <= METADATA_LIMIT, "oversize manifest")
            with archive.extractfile(files[name]) as stream:
                data = json.load(stream)
            require(isinstance(data, dict), "invalid OCI JSON document")
            return data

        require(document("oci-layout")["imageLayoutVersion"] == "1.0.0", "unknown OCI layout")
        roots = document("index.json")["manifests"]
        require(len(roots) == 1 and roots[0]["digest"] == expected, "wrong source digest")
        pending = [(roots[0], True)]
        seen = set()
        while pending:
            descriptor, is_manifest = pending.pop()
            digest = descriptor["digest"]
            require(DIGEST.fullmatch(digest), "unsupported blob digest")
            name = "blobs/" + digest.replace(":", "/")
            require(name in files and files[name].size == descriptor["size"],
                    "missing or truncated OCI blob")
            if (digest, is_manifest) in seen:
                continue
            seen.add((digest, is_manifest))
            with archive.extractfile(files[name]) as stream:
                require(checksum(stream) == digest, "corrupt OCI blob")
            if is_manifest:
                manifest = document(name)
                require(manifest["schemaVersion"] == 2, "unsupported manifest schema")
                if "manifests" in manifest:
                    pending.extend((item, True) for item in manifest["manifests"])
                else:
                    pending.append((manifest["config"], False))
                    pending.extend((item, False) for item in manifest["layers"])
    return file_digest(path)


def private_file(path, secret=True):
    resolved = path.resolve(strict=True)
    mode = resolved.stat().st_mode
    require(stat.S_ISREG(mode) and not (mode & (0o077 if secret else 0o022)),
            "credentials must be private files and known_hosts must be write-protected")
    return str(resolved)


def validate(args):
    # The SFTP batch language interprets whitespace, quotes, patterns and newlines.
    segment = r"[A-Za-z0-9_-][A-Za-z0-9_.-]*"
    require(re.fullmatch(rf"/{segment}(?:/{segment})*/?", args.directory),
            "expected a safe absolute SFTP directory")
    require(re.fullmatch(HOST, args.host) and 0 < args.port < 65536, "invalid SFTP endpoint")
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", args.user), "invalid SFTP user")
    source = re.fullmatch(rf"({HOST})(?::([0-9]+))?/{COMPONENT}(?:/{COMPONENT})+", args.source)
    require(source and ("." in source[1] or source[1] == "localhost" or source[2])
            and 0 < int(source[2] or 443) < 65536, "expected registry[:port]/project/repository")
    require(0 <= args.retries <= 5 and args.timeout > 0, "invalid retry or timeout setting")
    args.authfile = private_file(args.authfile)
    registry = args.source.split("/", 1)[0]
    with open(args.authfile, "rb") as auth:
        entry = json.load(auth)["auths"][registry]
    require(isinstance(entry, dict) and isinstance(entry.get("auth"), str) and entry["auth"],
            "use a dedicated Skopeo login for the source registry")
    args.identity = private_file(args.identity)
    args.known_hosts = private_file(args.known_hosts, secret=False)
    require(re.fullmatch(r"/[a-zA-Z0-9_./-]+", args.known_hosts), "unsafe known_hosts path")


class Export:
    def __init__(self, args, work):
        self.args = args
        self.work = work

    def run(self, command, label, batch=b""):
        for attempt in range(self.args.retries + 1):
            try:
                result = subprocess.run(command, input=batch, cwd=self.work,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        timeout=self.args.timeout, check=False)
                if result.returncode == 0:
                    return result.stdout
            except subprocess.TimeoutExpired:
                pass
            if attempt < self.args.retries:
                print(f"{label} failed, retrying", file=sys.stderr)
                time.sleep(2 ** attempt)
        # Neither client output nor credentials are safe to include in log messages.
        raise Failure(f"{label} failed")

    def sftp(self, *commands):
        a = self.args
        batch = "".join(f"@{cmd}\n" for cmd in (f"cd {a.directory}", *commands))
        return self.run([
            "sftp", "-F", "/dev/null", "-b", "-", "-P", str(a.port), "-i", a.identity,
            "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
            "-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
            "-oUserKnownHostsFile=" + a.known_hosts, "-oUpdateHostKeys=no",
            "-oPreferredAuthentications=publickey", "-oConnectTimeout=15",
            "-oServerAliveInterval=15", "-oServerAliveCountMax=3", f"{a.user}@{a.host}",
        ], "SFTP " + commands[0].split()[0], batch.encode())

    def resolve(self):
        a = self.args
        base = "docker://" + a.source
        auth = ["--tls-verify=true", "--authfile", a.authfile]
        tags = json.loads(self.run(["skopeo", "list-tags", *auth, base], "listing tags"))["Tags"]
        require(isinstance(tags, list) and all(TAG.fullmatch(t) for t in tags),
                "invalid registry tags")
        refs = {}
        for tag in sorted(set(tags)):
            if (any(fnmatch.fnmatchcase(tag, p) for p in a.include or ["*"])
                    and not any(fnmatch.fnmatchcase(tag, p) for p in a.exclude)):
                raw = self.run(["skopeo", "inspect", "--raw", *auth, base + ":" + tag],
                               "resolving tag")
                require(json.loads(raw)["schemaVersion"] == 2, "invalid registry manifest")
                refs[tag] = "sha256:" + hashlib.sha256(raw).hexdigest()
        require(refs, "no tags matched, leaving destination unchanged")
        return refs

    def publish(self, local, remote, digest):
        # A failed transfer must never expose an incomplete object or snapshot.
        staging = ".incoming-" + secrets.token_hex(16)
        readback = self.work / "readback"
        try:
            self.sftp(f"put {local.name} {staging}", f"get {staging} readback")
            require(file_digest(readback) == digest, "SFTP readback mismatch")
            self.sftp(f"rename {staging} {remote}")
        except Failure:
            try:
                self.sftp(f"-rm {staging}")
            except Failure:
                pass
            raise
        finally:
            readback.unlink(missing_ok=True)

    def transfer(self, digest):
        a = self.args
        local = self.work / "payload.tar"
        # Use the resolved digest even if the source tag changes during this run.
        self.run(["skopeo", "copy", "--all", "--preserve-digests", "--src-tls-verify=true",
                  "--src-authfile", a.authfile, f"docker://{a.source}@{digest}",
                  "oci-archive:payload.tar:export"], "copying OCI archive")
        sha = verify_archive(local, digest)
        self.publish(local, object_name(digest, sha), sha)
        local.unlink()
        return sha

    def sync(self):
        a = self.args
        tags = self.resolve()
        entries = set(self.sftp("ls -1").decode().splitlines())
        old = {}
        if "snapshot.json" in entries:
            self.sftp("get snapshot.json previous")
            previous = self.work / "previous"
            require(previous.stat().st_size <= METADATA_LIMIT, "oversize snapshot")
            old = json.loads(previous.read_bytes())
            require(old["version"] == 1 and old["source"] == a.source
                    and isinstance(old["objects"], dict), "wrong source or snapshot version")

        objects = {}
        changed = 0
        for digest in sorted(set(tags.values())):
            sha = old.get("objects", {}).get(digest)
            if sha and DIGEST.fullmatch(sha) and object_name(digest, sha) in entries:
                if a.verify:
                    local = self.work / "audit.tar"
                    self.sftp(f"get {object_name(digest, sha)} audit.tar")
                    require(verify_archive(local, digest) == sha, "remote archive checksum mismatch")
                    local.unlink()
            else:
                changed += 1
                if not a.dry_run:
                    sha = self.transfer(digest)
            objects[digest] = sha
        snapshot = {"version": 1, "source": a.source, "tags": tags, "objects": objects}
        update = snapshot != old
        if update and not a.dry_run:
            local = self.work / "next.json"
            local.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n")
            require(local.stat().st_size <= METADATA_LIMIT, "oversize snapshot")
            self.publish(local, "snapshot.json", file_digest(local))
        print(json.dumps({"tags": len(tags), "digests": len(objects), "transfers": changed,
                          "snapshot_change": update, "dry_run": a.dry_run}))


def object_name(digest, archive_sha):
    return f"{digest[7:]}-{archive_sha[7:]}.tar"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("check", help="verify a downloaded OCI archive offline")
    verify.add_argument("archive", type=Path)
    verify.add_argument("--digest", required=True)
    verify.add_argument("--archive-sha256", required=True)
    sync = commands.add_parser("sync", help="reconcile the selected source tags")
    for name in ["source", "host", "user", "directory"]:
        sync.add_argument("--" + name, required=True)
    for name in ["authfile", "identity", "known-hosts"]:
        sync.add_argument("--" + name, type=Path, required=True)
    sync.add_argument("--port", type=int, default=22)
    sync.add_argument("--include", action="append", help="tag glob, repeatable, default *")
    sync.add_argument("--exclude", action="append", default=[], help="tag glob, repeatable")
    sync.add_argument("--retries", type=int, default=2, help="retries per operation, 0 to 5")
    sync.add_argument("--timeout", type=int, default=1800, help="seconds per attempt")
    sync.add_argument("--dry-run", action="store_true", help="plan without uploads")
    sync.add_argument("--verify", action="store_true", help="also download and verify existing objects")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.command == "check":
            require(verify_archive(args.archive, args.digest) == args.archive_sha256,
                    "archive checksum mismatch")
            print("Verified archive and all referenced blobs")
        else:
            validate(args)
            with tempfile.TemporaryDirectory(prefix="harbor-sftp-") as tmp:
                Export(args, Path(tmp)).sync()
    except Failure as exc:
        sys.exit(str(exc))
    except (OSError, KeyError, ValueError, TypeError, tarfile.TarError, IndexError,
            EOFError, OverflowError, RecursionError):
        sys.exit("Tool, file or data error. Check local dependencies, paths and remote metadata.")


if __name__ == "__main__":
    main()
