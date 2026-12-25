#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline publisher, scanner and reviewer for the Harbor package gate."""
import argparse
import base64
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import stat
import subprocess
import tarfile
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


SUBJECT = b"harbor-package-subject-v1\n"
BUNDLE = b"harbor-package-bundle-v1\n"
REVIEW = b"harbor-package-review-v1\n"
FORMATS = ("npm", "pypi", "maven", "cargo", "nix", "go", "homebrew")
TRIVY_VERSION = "0.77.0"
MAX_BYTES = 512 * 1024 * 1024
MAX_REPORT = 128 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(value):
    raw = base64.b64decode(value, validate=True)
    require(encode(raw) == value, "non-canonical base64")
    return raw


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON member")
    return obj


def parse(data):
    return json.loads(data.decode(), object_pairs_hook=unique)


def read(path, limit=MAX_REPORT):
    require(path.is_file() and not path.is_symlink(), "expected a regular file")
    require(path.stat().st_size <= limit, "input too large")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "input too large")
    return data


def create(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def keygen(args):
    require(not args.private.exists() and not args.public.exists() and
            args.private.resolve() != args.public.resolve(), "expected two new key files")
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    create(args.private, private)
    create(args.public, (encode(public_bytes(key.public_key())) + "\n").encode())


def private_key(path):
    require(path.stat().st_mode & 0o077 == 0, "private key must be owner-only")
    key = serialization.load_pem_private_key(read(path, 1024), password=None)
    require(isinstance(key, Ed25519PrivateKey), "expected an Ed25519 private key")
    return key


def check_path(path):
    require(type(path) is str and path.isprintable() and "\\" not in path and
            all(part not in {"", ".", ".."} for part in path.split("/")), "invalid relative path")
    return path


def origin(value):
    parsed = urlsplit(value)
    require(not any(ch.isspace() for ch in value) and parsed.scheme == "https" and
            parsed.hostname and not parsed.username and
            not parsed.password and "@" not in parsed.netloc and value.endswith("/") and
            not any(c in value for c in "?#\\") and value.isprintable(), "expected HTTPS origin ending in /")
    if parsed.path != "/":
        check_path(parsed.path[1:-1])
    return value


def identity(subject):
    return "\n".join(str(subject[field]) for field in
                     ("project_id", "project", "format", "origin", "assets_origin", "path", "digest"))


def material(root, path, remaining):
    for part in check_path(path).split("/"):
        root = root / part
        require(not root.is_symlink(), "symlink in package source")
    data = read(root, remaining)
    require(data, "empty package file")
    return data


def statements(bundle):
    return [parse(decode(entry["subject"])) for entry in bundle["subjects"]]


def primary_subject(bundle):
    subjects = statements(bundle)
    if len(subjects) == 1:
        return subjects[0]
    fmt = subjects[0]["format"]
    sides = {
        "pypi": (".metadata",),
        "maven": (".md5", ".sha1", ".sha256", ".sha512", ".asc", ".pom", ".module"),
        "go": (".info", ".mod"),
        "nix": (".narinfo", "nix-cache-info"),
        "homebrew": (".json",),
    }
    primary = [s for s in subjects if not s["path"].endswith(sides.get(fmt, ()))]
    require(len(primary) == 1, "sign a single artifact with optional companion files")
    return primary[0]


def check_inventory(data, primary):
    inventory = parse(data)
    require(inventory["bomFormat"] == "CycloneDX" and inventory["components"], "expected CycloneDX inventory")
    hashes = inventory["metadata"]["component"]["hashes"]
    require([item["content"].lower() for item in hashes if item["alg"] == "SHA-256"] ==
            [primary["digest"][7:]], "inventory component SHA-256 does not match primary file")


def sign(args):
    publisher = private_key(args.publisher_key)
    require(0 < args.project_id < 2 ** 63 and re.fullmatch(r"[a-z0-9][a-z0-9._-]*", args.project),
            "invalid project")
    require(not args.root.is_symlink(), "symlink in package source")
    require(0 < len(args.path) <= 128 and len(set(args.path)) == len(args.path),
            "expected up to 128 distinct files")
    subjects = []
    remaining = MAX_BYTES
    for path in sorted(args.path):
        payload = material(args.root, path, remaining)
        remaining -= len(payload)
        raw = canonical(dict(project_id=args.project_id, project=args.project, format=args.format,
                             path=path, digest=digest(payload), origin=origin(args.origin),
                             assets_origin=origin(args.assets_origin) if args.assets_origin else ""))
        subjects.append(dict(subject=encode(raw), publisher_signature=encode(publisher.sign(SUBJECT + raw))))
    bundle = dict(subjects=subjects, sbom_digest="")
    primary = primary_subject(bundle)
    if args.sbom:
        inventory = read(args.sbom)
        check_inventory(inventory, primary)
        bundle["sbom_digest"] = digest(inventory)
    bundle["bundle_signature"] = encode(publisher.sign(BUNDLE + canonical(bundle)))
    create(args.submission, canonical(bundle))


def verify_bundle(args):
    key = Ed25519PublicKey.from_public_bytes(decode(read(args.publisher_public, 128).decode().strip()))
    raw = read(args.submission, 4 * 1024 * 1024)
    bundle = parse(raw)
    signature = decode(bundle.pop("bundle_signature"))
    key.verify(signature, BUNDLE + canonical(bundle))
    require(set(bundle) == {"subjects", "sbom_digest"} and 0 < len(bundle["subjects"]) <= 128,
            "invalid submission")
    seen = set()
    scope = None
    for entry in bundle["subjects"]:
        require(set(entry) == {"subject", "publisher_signature"}, "invalid publisher statement")
        subject_raw = decode(entry["subject"])
        key.verify(decode(entry["publisher_signature"]), SUBJECT + subject_raw)
        subject = parse(subject_raw)
        path = check_path(subject["path"])
        fields = ("project_id", "project", "format", "origin", "assets_origin")
        require(set(subject) == {*fields, "path", "digest"} and path not in seen and
                type(subject["project_id"]) is int and 0 < subject["project_id"] < 2 ** 63 and
                re.fullmatch(r"[a-z0-9][a-z0-9._-]*", subject["project"]) and
                subject["format"] in FORMATS and origin(subject["origin"]) and
                (subject["assets_origin"] == "" or origin(subject["assets_origin"])) and
                re.fullmatch(r"sha256:[a-f0-9]{64}", subject["digest"]), "invalid subject")
        current = tuple(subject[field] for field in fields)
        require(scope is None or scope == current, "mixed bundle scope")
        scope = current
        seen.add(path)
    primary_subject(bundle)
    return key, digest(raw), bundle


def issue(entry, reviewer, review):
    raw = decode(entry["subject"])
    name = hashlib.sha256(identity(parse(raw)).encode("utf-8")).hexdigest() + ".json"
    review_raw = canonical(dict(review, subject_digest=digest(raw)))
    decision = dict(entry, review=encode(review_raw), reviewer_signature=encode(reviewer.sign(REVIEW + review_raw)))
    raw = canonical(decision)
    require(len(raw) <= 65536, "evidence size limit")
    return name, raw


class Staging:
    """Copy regular files into a private tree without applying archive attributes."""
    def __init__(self, root):
        self.root = root
        self.remaining = MAX_BYTES
        self.count = 0

    def put(self, prefix, name, size, stream):
        path = self.root / prefix / check_path(name)
        self.remaining -= size
        require(size >= 0 and self.remaining >= 0, "expanded bytes limit")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as dest:
            while size:
                data = stream.read(min(65536, size))
                require(data, "short archive entry")
                dest.write(data)
                size -= len(data)

    def member(self, name):
        self.count += 1
        require(self.count <= 20000, "archive member limit")
        if name in {".", "./"}:
            return None
        return check_path(name.removeprefix("./").removesuffix("/"))

    def nar(self, prefix, stream):
        """Read a Nix archive without restoring store paths, modes or links."""
        def exact(count):
            data = stream.read(count)
            require(len(data) == count, "short NAR")
            return data

        def size():
            return int.from_bytes(exact(8), "little")

        def padding(length):
            count = -length % 8
            require(exact(count) == bytes(count), "invalid NAR padding")

        def field():
            length = size()
            require(length <= 4096, "oversize NAR field")
            value = exact(length).decode()
            padding(length)
            return value

        def expect(value):
            require(field() == value, "invalid NAR field")

        def node(path, depth):
            require(depth <= 64, "NAR depth limit")
            self.member(path)
            expect("(")
            expect("type")
            kind = field()
            if kind == "directory":
                token = field()
                seen = set()
                while token == "entry":
                    expect("(")
                    expect("name")
                    name = check_path(field())
                    require("/" not in name and name not in seen, "invalid NAR name")
                    seen.add(name)
                    expect("node")
                    node(path + "/" + name, depth + 1)
                    expect(")")
                    token = field()
                require(token == ")", "invalid NAR directory")
                return
            if kind == "regular":
                key = field()
                if key == "executable":
                    expect("")
                    key = field()
                require(key == "contents", "invalid NAR file")
                length = size()
                self.put(prefix, path, length, stream)
                padding(length)
            elif kind == "symlink":
                expect("target")
                field()  # Never create a filesystem link.
            else:
                raise ValueError("unsupported NAR node")
            expect(")")

        expect("nix-archive-1")
        node("store", 0)
        require(not stream.read(1), "trailing NAR content")

    def stage(self, index, path, data, fmt):
        prefix = str(index)
        source = io.BytesIO(data)
        bottle = fmt == "homebrew" and "/blobs/sha256:" in path
        if bottle:
            require(path.rsplit("/", 1)[1] == digest(data), "Homebrew OCI bottle digest mismatch")
        if fmt == "nix" and path.endswith((".nar", ".nar.xz", ".nar.bz2", ".nar.gz")):
            opener = {".xz": lzma.LZMAFile, ".bz2": bz2.BZ2File, ".gz": lambda f: gzip.GzipFile(fileobj=f)}
            suffix = Path(path).suffix
            with (source if suffix == ".nar" else opener[suffix](source)) as stream:
                self.nar(prefix, stream)
        elif bottle or path.endswith((".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar", ".crate")) or (
                fmt == "cargo" and path.endswith("/download")):
            with tarfile.open(fileobj=source, mode="r:*") as archive:
                for entry in archive:
                    name = self.member(entry.name)
                    if entry.isdir():
                        continue
                    require(name and entry.isfile() and not entry.issparse(), "unsafe tar member")
                    with archive.extractfile(entry) as stream:
                        self.put(prefix, name, entry.size, stream)
        elif path.endswith((".jar", ".war", ".whl", ".zip", ".aar")):
            with zipfile.ZipFile(source) as archive:
                for entry in archive.infolist():
                    require(entry.filename == entry.orig_filename, "invalid zip name")
                    name = self.member(entry.filename)
                    kind = stat.S_IFMT(entry.external_attr >> 16)
                    require(kind in (0, stat.S_IFREG, stat.S_IFDIR), "unsafe zip member")
                    if entry.is_dir():
                        continue
                    require(name, "empty file name")
                    with archive.open(entry) as stream:
                        self.put(prefix, name, entry.file_size, stream)
        else:
            # Trivy may recognize go.mod and other sidecars by basename only.
            filename = "go.mod" if fmt == "go" and path.endswith(".mod") else Path(path).name
            self.put(prefix, filename, len(data), source)


def database(cache):
    meta = parse(read(cache / "db" / "metadata.json", 65536))
    require(meta["Version"] == 2, "unsupported database")
    updated = datetime.fromisoformat(meta["UpdatedAt"])
    require(updated.tzinfo is not None, "database timestamp has no timezone")
    info = (cache / "db" / "trivy.db").stat()
    return int(updated.timestamp()), info.st_ino, info.st_mtime_ns, info.st_size


def run_trivy(work, binary, cache, mode):
    cmd = [str(binary), mode, "--cache-dir", str(cache), "--skip-db-update",
           "--disable-telemetry", "--skip-version-check", "--skip-vex-repo-update",
           "--config", "", "--list-all-pkgs", "--ignorefile", "", "--format", "json",
           "--no-progress", "--output", mode + ".json"]
    if mode in ("rootfs", "fs"):
        cmd += ["--scanners", "vuln", "--offline-scan", "--skip-java-db-update", "content"]
    else:
        cmd += ["inventory.json"]
    subprocess.run(cmd, check=True, cwd=work, env={"HOME": str(work), "TMPDIR": str(work)},
                   stdin=subprocess.DEVNULL, timeout=300)
    return parse(read(work / (mode + ".json")))


def summarize(report, bundle_digest, bundle, policy):
    fields = {"submission_digest", "database_updated_at", "scanned_at", "scans", "policy",
              "subjects", "sbom_digest"}
    subjects = statements(bundle)
    require(set(report) == fields and report["policy"] == policy and
            report["subjects"] == subjects and report["sbom_digest"] == bundle["sbom_digest"] and
            report["submission_digest"] == bundle_digest, "report does not match submission")
    updated = report["database_updated_at"]
    scanned = report["scanned_at"]
    require(type(scanned) is int and type(updated) is int and
            0 < updated <= scanned <= int(time.time()), "invalid scan time")
    expected = ["filesystem", "filesystem"]
    if bundle["sbom_digest"]:
        expected.append("cyclonedx")
    scans = report["scans"]
    require([scan["ArtifactType"] for scan in scans] == expected, "missing scanner output")
    findings = packages = 0
    primary = str(subjects.index(primary_subject(bundle))) + "/"
    inspected = 0
    for scan in scans:
        require(scan["SchemaVersion"] == 2 and scan["Trivy"]["Version"] == TRIVY_VERSION,
                "unexpected Trivy version or schema")
        identified = 0
        for result in scan.get("Results", []):
            for pkg in result.get("Packages", []):
                if not pkg.get("Version") and pkg.get("Relationship") == "root":
                    continue
                require(pkg["Name"] and pkg["Version"], "unversioned package")
                identified += 1
                # A recognizable companion file alone cannot establish coverage.
                if (scan["ArtifactType"] == "cyclonedx" or len(subjects) == 1 or
                        pkg.get("FilePath", "").startswith(primary) or result.get("Target", "").startswith(primary)):
                    inspected += 1
            for vuln in result.get("Vulnerabilities", []):
                require(vuln["VulnerabilityID"] and vuln["Severity"] in
                        ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"), "invalid finding")
                findings += int(vuln["Severity"] in ("HIGH", "CRITICAL"))
        if scan["ArtifactType"] == "cyclonedx":
            require(identified > 0, "no recognized inventory components")
        packages += identified
    require(inspected > 0,
            "no recognized packages in primary artifact, attach a publisher-signed CycloneDX inventory")
    return packages, findings


def scan(args):
    _, bundle_digest, bundle = verify_bundle(args)
    require(not args.root.is_symlink(), "symlink in package source")
    binary = args.trivy.resolve(strict=True)
    cache = args.cache_dir.resolve(strict=True)
    before = database(cache)
    remaining = MAX_BYTES
    with tempfile.TemporaryDirectory(prefix="package-scan-") as tmp:
        work = Path(tmp)
        (work / "content").mkdir()
        staging = Staging(work / "content")
        for index, entry in enumerate(bundle["subjects"]):
            subject = parse(decode(entry["subject"]))
            data = material(args.root, subject["path"], remaining)
            require(digest(data) == subject["digest"], "publisher digest mismatch")
            remaining -= len(data)
            staging.stage(index, subject["path"], data, subject["format"])
        require(bool(bundle["sbom_digest"]) == bool(args.sbom), "inventory required or unexpected")
        if args.sbom:
            inventory = read(args.sbom)
            require(digest(inventory) == bundle["sbom_digest"], "inventory mismatch")
            check_inventory(inventory, primary_subject(bundle))
            create(work / "inventory.json", inventory)
        scans = [run_trivy(work, binary, cache, mode) for mode in ("rootfs", "fs")]
        if args.sbom:
            scans.append(run_trivy(work, binary, cache, "sbom"))
    require(database(cache) == before, "database changed during scan")
    report = dict(submission_digest=bundle_digest, policy=args.policy, database_updated_at=before[0],
                  subjects=statements(bundle), sbom_digest=bundle["sbom_digest"],
                  scanned_at=int(time.time()), scans=scans)
    count, findings = summarize(report, bundle_digest, bundle, args.policy)
    raw = canonical(report)
    require(len(raw) <= MAX_REPORT, "report size limit")
    create(args.report, raw)
    print(f"Package records {count}, HIGH/CRITICAL records {findings}, report digest {digest(raw)}")


def decide(args):
    publisher, bundle_digest, bundle = verify_bundle(args)
    reviewer = private_key(args.reviewer_key)
    require(public_bytes(reviewer.public_key()) != public_bytes(publisher), "keys must be independent")
    require(0 < args.ttl <= 604800 and 0 < args.max_database_age <= 2592000 and
            args.minimum_database_time >= 0, "invalid age bounds")
    raw = read(args.report)
    require(digest(raw) == args.confirm, "reviewed report digest mismatch")
    report = parse(raw)
    _, findings = summarize(report, bundle_digest, bundle, args.policy)
    now = int(time.time())
    updated = report["database_updated_at"]
    expires = now + args.ttl
    if args.verdict == "approve":
        require(findings == 0, "HIGH/CRITICAL findings prevent approval")
        require(updated >= args.minimum_database_time and now - updated <= args.max_database_age,
                "database does not satisfy freshness policy")
        expires = report["scanned_at"] + args.ttl
        require(now < expires, "scan expired, rescan required")
    review = dict(verdict=args.verdict, reviewed_at=now, expires_at=expires,
                  scanner="trivy", scanner_version=TRIVY_VERSION, database_updated_at=updated,
                  report_digest=args.confirm, policy=args.policy, findings=findings)
    decisions = [issue(entry, reviewer, review) for entry in bundle["subjects"]]
    args.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, _ in decisions:
        path = args.directory / name
        require(args.replace or not path.exists(), "decision exists, use --replace for a new review")
    for name, data in decisions:
        path = args.directory / name
        with tempfile.TemporaryDirectory(dir=args.directory) as stage:
            temp = Path(stage) / "decision"
            create(temp, data)
            if args.replace:
                temp.replace(path)
            else:
                os.link(temp, path)
        print(args.verdict, path)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    keys = commands.add_parser("keygen")
    keys.add_argument("--private", type=Path, required=True)
    keys.add_argument("--public", type=Path, required=True)
    keys.set_defaults(run=keygen)

    submit = commands.add_parser("sign")
    submit.add_argument("--publisher-key", type=Path, required=True)
    submit.add_argument("--project-id", type=int, required=True)
    submit.add_argument("--project", required=True)
    submit.add_argument("--format", choices=FORMATS, required=True)
    submit.add_argument("--origin", required=True)
    submit.add_argument("--assets-origin", default="")
    submit.add_argument("--path", action="append", required=True)
    submit.set_defaults(run=sign)

    scanner = commands.add_parser("scan")
    scanner.add_argument("--trivy", type=Path, required=True)
    scanner.add_argument("--cache-dir", type=Path, required=True)
    scanner.set_defaults(run=scan)

    review = commands.add_parser("decide")
    review.add_argument("--verdict", choices=["approve", "quarantine", "revoke"], required=True)
    review.add_argument("--reviewer-key", type=Path, required=True)
    review.add_argument("--confirm", required=True, help="trusted report sha256:<hex> inspected by reviewer")
    review.add_argument("--ttl", type=int, default=86400)
    review.add_argument("--max-database-age", type=int, default=172800)
    review.add_argument("--minimum-database-time", type=int, default=0)
    review.add_argument("--directory", type=Path, required=True)
    review.add_argument("--replace", action="store_true")
    review.set_defaults(run=decide)

    for stage in (submit, scanner, review):
        stage.add_argument("--submission", type=Path, required=True)
    for stage in (submit, scanner):
        stage.add_argument("--root", type=Path, required=True)
        stage.add_argument("--sbom", type=Path)
    for stage in (scanner, review):
        stage.add_argument("--policy", required=True)
        stage.add_argument("--publisher-public", type=Path, required=True)
        stage.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command in ("scan", "decide"):
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", args.policy), "invalid policy")
        args.run(args)
    except InvalidSignature:
        parser.error("invalid publisher signature")
    except (ValueError, KeyError, TypeError, AttributeError, OSError, EOFError, OverflowError,
            subprocess.SubprocessError, zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
