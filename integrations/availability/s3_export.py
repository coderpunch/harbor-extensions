"""Read-only export of a versioned Distribution v2 prefix for fenced Harbor captures."""
from base64 import b64encode
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import stat
import tempfile

from switchover import Refused, require


@dataclass(frozen=True)
class Storage:
    bucket: str
    region: str
    owner: str
    prefix: str
    maxObjects: int
    maxBytes: int
    maxVersions: int

    @property
    def target(self):
        return dict(Bucket=self.bucket, ExpectedBucketOwner=self.owner)


@dataclass(frozen=True)
class Version:
    id: str
    etag: str
    size: int


def load_config(raw):
    """Validate the exact approval input without loading credentials or making requests."""
    require(type(raw) is dict and set(raw) == set(Storage.__annotations__), "Check S3 export fields")
    cfg = Storage(**raw)
    require(all(isinstance(v, str) for v in (cfg.bucket, cfg.region, cfg.owner, cfg.prefix))
            and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", cfg.bucket)
            and re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-[1-9][0-9]*", cfg.region)
            and re.fullmatch(r"[0-9]{12}", cfg.owner)
            and len(cfg.prefix) <= 512
            and re.fullmatch(r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}/)*docker/registry/v2/", cfg.prefix),
            "Check S3 bucket, region, expected owner and Distribution v2 prefix")
    require(all(type(n) is int and 0 < n < 2**63
                for n in (cfg.maxObjects, cfg.maxBytes, cfg.maxVersions))
            and cfg.maxVersions >= cfg.maxObjects, "Check S3 export size and inventory bounds")
    return cfg


def _client(region):
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        raise Refused("The optional S3 exporter requires boto3 and botocore") from None
    options = Config(signature_version="s3v4", ignore_configured_endpoint_urls=True,
                     connect_timeout=5, read_timeout=60,
                     retries={"mode": "standard", "total_max_attempts": 3})
    return boto3.session.Session().client("s3", region_name=region, config=options, use_ssl=True)


def _pages(cfg, operation, markers):
    """Reject partial pages, cursors that cycle and responses for another prefix."""
    seen = set()
    args = dict(cfg.target, Prefix=cfg.prefix)
    while True:
        page = operation(**args)
        require(page.get("Name") == cfg.bucket and page.get("Prefix") == cfg.prefix
                and not page.get("CommonPrefixes") and type(page.get("IsTruncated")) is bool,
                "Unexpected S3 listing or incomplete pagination")
        yield page
        if not page["IsTruncated"]:
            break
        cursor = tuple(page.get(out_name) for out_name in markers)
        require(all(isinstance(v, str) and v for v in cursor) and cursor not in seen,
                "Incomplete or repeated S3 cursor")
        seen.add(cursor)
        args.update(zip(markers.values(), cursor))


def _current(cfg, client, versions):
    """Independently require the live namespace to agree with the version listing."""
    remaining = set(versions)
    for page in _pages(cfg, client.list_objects_v2, {"NextContinuationToken": "ContinuationToken"}):
        rows = page.get("Contents", [])
        require(page.get("KeyCount") == len(rows) and rows, "Empty or incomplete S3 object page")
        for row in rows:
            key = row["Key"]
            require(key in remaining and versions[key].size == row["Size"]
                    and versions[key].etag == row["ETag"], "S3 object and version listings differ")
            remaining.remove(key)
    require(not remaining, "S3 listing omitted a current version")


def _inventory(cfg, client):
    require(client.get_bucket_versioning(**cfg.target).get("Status") == "Enabled",
            "S3 bucket versioning must be enabled throughout capture")
    pending = client.list_multipart_uploads(**cfg.target, Prefix=cfg.prefix, MaxUploads=1)
    require(pending.get("IsTruncated") is False and not pending.get("Uploads"),
            "Drain S3 multipart uploads before capture")
    history, latest, keys, versions = {}, set(), set(), {}
    total = 0
    markers = {"NextKeyMarker": "KeyMarker", "NextVersionIdMarker": "VersionIdMarker"}
    for page in _pages(cfg, client.list_object_versions, markers):
        require(page.get("Versions") or page.get("DeleteMarkers"), "Empty S3 version page")
        for group in ("Versions", "DeleteMarkers"):
            for row in page.get(group, []):
                key, vid = row["Key"], row["VersionId"]
                require(len(history) < cfg.maxVersions and key.startswith(cfg.prefix)
                        and isinstance(vid, str) and vid and (key, vid) not in history
                        and type(row.get("IsLatest")) is bool,
                        "Invalid, duplicate or excessive S3 version history")
                keys.add(key)
                history[(key, vid)] = (group, row["IsLatest"])
                if not row["IsLatest"]:
                    continue
                require(key not in latest and vid != "null", "Ambiguous or unversioned S3 key")
                latest.add(key)
                if group == "DeleteMarkers":
                    continue
                size, etag = row["Size"], row["ETag"]
                require(type(size) is int and size >= 0 and isinstance(etag, str) and etag,
                        "Missing S3 object size or ETag")
                total += size
                require(len(versions) < cfg.maxObjects and total <= cfg.maxBytes,
                        "S3 current inventory exceeds the approved limits")
                versions[key] = Version(vid, etag, size)
    require(versions and latest == keys, "Missing current S3 versions")
    _current(cfg, client, versions)
    return versions, history


HEX = r"[0-9a-f]{64}"
BLOB = re.compile(r"blobs/sha256/([0-9a-f]{2})/(" + HEX + r")/data")
LINK = re.compile(
    r"repositories/(?:[a-z0-9][a-z0-9._-]{0,254}/)+"
    r"(?:(?:_layers|_manifests/revisions|_manifests/tags/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}/index)"
    r"/sha256/(" + HEX + r")|_manifests/tags/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}/current)/link"
)


def _download(cfg, client, key, version, dest):
    response = client.get_object(**cfg.target, Key=key, VersionId=version.id,
                                 IfMatch=version.etag, ChecksumMode="ENABLED")
    digest = sha256()
    received = 0
    with closing(response["Body"]) as body:
        require(response.get("VersionId") == version.id and response.get("ETag") == version.etag
                and response.get("ContentLength") == version.size and "ContentRange" not in response
                and not response.get("DeleteMarker"), "Unexpected S3 download metadata")
        while block := body.read(1024 * 1024):
            received += len(block)
            require(received <= version.size, "S3 object exceeds its listed size")
            digest.update(block)
            dest.write(block)
    require(received == version.size, "Incomplete S3 download")
    if response.get("ChecksumType") == "FULL_OBJECT" and "ChecksumSHA256" in response:
        require(response["ChecksumSHA256"] == b64encode(digest.digest()).decode("ascii"),
                "S3 object checksum mismatch")
    return digest.hexdigest()


def _layout(cfg, versions):
    sample = None
    for key, version in versions.items():
        relative = key[len(cfg.prefix):]
        blob, link = BLOB.fullmatch(relative), LINK.fullmatch(relative)
        require(blob or link, "Unsupported registry path or upload residue in the S3 prefix")
        if link:
            require(version.size == 71, "Invalid Distribution link size")
            sample = key
        else:
            require(blob[1] == blob[2][:2], "Unexpected blob directory")
    require(sample, "Missing registry repository links")
    return sample


def _check_link(cfg, key, data, versions):
    link = LINK.fullmatch(key[len(cfg.prefix):])
    target = data[7:]
    require(re.fullmatch("sha256:" + HEX, data) and (link[1] is None or link[1] == target)
            and f"{cfg.prefix}blobs/sha256/{target[:2]}/{target}/data" in versions,
            "Invalid registry link or missing S3 blob")


def _export(cfg, client, versions, directory):
    _layout(cfg, versions)
    for key, version in versions.items():
        relative = key[len(cfg.prefix):]
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with path.open("xb") as dest:
            os.fchmod(dest.fileno(), 0o600)
            content_digest = _download(cfg, client, key, version, dest)
        blob = BLOB.fullmatch(relative)
        if blob:
            require(blob[2] == content_digest, "A registry blob has the wrong digest")
        else:
            _check_link(cfg, key, path.read_text(encoding="ascii"), versions)


@contextmanager
def _sanitize():
    """Keep SDK exceptions, request URLs, object keys and response bodies out of operator logs."""
    try:
        yield
    except Refused:
        raise
    except Exception:
        raise Refused("S3 export failed. Check access, inventory, network and staging space") from None


def probe(config):
    """Preflight version listings and a pinned read before closing writes."""
    with _sanitize(), closing(_client(config.region)) as client:
        versions, _ = _inventory(config, client)
        key = _layout(config, versions)
        link = BytesIO()
        _download(config, client, key, versions[key], link)
        _check_link(config, key, link.getvalue().decode("ascii"), versions)


@contextmanager
def stage(config, parent):
    """The caller must keep writes fenced and defer publishing until successful context exit."""
    with _sanitize():
        root = Path(parent)
        meta = root.lstat()
        require(root.is_absolute() and root.resolve() == root and stat.S_ISDIR(meta.st_mode)
                and meta.st_uid == os.geteuid() and not (meta.st_mode & 0o077) and not any(root.iterdir()),
                "S3 staging requires a real, private, empty directory owned by the capture account")
        client = _client(config.region)
    with closing(client), tempfile.TemporaryDirectory(dir=root, prefix="s3-export-") as tmp:
        directory = Path(tmp)
        with _sanitize():
            versions, history = _inventory(config, client)
            _export(config, client, versions, directory)
            require(_inventory(config, client) == (versions, history), "S3 source changed during staging")
        yield directory
        with _sanitize():
            require(_inventory(config, client) == (versions, history), "S3 source changed during capture")
