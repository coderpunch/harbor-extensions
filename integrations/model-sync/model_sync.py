#!/usr/bin/env python3
"""Plan or publish a Hugging Face model as a Harbor ModelPack artifact."""

import argparse
from fnmatch import fnmatchcase
import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


HUB = "https://huggingface.co"
MODEL = "application/vnd.cncf.model."
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MAX_METADATA = 16 * 1024 * 1024
COMMIT = re.compile("[a-f0-9]{40}")
PART = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
TARGET = re.compile(rf"[a-z0-9][a-z0-9.-]*(?::[0-9]{{1,5}})?(?:/{PART}){{2,}}")
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")


class SyncError(Exception):
    pass


class HubRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        host = url.hostname or ""
        if (url.scheme != "https" or url.username is not None or url.port not in (443, None)
                or not (host == "huggingface.co" or host.endswith((".huggingface.co", ".hf.co")))):
            raise SyncError("Unexpected Hub download redirect")
        follow = super().redirect_request(req, fp, code, msg, headers, newurl)
        if host == "huggingface.co" and req.has_header("Authorization"):
            follow.add_unredirected_header("Authorization", req.get_header("Authorization"))
        return follow


def fetch(path, token_file):
    request = Request(HUB + path, headers={"User-Agent": "harbor-model-sync/1"})
    if token_file:
        # CDN redirects receive a signed URL. Never forward the Hub credential.
        token = token_file.read_text().strip()
        if not token:
            raise SyncError("Empty Hub credential file")
        request.add_unredirected_header("Authorization", "Bearer " + token)
    return build_opener(HubRedirect()).open(request, timeout=90)


def media_type(name):
    if re.fullmatch(r"(readme|license|notice)(\.txt)?", Path(name).name, re.I) or name.endswith(".md"):
        return MODEL + "doc.v1.raw"
    if name.endswith((".safetensors", ".gguf", ".onnx")):
        return MODEL + "weight.v1.raw"
    if name.endswith((".json", ".txt", ".model", ".tiktoken", ".jinja", ".yaml", ".yml")):
        return MODEL + "weight.config.v1.raw"
    raise SyncError("Unsupported file type in selection. Narrow --include or add --exclude")


def plan(args):
    ref = args.revision or args.track
    if not REPO.fullmatch(args.model) or not TARGET.fullmatch(args.destination):
        raise SyncError("Expected owner/model and registry/project/repository without a tag")
    if args.revision is not None and not COMMIT.fullmatch(args.revision):
        raise SyncError("Use a full lowercase commit hash with --revision")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./-]*", ref) or ".." in ref:
        raise SyncError("Invalid Hub revision")
    with fetch(f"/api/models/{args.model}/revision/{quote(ref, safe='')}?blobs=true", args.hf_token_file) as r:
        data = r.read(MAX_METADATA + 1)
    if len(data) > MAX_METADATA:
        raise SyncError("Hub metadata exceeds 16 MiB")
    info = json.loads(data)
    sha = info["sha"]
    if info["id"] != args.model or not COMMIT.fullmatch(sha) or (args.revision and sha != ref):
        raise SyncError("Hub repository or commit does not match the requested model")
    card = info.get("cardData")
    licenses = card.get("license") if isinstance(card, dict) else None
    if isinstance(licenses, str):
        licenses = [licenses]
    if (not isinstance(licenses, list) or not licenses
            or any(not isinstance(x, str) or not x.strip() or x not in args.allow_license for x in licenses)):
        raise SyncError("Missing or unapproved model card license")
    selected = {}
    size = 0
    for item in info["siblings"]:
        name = item["rfilename"]
        if (not any(fnmatchcase(name, p) for p in args.include)
                or any(fnmatchcase(name, p) for p in args.exclude)):
            continue
        if (name in selected or len(name) > 512
                or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_. +@-]*", p) for p in name.split("/"))):
            raise SyncError("Unsafe or duplicate file path in selection")
        media_type(name)
        if type(item["size"]) is not int or item["size"] < 0:
            raise SyncError("Missing or invalid file size")
        if "lfs" in item:
            if (not re.fullmatch("[0-9a-f]{64}", item["lfs"]["sha256"])
                    or item["lfs"]["size"] != item["size"]):
                raise SyncError("Invalid LFS metadata")
        elif not COMMIT.fullmatch(item["blobId"]):
            raise SyncError("Invalid Git blob ID")
        size += item["size"]
        selected[name] = item
    if size > args.max_bytes or len(selected) > 4096:
        raise SyncError("Selection exceeds the byte or file limit")
    if any(str(parent) in selected for name in selected for parent in Path(name).parents):
        raise SyncError("Conflicting file and directory paths")
    if not any(media_type(name) == MODEL + "weight.v1.raw" for name in selected):
        raise SyncError("Select at least one safetensors, GGUF or ONNX weight file")
    return sha, licenses, [selected[name] for name in sorted(selected)]


def download(root, args, sha, item):
    """Only write to paths we generate. Hash the Git blob or LFS content while streaming."""
    path = f"/{args.model}/resolve/{sha}/{quote(item['rfilename'])}"
    size = item["size"]
    content = hashlib.sha256()
    git = hashlib.sha1(f"blob {size}\0".encode(), usedforsecurity=False)
    pending = root / "partial"
    with fetch(path, args.hf_token_file) as source, pending.open("xb") as out:
        remaining = size
        while remaining:
            chunk = source.read(min(1024 * 1024, remaining))
            if not chunk:
                raise SyncError("Truncated Hub file")
            remaining -= len(chunk)
            content.update(chunk)
            if "lfs" not in item:
                git.update(chunk)
            out.write(chunk)
        if source.read(1):
            raise SyncError("Oversized Hub file")
    digest = content.hexdigest()
    if "lfs" in item:
        if digest != item["lfs"]["sha256"]:
            raise SyncError("LFS content digest mismatch")
    elif git.hexdigest() != item["blobId"]:
        raise SyncError("Git blob ID mismatch")
    pending.replace(root / "blobs/sha256" / digest)
    return digest


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def descriptor(media, digest, size):
    return {"mediaType": media, "size": size, "digest": "sha256:" + digest}


def write_object(root, media, data):
    raw = encode(data)
    digest = hashlib.sha256(raw).hexdigest()
    (root / "blobs/sha256" / digest).write_bytes(raw)
    return descriptor(media, digest, len(raw))


def prepare(root, args, sha, licenses, files):
    """Build the deterministic manifest before downloading large, already-addressed LFS blobs."""
    (root / "blobs/sha256").mkdir(parents=True)
    layers = []
    for item in files:
        digest = item["lfs"]["sha256"] if "lfs" in item else download(root, args, sha, item)
        name = item["rfilename"]
        layer = descriptor(media_type(name), digest, item["size"])
        metadata = {"name": name, "mode": 0o644, "uid": 0, "gid": 0, "size": item["size"],
                    "mtime": "1970-01-01T00:00:00Z", "typeflag": 48}
        layer["annotations"] = {"org.opencontainers.image.title": name, "org.cncf.model.filepath": name,
                                "org.cncf.model.file.mediatype.untested": "true",
                                "org.cncf.model.file.metadata+json": encode(metadata).decode()}
        layers.append(layer)
    source = f"{HUB}/{args.model}/tree/{sha}"
    config = write_object(root, MODEL + "config.v1+json", {
        "descriptor": {"name": args.model, "revision": sha, "sourceURL": source, "licenses": licenses},
        "modelfs": {"type": "layers", "diffIds": [layer["digest"] for layer in layers]},
        "config": {},
    })
    manifest = write_object(root, MANIFEST, {
        "schemaVersion": 2, "mediaType": MANIFEST, "artifactType": MODEL + "manifest.v1+json",
        "config": config, "layers": layers, "annotations": {
            "org.opencontainers.image.source": source, "org.opencontainers.image.revision": sha,
        },
    })
    manifest["annotations"] = {"org.opencontainers.image.ref.name": sha}
    (root / "index.json").write_bytes(encode({"schemaVersion": 2, "manifests": [manifest]}))
    (root / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))
    return manifest["digest"]


def resolve(target, credentials):
    result = subprocess.run(["oras", "resolve", "--registry-config", str(credentials), target],
                            capture_output=True, text=True, timeout=90)
    if result.returncode:
        if result.stderr.strip().endswith(f"{target}: not found"):
            return None
        raise SyncError("ORAS lookup failed. Check Harbor access and project")
    return result.stdout.strip()


def sync(args):
    sha, licenses, files = plan(args)
    target = f"{args.destination}:{sha}"
    print(json.dumps({"target": target, "licenses": licenses, "bytes": sum(f["size"] for f in files),
                      "files": [f["rfilename"] for f in files]}, sort_keys=True), flush=True)
    if not args.apply:
        return
    version = subprocess.run(["oras", "version"], capture_output=True, text=True, timeout=15)
    if version.returncode or not re.search(r"^Version:\s+1\.5\.0$", version.stdout, re.M):
        raise SyncError("Expected ORAS 1.5.0. Run install-oras.sh")
    with TemporaryDirectory(prefix="model-sync-") as tmp:
        root = Path(tmp)
        digest = prepare(root, args, sha, licenses, files)
        existing = resolve(target, args.registry_config)
        if existing == digest:
            print("Already published", digest)
            return
        if existing is not None:
            raise SyncError("Commit tag already has different content. Use a separate repository for variants")
        for item in files:
            if "lfs" in item:
                download(root, args, sha, item)
        if resolve(target, args.registry_config) is not None:
            raise SyncError("Commit tag appeared during download. Re-run to compare the digest")
        result = subprocess.run(["oras", "cp", "--from-oci-layout", "--to-registry-config",
                                 str(args.registry_config), f"{root}:{sha}", target], capture_output=True)
        if result.returncode or resolve(target, args.registry_config) != digest:
            raise SyncError("ORAS copy failed or Harbor returned an unexpected digest")
        print("Verified", args.destination + "@" + digest)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("model", help="Hub owner/model")
    parser.add_argument("destination", help="Harbor host/project/repository, no tag")
    revision = parser.add_mutually_exclusive_group(required=True)
    revision.add_argument("--revision", help="Exact 40-character Hub commit")
    revision.add_argument("--track", help="Explicitly follow this branch or tag, pinned per run")
    parser.add_argument("--allow-license", action="append", required=True, help="Accepted model card ID, repeatable")
    parser.add_argument("--include", action="append", required=True, help="File glob, repeatable")
    parser.add_argument("--exclude", action="append", default=[], help="Exclusion glob, repeatable")
    parser.add_argument("--max-bytes", type=int, default=10 * 1024**3)
    parser.add_argument("--hf-token-file", type=Path, help="Optional mounted read-only Hub token")
    parser.add_argument("--registry-config", type=Path, help="Mounted Docker config.json for ORAS")
    parser.add_argument("--apply", action="store_true", help="Download, verify and publish (default is plan only)")
    args = parser.parse_args(argv)
    if args.apply and not (args.registry_config and args.registry_config.is_file()):
        parser.error("--apply requires a readable --registry-config file")
    return args


if __name__ == "__main__":
    try:
        sync(parse_args(sys.argv[1:]))
    except SyncError as error:
        sys.exit(str(error))
    except HTTPError as error:
        sys.exit(f"Hub request failed (HTTP {error.code})")
    except (OSError, http.client.HTTPException, subprocess.SubprocessError,
            ValueError, TypeError, KeyError, AttributeError) as error:
        # Exceptions can expose signed URLs or authorization headers.
        sys.exit("Model sync failed (" + type(error).__name__ + ")")
