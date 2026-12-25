#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a deterministic SPDX 2.3 inventory from both verified Portal images."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import runpy
import tarfile
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
HTML = "usr/share/nginx/html/"
EVIDENCE = "usr/share/harbor-build/"
APPS = {"angular": "@angular/core", "swagger": "swagger-ui"}
ARCHES = {"amd64", "arm64"}
MIB = 1024 * 1024
MODULE = r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(name):
    name = name.removeprefix("./")
    require("\\" not in name and "\n" not in name and "\r" not in name
            and not set(name.split("/")).intersection({"", ".", ".."}), "ambiguous path")
    return name


def sums(raw, assets=False):
    result = {}
    for line in raw.decode("utf-8").splitlines():
        digest, sep, path = line.partition("  ")
        require(sep and re.fullmatch("[a-f0-9]{64}", digest)
                and path.startswith("./") == assets, "invalid checksum entry")
        path = canonical(path)
        require(path not in result, "duplicate checksum entry")
        result[path] = digest
    require(result, "empty checksum list")
    return result


def relevant(name):
    return any(name.startswith(prefix) or prefix.startswith(name + "/") for prefix in (HTML, EVIDENCE))


def overlay(files, layer):
    """Resolve OCI whiteouts against lower layers only. Never extract or follow links."""
    additions, seen = {}, set()
    total = 0
    for member in layer:
        if member.isdir() and member.name in (".", "./"):
            continue
        name = canonical(member.name)
        parent, _, base = name.rpartition("/")
        if base.startswith(".wh."):
            require(member.isfile() and not member.size, "invalid whiteout")
            prefix = parent + "/" if parent else ""
            if base == ".wh..wh..opq":
                deleted = [key for key in files if key.startswith(prefix)]
            else:
                target = canonical(prefix + base[4:])
                deleted = [key for key in files if key == target or key.startswith(target + "/")]
            for key in deleted:
                del files[key]
            continue
        if not relevant(name):
            continue
        require(name not in seen, "duplicate layer path")
        seen.add(name)
        if member.isdir():
            require(name not in files, "directory replacing regular file")
            continue
        require(name.startswith((HTML, EVIDENCE)) and member.isfile() and not member.issparse(),
                "non-regular Portal input")
        total += member.size
        require(member.size <= 32 * MIB and total <= 96 * MIB, "oversized Portal input")
        with layer.extractfile(member) as stream:
            additions[name] = stream.read()
    files.update(additions)
    require(sum(map(len, files.values())) <= 96 * MIB, "oversized Portal filesystem")


def verify_files(files, revision, pins):
    require(files[EVIDENCE + "revision"] == (revision + "\n").encode(), "wrong upstream revision")
    locks = {app: files[EVIDENCE + app + "/package-lock.json"] for app in APPS}
    require(pins == {app + "/package-lock.json": sha(raw) for app, raw in locks.items()},
            "unexpected npm lockfile")
    assets = {key[len(HTML):]: data for key, data in files.items()
              if key.startswith(HTML) and not key.startswith(HTML + "cp/")}
    manifest = files[EVIDENCE + "SHA256SUMS"]
    require({path: sha(data) for path, data in assets.items()} == sums(manifest, assets=True),
            "missing, extra or changed frontend asset")
    main, = [f for f in assets if re.fullmatch(r"main-[A-Z0-9]{8}\.js", f)]
    require(f'src="{main}"'.encode() in assets["index.html"] and b"/cp/panel.js" in assets["index.html"]
            and b"swagger-ui.bundle.js" in assets["swagger-ui-index.html"]
            and assets["swagger.json"] and assets["3rdpartylicenses.txt"], "incomplete Portal entry points")
    # Angular's application builder puts the framework in a shared ES module.
    # Check the entry point's own static imports, ignoring unrelated chunks.
    imports = re.findall(rb'\bfrom"\./(chunk-[A-Z0-9]{8}\.js)"', assets[main])
    require(imports and all(name.decode() in assets for name in imports), "missing Angular imports")
    angular = b"\n".join(assets[name.decode()] for name in imports)
    return locks, angular, assets["swagger-ui.bundle.js"], assets["3rdpartylicenses.txt"], sha(manifest)


def packages(app, raw, code, licenses, distinct):
    """Cover the production closure plus packages identified by Angular's license output."""
    doc = json.loads(raw, object_pairs_hook=distinct)
    entries = doc["packages"]
    key = APPS[app]
    require(doc["lockfileVersion"] == 3 and key in entries[""]["dependencies"],
            "expected a production npm v3 lockfile")
    version = entries["node_modules/" + key]["version"].encode()
    marker = b'"ng-version","' if app == "angular" else b'PACKAGE_VERSION:"'
    require(marker + version + b'"' in code, "frontend version differs from lockfile")
    # Angular's compiler can inject a helper (e.g. @babel/runtime) from a tool dependency.
    named = set()
    if app == "angular":
        named = set(re.findall(r"^Package: (.+)$", licenses.decode(), flags=re.MULTILINE))
        require(key in named, "missing Angular license notices")
    result = []
    for path, item in sorted(entries.items()):
        if not path:
            continue
        name = path.rsplit("node_modules/", 1)[-1]
        listed = path == "node_modules/" + name and name in named
        version = item["version"]
        require(re.fullmatch(f"(?:node_modules/{MODULE}/)*node_modules/{MODULE}", path)
                and item.get("name", name) == name
                and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?", version),
                "invalid npm package identity")
        expected = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
        require(item["resolved"] == expected, "unexpected npm source")
        algorithm, _, value = item["integrity"].partition("-")
        checksum = base64.b64decode(value, validate=True)
        require(algorithm == "sha512" and len(checksum) == 64, "missing npm integrity")
        if item.get("dev") and not listed:
            continue
        status = "Angular license notice" if listed else "production lock entry"
        result.append({
            "SPDXID": f"SPDXRef-frontend-{app}-{sha(path.encode())[:24]}",
            "name": name, "versionInfo": version, "downloadLocation": expected,
            "filesAnalyzed": False, "licenseConcluded": "NOASSERTION",
            "licenseDeclared": item.get("license") or "NOASSERTION", "copyrightText": "NOASSERTION",
            "checksums": [{"algorithm": "SHA512", "checksumValue": checksum.hex()}],
            "sourceInfo": f"Harbor Portal {app} {status}, {path}. Checksum covers the npm tarball.",
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": f"pkg:npm/{quote(name)}@{quote(version)}"}],
        })
    require(({key} | named) <= {p["name"] for p in result}, "missing frontend package")
    return result


def _inventory(archive_path: Path, digest: str):
    # Reuse the release builder's strict OCI descriptor checks and JSON parser.
    helper = runpy.run_path(str(ROOT / "scripts/release-evidence.py"))
    prepare = (ROOT / "scripts/prepare.sh").read_text()
    revision, = re.findall(r"^commit=([a-f0-9]{40})$", prepare, re.MULTILINE)
    version, = re.findall(r"^source_version=(v\d+\.\d+\.\d+)$", prepare, re.MULTILINE)
    pins = sums((ROOT / "portal/build/locks.sha256").read_bytes())
    builds = {}
    with tarfile.open(archive_path, "r:") as archive:
        reader = helper["Archive"](archive)
        index, = reader.read("index.json")["manifests"]
        require(index["digest"] == digest, "unexpected Portal index digest")
        image = index["annotations"]["io.containerd.image.name"]
        require(re.fullmatch(r"ghcr.io/[A-Za-z0-9_.-]+/harbor-portal:" + re.escape(version)
                             + r"-cp\.\d+(?:\.\d+)?", image), "unexpected Portal image")
        created = datetime.fromisoformat(index["annotations"]["org.opencontainers.image.created"])
        require(created.tzinfo is not None, "missing OCI timestamp zone")
        for desc in reader.blob(index)["manifests"]:
            if desc.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest":
                require(desc["platform"] == {"os": "unknown", "architecture": "unknown"},
                        "unexpected attestation platform")
                continue
            arch = desc["platform"]["architecture"]
            require(arch in ARCHES and arch not in builds and desc["platform"]["os"] == "linux",
                    "duplicate or unexpected platform")
            manifest = reader.blob(desc)
            config = reader.blob(manifest["config"])
            labels = config["config"]["Labels"]
            require(config["architecture"] == arch and config["os"] == "linux"
                    and labels["io.coderpunch.harbor.upstream"] == "https://github.com/goharbor/harbor/tree/" + version
                    and labels["org.opencontainers.image.version"] == image.split(":")[-1], "wrong Portal build")
            files = {}
            for layer in manifest["layers"]:
                reader.blob(layer, decode=False)
                blob = reader.members["blobs/" + layer["digest"].replace(":", "/")]
                with archive.extractfile(blob) as stream, tarfile.open(fileobj=stream, mode="r|*") as tf:
                    overlay(files, tf)
            builds[arch] = verify_files(files, revision, pins)
    require(set(builds) == ARCHES, "missing Portal platform")
    require(builds["amd64"] == builds["arm64"], "architectures ship different frontend builds")
    locks, angular, swagger, licenses, assets = builds["amd64"]
    packages_all = []
    for app, code in (("angular", angular), ("swagger", swagger)):
        packages_all.extend(packages(app, locks[app], code, licenses, helper["distinct"]))
    ids = {p["SPDXID"] for p in packages_all}
    require(len(ids) == len(packages_all), "duplicate frontend SPDX ID")
    comment = (
        f"Harbor Portal source {revision}. Linux amd64 and arm64 asset manifest SHA256 {assets}. "
        + "".join(f"{app} lock SHA256 {sha(locks[app])}. " for app in APPS)
        + "Includes non-development npm dependencies and Angular license notices. "
          "The lock inventory can include packages removed during bundling."
    )
    doc = {
        "SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
        "name": image + "@" + digest,
        "documentNamespace": "https://" + image.partition(":")[0] + "/spdx/" + digest[7:],
        "creationInfo": {"created": created.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "creators": ["Tool: coderpunch-portal-inventory-1"], "comment": comment},
        "packages": packages_all,
        "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                           "relatedSpdxElement": x} for x in sorted(ids)],
    }
    return doc, locks


def generate(archive_path: Path, digest: str) -> dict:
    """Return the verified Portal SPDX document for the signed release and scans."""
    return _inventory(archive_path, digest)[0]


def verified_locks(archive_path: Path, digest: str) -> dict[str, bytes]:
    """Return the verified complete npm lockfiles, including build-only inputs."""
    return _inventory(archive_path, digest)[1]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--archive", type=Path, required=True)
    cli.add_argument("--digest", required=True)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    try:
        report = generate(args.archive, args.digest)
        args.output.write_text(json.dumps(report, separators=(",", ":")) + "\n", encoding="utf-8")
    except (TypeError, ValueError, KeyError, AttributeError, OSError, tarfile.TarError) as exc:
        cli.error(f"cannot verify Portal inventory. {exc}")
