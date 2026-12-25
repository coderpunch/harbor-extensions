#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build index predicates from an exact, locally tested BuildKit OCI archive."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tarfile
from uuid import uuid4

SLSA = "https://slsa.dev/provenance/v1"
SPDX = "https://spdx.dev/Document"
PLATFORMS = {"amd64", "arm64"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def distinct(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


class Archive:
    """Resolve descriptors by content, without extracting paths or following links."""

    def __init__(self, archive):
        self.tar = archive
        self.members = {}
        self.checked = {}
        for member in archive:
            name = member.name.removeprefix("./")
            require(name not in self.members, "duplicate archive path")
            self.members[name] = member

    def read(self, name, descriptor=None, decode=True):
        member = self.members[name]
        require(member.isfile(), "expected an ordinary file")
        if descriptor:
            require(member.size == descriptor["size"], "descriptor size mismatch")
        if decode:
            require(member.size <= 64 * 1024**2, "metadata exceeds 64 MiB")
        data = bytearray()
        hasher = hashlib.sha256()
        with self.tar.extractfile(member) as stream:
            while chunk := stream.read(1024**2):
                hasher.update(chunk)
                if decode:
                    data.extend(chunk)
        if descriptor:
            require("sha256:" + hasher.hexdigest() == descriptor["digest"], "blob digest mismatch")
            self.checked[descriptor["digest"]] = member.size
        if decode:
            return json.loads(data, object_pairs_hook=distinct)

    def blob(self, descriptor, decode=True):
        digest = descriptor["digest"]
        require(re.fullmatch("sha256:[a-f0-9]{64}", digest), "invalid SHA256 descriptor")
        if decode or digest not in self.checked:
            return self.read("blobs/" + digest.replace(":", "/"), descriptor, decode)
        require(self.checked[digest] == descriptor["size"], "descriptor size mismatch")

    def statements(self, evidence, manifest):
        document = self.blob(evidence)
        if "subject" in document:
            require(document["subject"]["digest"] == manifest, "attestation manifest subject mismatch")
        self.blob(document["config"])
        predicates = {}
        for layer in document["layers"]:
            require(layer["mediaType"] == "application/vnd.in-toto+json", "unexpected evidence layer")
            statement = self.blob(layer)
            kind = statement["predicateType"]
            require(statement["_type"] == "https://in-toto.io/Statement/v1", "unexpected statement version")
            require(kind == layer["annotations"]["in-toto.io/predicate-type"], "predicate type mismatch")
            require(kind in (SLSA, SPDX) and kind not in predicates, "unexpected or duplicate predicate")
            subjects = statement["subject"]
            require(subjects and all(s["digest"]["sha256"] == manifest.split(":")[1] for s in subjects),
                    "statement does not describe this platform")
            predicates[kind] = (layer["digest"], statement["predicate"])
        require(set(predicates) == {SLSA, SPDX}, "missing platform evidence")
        return predicates

    def platforms(self, digest, source, revision):
        root, = self.read("index.json")["manifests"]
        require(root["digest"] == digest, "archive and release index digests differ")
        self.image = root["annotations"]["io.containerd.image.name"]
        platforms, evidence = {}, {}
        for item in self.blob(root)["manifests"]:
            annotations = item.get("annotations", {})
            if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                subject = annotations["vnd.docker.reference.digest"]
                require(subject not in evidence, "duplicate attestation manifest")
                evidence[subject] = item
                continue
            platform = item["platform"]
            arch = platform["architecture"]
            require(platform["os"] == "linux" and arch in PLATFORMS and arch not in platforms,
                    "unexpected or duplicate platform")
            manifest = self.blob(item)
            config = self.blob(manifest["config"])
            require(config["os"] == "linux" and config["architecture"] == arch, "platform mismatch")
            labels = config["config"]["Labels"]
            require(labels["org.opencontainers.image.source"] == source and
                    labels["org.opencontainers.image.revision"] == revision, "build source mismatch")
            for layer in manifest["layers"]:
                self.blob(layer, decode=False)
            platforms[arch] = item["digest"]
        require(set(platforms) == PLATFORMS and set(evidence) == set(platforms.values()),
                "incomplete or orphaned platform evidence")
        return {arch: (manifest, self.statements(evidence[manifest], manifest))
                for arch, manifest in sorted(platforms.items())}


def inventory(image, digest, platforms, run):
    """Preserve package records from both SPDX documents, with disjoint IDs."""
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": image + "@" + digest,
        "documentNamespace": f"{run}/spdx/{uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: coderpunch-release-evidence-1"],
        },
        "packages": [], "relationships": [], "hasExtractedLicensingInfos": [],
    }
    for arch, (manifest, evidence) in platforms.items():
        layer, sbom = evidence[SPDX]
        require(sbom["spdxVersion"] in ("SPDX-2.2", "SPDX-2.3") and
                sbom["dataLicense"] == "CC0-1.0" and sbom["packages"], "invalid platform inventory")
        ids = {sbom["SPDXID"]: doc["SPDXID"]}
        for info in sbom.get("hasExtractedLicensingInfos", []):
            key = info["licenseId"].removeprefix("LicenseRef-")
            doc["hasExtractedLicensingInfos"].append({**info, "licenseId": f"LicenseRef-{arch}-{key}"})
        for package in sbom["packages"]:
            old = package["SPDXID"]
            require(re.fullmatch("SPDXRef-[A-Za-z0-9.-]+", old) and old not in ids and package["name"],
                    "invalid or duplicate package ID")
            ids[old] = f"SPDXRef-{arch}-" + old.removeprefix("SPDXRef-")
            # The aggregate includes packages, not a repeated file inventory.
            pkg = {k: v for k, v in package.items()
                   if k not in {"hasFiles", "packageVerificationCode", "licenseInfoFromFiles"}}
            pkg.update(SPDXID=ids[old], filesAnalyzed=False)
            for field in ("licenseDeclared", "licenseConcluded"):
                if field in pkg:
                    pkg[field] = pkg[field].replace("LicenseRef-", f"LicenseRef-{arch}-")
            doc["packages"].append(pkg)
        for rel in sbom.get("relationships", []):
            left, right = rel["spdxElementId"], rel["relatedSpdxElement"]
            if left in ids and right in ids:
                doc["relationships"].append({**rel, "spdxElementId": ids[left], "relatedSpdxElement": ids[right]})
        doc["creationInfo"].setdefault("comment", "")
        doc["creationInfo"]["comment"] += f"linux/{arch} manifest {manifest}, BuildKit SPDX statement {layer}. "
    return doc


def predicates(archive, digest, env):
    repo, revision = env["GITHUB_REPOSITORY"], env["GITHUB_SHA"]
    server, workflow = env["GITHUB_SERVER_URL"], env["GITHUB_WORKFLOW_REF"]
    run_id, attempt = env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"]
    require(re.fullmatch(r"https://[A-Za-z0-9.-]+", server) and
            re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) and
            re.fullmatch(r"[a-f0-9]{40}", revision) and run_id.isdecimal() and attempt.isdecimal(),
            "invalid GitHub run metadata")
    require(re.fullmatch(re.escape(repo) + r"/\.github/workflows/image\.yml@refs/[^\s]+", workflow),
            "unexpected release workflow")
    source = f"{server}/{repo}"
    run = f"{source}/actions/runs/{run_id}/attempts/{attempt}"
    platforms = archive.platforms(digest, source, revision)
    dependencies = [{"uri": f"git+{source}@{revision}", "digest": {"gitCommit": revision}}]
    outputs = []
    for arch, (manifest, evidence) in platforms.items():
        predicate = evidence[SLSA][1]
        definition = predicate["buildDefinition"]
        details = predicate["runDetails"]
        require(definition["buildType"] and isinstance(details["builder"], dict),
                "missing platform build details")
        vcs = details.get("metadata", {}).get("buildkit_metadata", {}).get("vcs", {})
        if "source" in vcs or "revision" in vcs:
            require(vcs["source"].removesuffix(".git") == source and vcs["revision"] == revision,
                    "BuildKit source does not match the workflow")
        for dep in definition.get("resolvedDependencies", []):
            if dep not in dependencies:
                dependencies.append(dep)
        for name, item in (("manifest", manifest), ("provenance", evidence[SLSA][0]), ("spdx", evidence[SPDX][0])):
            outputs.append({"name": f"linux/{arch}/{name}", "digest": {"sha256": item.split(":")[1]}})
    provenance = {
        "buildDefinition": {
            "buildType": f"{source}/blob/{revision}/signing/README.md#index-provenance-v1",
            "externalParameters": {"workflow": workflow, "image": archive.image,
                                   "platforms": [f"linux/{arch}" for arch in platforms]},
            "resolvedDependencies": dependencies,
        },
        "runDetails": {
            "builder": {"id": f"{server}/{workflow}"},
            "metadata": {"invocationId": run},
            "byproducts": outputs,
        },
    }
    return {"provenance": provenance, "spdx": inventory(archive.image, digest, platforms, run)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("digest")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        with tarfile.open(args.archive, "r:") as tf:
            result = predicates(Archive(tf), args.digest, os.environ)
        image = result["provenance"]["buildDefinition"]["externalParameters"]["image"]
        if "/harbor-portal:" in image and "/harbor-portal:v2.15." not in image:
            # Regenerate from both actual platform layers even at signing time.
            # Do not trust a build job to provide the attestation being signed.
            generator = runpy.run_path(str(Path(__file__).with_name("portal-inventory.py")))
            frontend = generator["generate"](args.archive, args.digest)
            aggregate = result["spdx"]
            aggregate["packages"].extend(frontend["packages"])
            aggregate["relationships"].extend(frontend["relationships"])
            aggregate["creationInfo"]["comment"] += frontend["creationInfo"]["comment"]
            aggregate["creationInfo"]["creators"].extend(frontend["creationInfo"]["creators"])
        args.output.mkdir(parents=True, exist_ok=True)
        for name, data in result.items():
            (args.output / f"{name}.json").write_text(
                json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError) as exc:
        parser.error(f"cannot create release evidence: {exc}")


if __name__ == "__main__":
    main()
