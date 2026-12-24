#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate the tested images and the latest signed release with the same policy."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile
import tempfile

# Reuse the release builder's OCI descriptor, platform and layer digest checks.
evidence = runpy.run_path(str(Path(__file__).with_name("release-evidence.py")))
require, distinct = evidence["require"], evidence["distinct"]
COMPONENTS = ("core", "jobservice", "portal", "events")
ARCHES = ("amd64", "arm64")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
TARGETS = {
    "core": {"harbor/harbor_core", "harbor/launch"},
    "jobservice": {"harbor/harbor_jobservice", "harbor/launch"},
    "events": {"events"},
}


def read_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=distinct)


def layouts(directory, temp, image):
    """Provide Trivy one verified OCI layout per platform, including all layers."""
    digest = (directory / "digest").read_text().strip()
    tag = (directory / "tag").read_text().strip()
    source = os.environ["GITHUB_SERVER_URL"] + "/" + os.environ["GITHUB_REPOSITORY"]
    inputs = {}
    with tarfile.open(directory / "image.tar", "r:") as tf:
        archive = evidence["Archive"](tf)
        platforms = archive.platforms(digest, source, os.environ["GITHUB_SHA"])
        require(archive.image == image + ":" + tag, "image name mismatch")
        root, = archive.read("index.json")["manifests"]
        for item in archive.blob(root)["manifests"]:
            arch = item["platform"]["architecture"]
            if arch not in platforms or item["digest"] != platforms[arch][0]:
                continue
            layout = temp / arch
            (layout / "blobs/sha256").mkdir(parents=True)
            (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
            (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [item]}))
            manifest = archive.blob(item)
            for desc in (item, manifest["config"], *manifest["layers"]):
                name = "blobs/" + desc["digest"].replace(":", "/")
                with tf.extractfile(archive.members[name]) as src, (layout / name).open("wb") as dst:
                    shutil.copyfileobj(src, dst)
            inputs[arch] = (str(layout), manifest["config"]["digest"])
    require(set(inputs) == set(ARCHES), "missing OCI layout")
    return inputs


def released(images, component, image):
    entry = images[component]
    digest = entry["digest"]
    require(entry["image"] == image and re.fullmatch(r"sha256:[0-9a-f]{64}", digest),
            "unexpected signed image reference")
    ref = image + "@" + digest
    subprocess.run(["cosign", "verify", "--key", "signing/cosign.pub", "--rekor-threshold=0",
                    "--timestamp-threshold=0", ref], check=True, stdout=subprocess.DEVNULL)
    return {arch: (ref, None) for arch in ARCHES}


def inspect_report(report, component, arch, artifact, config_id):
    """Reject a clean-looking empty report or a scan of another platform."""
    metadata = report["Metadata"]
    config = metadata["ImageConfig"]
    require(report["SchemaVersion"] == 2 and report["ArtifactType"] == "container_image" and
            report["ArtifactName"] == artifact, "wrong artifact or Trivy schema")
    require(config["os"] == "linux" and config["architecture"] == arch, "wrong platform")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", metadata["ImageID"]), "missing image ID")
    if config_id is None:
        require(isinstance(metadata["RepoDigests"], list) and artifact in metadata["RepoDigests"],
                "wrong registry digest")
    else:
        require(metadata["ImageID"] == config_id, "wrong image config")
    counts = Counter()
    binaries = set()
    nginx = False
    require(isinstance(report["Results"], list), "missing scan results")
    for result in report["Results"]:
        packages = result["Packages"]
        require(isinstance(packages, list) and packages and
                all(isinstance(p["Name"], str) and p["Name"] for p in packages),
                "missing package inventory")
        names = {p["Name"] for p in packages}
        if result["Class"] == "lang-pkgs" and result["Type"] == "gobinary" and "stdlib" in names:
            binaries.add(result["Target"])
        if result["Class"] == "os-pkgs" and result["Type"] == "alpine" and "nginx" in names:
            nginx = True
        findings = result.get("Vulnerabilities", [])
        require(isinstance(findings, list), "invalid vulnerability list")
        for finding in findings:
            severity = finding["Severity"]
            require(severity in SEVERITIES and all(isinstance(finding[k], str) and finding[k]
                                                   for k in ("VulnerabilityID", "PkgName")),
                    "malformed vulnerability")
            counts[severity] += 1
    require(nginx if component == "portal" else TARGETS[component] <= binaries,
            "expected package target missing")
    return counts


def scan(component, arch, artifact, config_id, output):
    report = output / f"{component}-{arch}.json"
    report.unlink(missing_ok=True)
    args = ["trivy", "image", "--skip-db-update", "--scanners", "vuln", "--timeout", "5m",
            "--platform", "linux/" + arch, "--format", "json", "--output", str(report),
            "--ignorefile", "", "--ignore-unfixed=false", "--severity", ",".join(SEVERITIES)]
    args.extend(["--input", artifact] if config_id else ["--image-src", "remote", artifact])
    subprocess.run(args, check=True)
    return inspect_report(read_json(report), component, arch, artifact, config_id)


def gate(mode):
    output = Path("scans")
    output.mkdir(exist_ok=True)
    candidate = mode == "candidate"
    images = None if candidate else read_json(Path("release/release.json"))["images"]
    if not candidate:
        require(set(images) == set(COMPONENTS), "incomplete release inventory")
    lines = ["| Component | Platform | Critical | High | Result |", "| --- | --- | ---: | ---: | --- |"]
    passed = 0
    for component in COMPONENTS:
        image = f"ghcr.io/{os.environ['GITHUB_REPOSITORY_OWNER']}/harbor-{component}"
        with tempfile.TemporaryDirectory() as temp:
            inputs = (layouts(Path("release-out") / component, Path(temp), image)
                      if candidate else released(images, component, image))
            for arch in ARCHES:
                try:
                    counts = scan(component, arch, *inputs[arch], output)
                    high, critical = counts["HIGH"], counts["CRITICAL"]
                    if high or critical:
                        result = "Blocked"
                        print(f"::error::{component} linux/{arch} has {critical} critical and {high} high findings")
                    else:
                        result = "Passed"
                        passed += 1
                except (subprocess.CalledProcessError, OSError, ValueError, KeyError, TypeError) as error:
                    critical = high = "?"
                    result = "Scan failed"
                    print(f"::error::Missing or invalid {component} linux/{arch} scan ({type(error).__name__})")
                lines.append(f"| {component} | linux/{arch} | {critical} | {high} | {result} |")
    summary = "\n".join(lines) + "\n"
    print(summary, end="")
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    return passed == len(ARCHES) * len(COMPONENTS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("candidate", "release"))
    if not gate(parser.parse_args().mode):
        raise SystemExit("All eight scans must complete without HIGH or CRITICAL findings.")
