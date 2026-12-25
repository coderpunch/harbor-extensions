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
BUNDLES = {"angular": "@angular/core", "swagger": "swagger-ui"}


def read_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=distinct)


def frontend_inventory(candidate, images):
    if candidate:
        # The independently verified archive is the source of truth, even
        # when a build job has already uploaded its own inventory alongside it.
        directory = Path("release-out/portal")
        generate = runpy.run_path(str(Path(__file__).with_name("portal-inventory.py")))["generate"]
        return generate(directory / "image.tar", (directory / "digest").read_text().strip())
    portal = images["portal"]
    fetch = runpy.run_path(str(Path(__file__).resolve().parents[1] / "maintenance/verify_published.py"))
    signed = fetch["predicates"](portal["image"], portal["digest"], evidence["SPDX"])
    expected = portal["image"] + ":" + read_json(Path("release/release.json"))["tag"] + "@" + portal["digest"]
    for doc in signed:
        if doc["name"] == expected and doc["spdxVersion"] == "SPDX-2.3":
            return doc
    raise ValueError("Missing signed Portal inventory")


def bundle_inventory(doc, app):
    prefix = f"SPDXRef-frontend-{app}-"
    packages = [p for p in doc["packages"] if p["SPDXID"].startswith(prefix)]
    ids = {p["SPDXID"] for p in packages}
    require(len(ids) == len(packages) and BUNDLES[app] in {p["name"] for p in packages},
            "incomplete or ambiguous frontend package list")
    ids.add(doc["SPDXID"])
    links = [r for r in doc["relationships"]
             if r["spdxElementId"] in ids and r["relatedSpdxElement"] in ids]
    return {**doc, "documentNamespace": doc["documentNamespace"] + "/" + app,
            "packages": packages, "relationships": links}


def vulnerability_counts(result):
    counts = Counter()
    findings = result.get("Vulnerabilities", [])
    require(isinstance(findings, list), "invalid vulnerability list")
    for finding in findings:
        severity = finding["Severity"]
        require(severity in SEVERITIES and all(isinstance(finding[k], str) and finding[k]
                                               for k in ("VulnerabilityID", "PkgName")),
                "malformed vulnerability")
        counts[severity] += 1
    return counts


def scan_bundle(doc, app, output):
    subset = bundle_inventory(doc, app)
    source = output / f"{app}.spdx.json"
    source.write_text(json.dumps(subset, allow_nan=False), encoding="utf-8")
    target = output / f"{app}.json"
    target.unlink(missing_ok=True)
    subprocess.run(["trivy", "sbom", "--skip-db-update", "--offline-scan", "--timeout", "5m",
                    "--ignorefile", "", "--ignore-unfixed=false", "--severity", ",".join(SEVERITIES),
                    "--list-all-pkgs", "--format", "json", "--output", str(target), str(source)], check=True)
    report = read_json(target)
    require(report["SchemaVersion"] == 2 and report["ArtifactType"] == "spdx"
            and report["ArtifactName"] == str(source), "wrong frontend scan subject")
    observed, counts = set(), Counter()
    for result in report["Results"]:
        require(result["Class"] == "lang-pkgs" and result["Type"] == "node-pkg" and result["Packages"],
                "expected npm package inventory")
        observed.update((p["Name"], p["Version"]) for p in result["Packages"])
        counts.update(vulnerability_counts(result))
    expected = {(p["name"], p["versionInfo"]) for p in subset["packages"]}
    require(observed == expected, "Trivy skipped or changed frontend dependencies")
    print(f"Verified {len(expected)} distinct name/version pairs for {app}")
    return counts


def scan_build_tools(output):
    """Include the exact compiler and bundler closures before publication."""
    directory = Path("release-out/portal")
    generator = runpy.run_path(str(Path(__file__).with_name("portal-inventory.py")))
    locks = generator["verified_locks"](directory / "image.tar", (directory / "digest").read_text().strip())
    require(set(locks) == set(BUNDLES), "missing build dependencies")
    counts = Counter()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for name, raw in locks.items():
            (root / name).mkdir()
            (root / name / "package-lock.json").write_bytes(raw)
        target = output / "portal-build.json"
        target.unlink(missing_ok=True)
        subprocess.run(["trivy", "fs", "--scanners", "vuln", "--include-dev-deps", "--skip-db-update",
                        "--offline-scan", "--ignorefile", "", "--ignore-unfixed=false", "--timeout", "5m",
                        "--list-all-pkgs", "--format", "json", "--output", str(target), str(root)], check=True)
        report = read_json(target)
        require(report["SchemaVersion"] == 2 and report["ArtifactName"] == str(root)
                and report["ArtifactType"] == "filesystem", "wrong build scan subject")
        expected = {"angular/package-lock.json": "@angular/build", "swagger/package-lock.json": "webpack"}
        for result in report["Results"]:
            path = result["Target"]
            compiler = expected.pop(path)
            entries = json.loads(locks[path.split("/")[0]], object_pairs_hook=distinct)["packages"]
            pairs = {(key.rsplit("node_modules/", 1)[-1], value["version"])
                     for key, value in entries.items() if key}
            require(result["Class"] == "lang-pkgs" and result["Type"] == "npm"
                    and compiler in {p["Name"] for p in result["Packages"]}
                    and pairs == {(p["Name"], p["Version"]) for p in result["Packages"]},
                    "missing compiler dependencies")
            counts.update(vulnerability_counts(result))
        require(not expected, "incomplete build tool inventory")
    return counts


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
        counts.update(vulnerability_counts(result))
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
    required = len(ARCHES) * len(COMPONENTS)
    if os.environ.get("RELEASE_LINE") == "2.15":
        # The separate maintenance branch predates the source-built frontend.
        tag = (Path("release-out/portal/tag").read_text().strip() if candidate
               else read_json(Path("release/release.json"))["tag"])
        require(re.fullmatch(r"v2\.15\.\d+-cp\.\d+(?:\.\d+)?", tag), "wrong maintenance tag")
        lines.append("\nThe 2.15 maintenance line has no frontend dependency inventory.")
    else:
        required += len(BUNDLES)
        doc = frontend_inventory(candidate, images)
        if candidate:
            required += 1
            counts = scan_build_tools(output)
            high, critical = counts["HIGH"], counts["CRITICAL"]
            result = "Blocked" if high or critical else "Passed"
            if high or critical:
                print(f"::error::Portal build has {critical} critical and {high} high findings")
            else:
                passed += 1
            lines.append(f"| Portal build dependencies | builder | {critical} | {high} | {result} |")
        for app in BUNDLES:
            try:
                counts = scan_bundle(doc, app, output)
                high, critical = counts["HIGH"], counts["CRITICAL"]
                if high or critical:
                    result = "Blocked"
                    print(f"::error::Portal {app} has {critical} critical and {high} high findings")
                else:
                    result = "Passed"
                    passed += 1
            except (subprocess.CalledProcessError, OSError, ValueError, KeyError, TypeError) as error:
                critical = high = "?"
                result = "Scan failed"
                print(f"::error::Missing or invalid {app} scan ({type(error).__name__})")
            lines.append(f"| Portal {app} | both | {critical} | {high} | {result} |")
    summary = "\n".join(lines) + "\n"
    print(summary, end="")
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    return passed == required


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("candidate", "release"))
    if not gate(parser.parse_args().mode):
        raise SystemExit("All required scans must complete without HIGH or CRITICAL findings.")
