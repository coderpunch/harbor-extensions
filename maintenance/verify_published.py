#!/usr/bin/env python3
"""Check the release's source, maintenance branch and signed registry evidence after scanning."""

import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys

SLSA = "https://slsa.dev/provenance/v1"
SPDX = "https://spdx.dev/Document"
ARCHES = ("amd64", "arm64")
COMPONENTS = ("core", "jobservice", "portal", "events")
ROOT = Path(__file__).resolve().parents[1]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_source(meta, policy, line, tag, get):
    expected = "v" + line + "."
    require(line in [policy["current"], *policy["security"]], "Unsupported release line")
    require(meta["tag"] == tag and re.fullmatch(r"v\d+\.\d+\.\d+-cp\.\d+(?:\.\d+)?", tag)
            and tag.startswith(expected) and meta["upstream"] == tag.partition("-cp.")[0],
            "Unexpected release version")
    sha = meta["commit"]
    require(re.fullmatch("[0-9a-f]{40}", sha) and set(meta["images"]) == set(COMPONENTS),
            "Unexpected revision or component set")
    require(get(f"commits/{tag}")["sha"] == sha, "Release tag no longer points to signed revision")
    current = line == policy["current"]
    branch = get("branches/main" if current else f"branches/maintenance%2F{line}")
    require(branch["name"] == ("main" if current else f"maintenance/{line}"), "Incorrect source branch")
    require(current or branch["protected"] is True, "Security maintenance branch is unprotected")
    head = branch["commit"]["sha"]
    require(re.fullmatch("[0-9a-f]{40}", head), "Invalid branch tip")
    if head != sha:
        # Changes to main can be docs-only. A protected release must still be reachable.
        comparison = get(f"compare/{sha}...{head}?per_page=1")
        require(comparison["status"] == "ahead" and comparison["behind_by"] == 0,
                "Released revision is outside the selected branch history")
    return head


def predicates(image, digest, kind, run=subprocess.check_output):
    signed = run(["cosign", "verify-attestation", "--key", str(ROOT / "signing/cosign.pub"),
                  "--rekor-threshold=0", "--timestamp-threshold=0", "--type", kind, image + "@" + digest],
                 timeout=150)
    for line in signed.splitlines():
        payload = json.loads(base64.b64decode(json.loads(line)["payload"], validate=True))
        if payload["predicateType"] == kind and any(
                sub["name"] == image and sub["digest"].get("sha256") == digest[7:] for sub in payload["subject"]):
            yield payload["predicate"]


def check_evidence(repo, meta, component, fetch=predicates):
    entry = meta["images"][component]
    image = f"ghcr.io/{repo.split('/')[0]}/harbor-{component}"
    digest = entry["digest"]
    require(entry["image"] == image and re.fullmatch("sha256:[a-f0-9]{64}", digest),
            "Unexpected image or digest")
    workflow = repo + "/.github/workflows/image.yml@refs/heads/main"
    source, sha = "https://github.com/" + repo, meta["commit"]
    name = image + ":" + meta["tag"]
    params = {"workflow": workflow, "image": name, "platforms": ["linux/" + a for a in ARCHES]}
    revision = {"uri": f"git+{source}@{sha}", "digest": {"gitCommit": sha}}
    runs = set()
    for statement in fetch(image, digest, SLSA):
        build, details = statement["buildDefinition"], statement["runDetails"]
        invocation = details["metadata"]["invocationId"]
        if (build["externalParameters"] == params and revision in build["resolvedDependencies"]
                and build["buildType"] == f"{source}/blob/{sha}/signing/README.md#index-provenance-v1"
                and details["builder"]["id"] == "https://github.com/" + workflow
                and re.fullmatch(re.escape(source) + r"/actions/runs/\d+/attempts/\d+", invocation)):
            runs.add(invocation.partition("/attempts/")[0])
    require(runs, "No trusted build provenance for " + component)
    for sbom in fetch(image, digest, SPDX):
        if (sbom["spdxVersion"] == "SPDX-2.3" and sbom["name"] == name + "@" + digest
                and sbom["documentNamespace"].partition("/attempts/")[0] in runs
                and re.fullmatch(r"[0-9]+/spdx/[0-9a-f-]{36}",
                                 sbom["documentNamespace"].partition("/attempts/")[2])
                and all(any(p["SPDXID"].startswith(f"SPDXRef-{arch}-") for p in sbom["packages"])
                        for arch in ARCHES)):
            return
    raise ValueError("Missing matching two-platform SPDX inventory for " + component)


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo), "Invalid repository name")
    # scan-release.sh already authenticated the inventory and index signatures.
    meta = json.loads(Path("release/release.json").read_bytes())
    policy = json.loads((ROOT / "maintenance/lines.json").read_bytes())

    def get(path):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}"], timeout=60))

    head = check_source(meta, policy, os.environ["RELEASE_LINE"], os.environ["RELEASE_TAG"], get)
    for component in COMPONENTS:
        check_evidence(repo, meta, component)
        print(f"Verified {component} provenance and SPDX for both platforms.")
    summary = (f"### {meta['tag']}\n\nVerified all four signed provenance and SPDX pairs. "
               f"Released commit `{meta['commit']}`. Branch tip `{head}`.\n")
    if head != meta["commit"]:
        summary += "\nThe branch has newer commits. Review pending changes before the next publication.\n"
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(summary)
    print(summary)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f"Published release check failed. {exc}")
