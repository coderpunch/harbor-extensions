#!/usr/bin/env python3
"""Render an opt-in Kyverno image policy. Writes JSON (valid YAML) to stdout."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit


def public_key(path):
    data = Path(path).read_bytes()
    if not re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*", data):
        raise ValueError("expected one PEM-encoded SubjectPublicKeyInfo public key")
    canonical = subprocess.run(
        ["openssl", "pkey", "-pubin", "-pubout", "-pubcheck"],
        input=data, capture_output=True, check=True,
    ).stdout
    # -pubcheck prints a status line before the public key on OpenSSL 3.
    return canonical[canonical.index(b"-----BEGIN PUBLIC KEY-----"):].decode("ascii")


def render(args):
    host, separator, project = args.scope.partition("/")
    dns = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    authority = rf"{dns}(?:\.{dns})+(?::[1-9][0-9]{{0,4}})?"
    if not separator or not re.fullmatch(authority, host) or not re.fullmatch(
            r"[a-z0-9]+(?:[._-][a-z0-9]+)*", project):
        raise ValueError("use an exact registry.example.org[:port]/project without wildcards")
    if ":" in host and int(host.rsplit(":", 1)[1]) > 65535:
        raise ValueError("invalid registry port")
    builder = urlsplit(args.builder)
    if builder.scheme != "https" or not builder.hostname or builder.username is not None or any(
            c.isspace() or c in "*?" for c in args.builder):
        raise ValueError("builder must be an exact HTTPS builder ID")

    if args.public_key:
        cosign = {
            "key": {"data": public_key(args.public_key)},
            # Private key-pair mode explicitly trusts the pinned key, without a public log.
            "ctlog": {"insecureIgnoreTlog": True},
        }
    else:
        if not re.fullmatch(
                r"https://github\.com/[\w.-]+/[\w.-]+/\.github/workflows/[\w.-]+\.ya?ml@refs/(heads|tags)/[\w./-]+",
                args.github_workflow, re.ASCII):
            raise ValueError("supply one exact GitHub workflow identity including @refs/heads/... or @refs/tags/...")
        cosign = {
            "keyless": {"identities": [{
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": args.github_workflow,
            }]},
            "ctlog": {"url": "https://rekor.sigstore.dev"},
        }

    def require_image(expression, message):
        return {"expression": f"variables.selected.all(i, {expression})", "message": message}

    spec = {
        "validationActions": ["Deny"],
        "failurePolicy": "Fail",
        "webhookConfiguration": {"timeoutSeconds": 30},
        "matchConstraints": {"resourceRules": [{
            "apiGroups": [""], "apiVersions": ["v1"],
            "operations": ["CREATE", "UPDATE"],
            "resources": ["pods", "pods/ephemeralcontainers"],
        }]},
        "matchImageReferences": [{"glob": args.scope + "/*"}],
        "validationConfigurations": {"mutateDigest": False, "verifyDigest": True, "required": True},
        "variables": [{
            "name": "selected",
            "expression": ("images.?containers.orValue([]) + images.?initContainers.orValue([]) + "
                           "images.?ephemeralContainers.orValue([])"),
        }],
        "attestors": [{"name": "publisher", "cosign": cosign}],
        "attestations": [
            # Check the distinct Cosign v3 signing statement as well as both attestations.
            {"name": "release", "intoto": {"type": "https://sigstore.dev/cosign/sign/v1"}},
            {"name": "provenance", "intoto": {"type": "https://slsa.dev/provenance/v1"}},
            {"name": "sbom", "intoto": {"type": "https://spdx.dev/Document"}},
        ],
        "validations": [
            require_image("verifyAttestationSignatures(i, attestations.release, [attestors.publisher]) > 0",
                          "The image must have a valid signature by the trusted publisher."),
            require_image("verifyAttestationSignatures(i, attestations.provenance, [attestors.publisher]) > 0",
                          "The image requires signed SLSA v1 provenance."),
            require_image("extractPayload(i, attestations.provenance).predicate.runDetails.builder.id == "
                          + json.dumps(args.builder), "Provenance identifies an unexpected builder."),
            require_image("verifyAttestationSignatures(i, attestations.sbom, [attestors.publisher]) > 0",
                          "The image requires a signed SPDX document."),
            require_image("extractPayload(i, attestations.sbom).predicate.spdxVersion in ['SPDX-2.2', 'SPDX-2.3']"
                          " && size(extractPayload(i, attestations.sbom).predicate.packages) > 0",
                          "The SPDX 2.2/2.3 SBOM must list packages."),
        ],
    }
    if args.pull_secret:
        if not re.fullmatch(dns, args.pull_secret):
            raise ValueError("pull secret must be a DNS label")
        spec["credentials"] = {"secrets": [args.pull_secret]}
    suffix = hashlib.sha256(args.scope.encode()).hexdigest()[:12]
    return {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ImageValidatingPolicy",
        "metadata": {"name": f"harbor-artifacts-{suffix}"},
        "spec": spec,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", required=True, help="registry.example.org/project")
    parser.add_argument("--builder", required=True, help="Allowed SLSA runDetails.builder.id")
    signer = parser.add_mutually_exclusive_group(required=True)
    signer.add_argument("--public-key", help="Pinned Cosign public key file for private signing")
    signer.add_argument("--github-workflow", help="Exact GitHub Actions signing identity")
    parser.add_argument("--pull-secret", help="Registry credentials Secret in the Kyverno namespace")
    try:
        policy = render(parser.parse_args())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    json.dump(policy, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
