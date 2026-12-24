# SPDX-License-Identifier: Apache-2.0
"""Exercise the release evidence CLI using tiny offline BuildKit OCI archives."""

from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "release-evidence.py"
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
SPDX = "https://spdx.dev/Document"
SLSA = "https://slsa.dev/provenance/v1"
IMAGE = "ghcr.io/owner/harbor-core:v2.16.0-cp.3"
WORKFLOW = "owner/repo/.github/workflows/image.yml@refs/heads/main"
ENV = {
    "GITHUB_REPOSITORY": "owner/repo",
    "GITHUB_SHA": "a" * 40,
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_RUN_ID": "12345",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_WORKFLOW_REF": WORKFLOW,
}


def archive(path, defect=None):
    # Compute the digest chain after modifying each statement so rejection
    # tests reach the semantic checks, not just the outer digest comparison.
    files = {}

    def blob(media, content):
        raw = content if isinstance(content, bytes) else json.dumps(content, separators=(",", ":")).encode()
        digest = sha256(raw).hexdigest()
        files["blobs/sha256/" + digest] = raw
        return {"mediaType": media, "size": len(raw), "digest": "sha256:" + digest}

    images, companions = [], []
    empty_tar = blob("application/vnd.oci.image.layer.v1.tar", b"\0" * 1024)
    for arch in ("amd64", "arm64"):
        platform = {"os": "linux", "architecture": arch}
        bad = defect if arch == "arm64" else None
        source = "https://github.com/" + ("other/repo" if bad == "source" else "owner/repo")
        labels = {
            "org.opencontainers.image.source": source,
            "org.opencontainers.image.revision": "b" * 40 if bad == "revision" else ENV["GITHUB_SHA"],
            "org.opencontainers.image.version": "v2.16.0-cp.3",
        }
        config = blob("application/vnd.oci.image.config.v1+json", {
            **platform, "rootfs": {"type": "layers", "diff_ids": [empty_tar["digest"]]},
            "config": {"Labels": labels},
        })
        # Both platforms share a layer. A size mismatch on the second reference
        # must still be checked when the content is already in the digest cache.
        layer_desc = {**empty_tar, "size": 1} if bad == "layer-size" else empty_tar
        base = {"schemaVersion": 2, "mediaType": MANIFEST, "layers": [layer_desc]}
        image = blob(MANIFEST, {**base, "config": config})
        images.append({**image, "platform": platform})
        subject = image["digest"].split(":")[1]
        sbom = {
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT", "name": arch,
            "documentNamespace": "https://example.org/" + arch,
            "creationInfo": {"creators": ["Tool: test"], "created": "2026-01-01T00:00:00Z"},
            "packages": [{"SPDXID": "SPDXRef-pkg", "name": "test-" + arch,
                          "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                          "licenseConcluded": "LicenseRef-test"}],
            "hasExtractedLicensingInfos": [{"licenseId": "LicenseRef-test", "extractedText": arch}],
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                               "relatedSpdxElement": "SPDXRef-pkg"}],
        }
        vcs = {
            "revision": "c" * 40 if bad == "vcs-revision" else ENV["GITHUB_SHA"],
            "source": "https://github.com/" + ("other/repo.git" if bad == "vcs-source" else "owner/repo.git"),
        }
        provenance = {
            "buildDefinition": {
                "buildType": "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
                "externalParameters": {}, "resolvedDependencies": [],
            },
            "runDetails": {"builder": {"id": ""}, "metadata": {"buildkit_metadata": {"vcs": vcs}}},
        }
        if bad == "empty-inventory":
            sbom["packages"].clear()
        layers = []
        for kind, predicate in ((SPDX, sbom), (SLSA, provenance)):
            digest = "0" * 64 if bad == kind else subject
            layer = blob("application/vnd.in-toto+json", {
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": kind, "predicate": predicate,
                "subject": [{
                    "name": f"pkg:docker/ghcr.io/owner/harbor-core@v2.16.0-cp.3?platform=linux%2F{arch}",
                    "digest": {"sha256": digest},
                }],
            })
            layer["annotations"] = {"in-toto.io/predicate-type": kind}
            layers.append(layer)
        if bad == "missing-layer":
            layers.pop()
        if bad == "duplicate-layer":
            layers.append(layers[0])
        evidence = blob(MANIFEST, {
            **base, "artifactType": "application/vnd.docker.attestation.manifest.v1+json",
            "config": blob("application/vnd.oci.empty.v1+json", {}),
            "subject": images[0] if bad == "companion-subject" else image,
            "layers": layers,
        })
        evidence["annotations"] = {"vnd.docker.reference.type": "attestation-manifest",
                                   "vnd.docker.reference.digest": image["digest"]}
        evidence["platform"] = {"os": "unknown", "architecture": "unknown"}
        if bad != "missing-companion":
            companions.append(evidence)
        if bad == "duplicate-companion":
            companions.append(evidence)
        if bad == "missing-platform":
            images.pop()
            companions.pop()
        if bad == "duplicate-platform":
            images.append(images[-1])

    index = {"schemaVersion": 2, "mediaType": INDEX}
    desc = blob(INDEX, {**index, "manifests": images + companions})
    desc["annotations"] = {"io.containerd.image.name": IMAGE}
    if defect == "modified-layer":
        files["blobs/" + empty_tar["digest"].replace(":", "/")] = b"x" * 1024
    files["index.json"] = json.dumps({**index, "manifests": [desc]}).encode()
    files["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
    with tarfile.open(path, "w") as output:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            output.addfile(info, io.BytesIO(data))
    return desc["digest"]


class ReleaseEvidenceTests(unittest.TestCase):
    def invoke(self, defect=None, **env):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "image.tar"
        output = path.parent / "evidence"
        digest = archive(path, defect)
        if defect == "wrong-digest":
            digest = "sha256:" + "f" * 64
        result = subprocess.run(
            [sys.executable, SCRIPT, path, digest, output], env={**ENV, **env},
            capture_output=True, text=True, timeout=10,
        )
        if defect or env:
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("cannot create release evidence", result.stderr)
            self.assertFalse((output / "provenance.json").exists())
            self.assertFalse((output / "spdx.json").exists())
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return output

    def test_two_platforms(self):
        output = self.invoke()
        provenance = json.loads((output / "provenance.json").read_text())
        self.assertEqual(provenance["runDetails"]["builder"]["id"], "https://github.com/" + WORKFLOW)
        run = provenance["runDetails"]
        self.assertEqual(run["metadata"]["invocationId"],
                         "https://github.com/owner/repo/actions/runs/12345/attempts/1")
        self.assertCountEqual(
            [entry["name"] for entry in run["byproducts"]],
            [f"linux/{arch}/{kind}" for arch in ("amd64", "arm64")
             for kind in ("manifest", "provenance", "spdx")],
        )
        spdx = json.loads((output / "spdx.json").read_text())
        self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
        packages = spdx["packages"]
        self.assertCountEqual([p["name"] for p in packages], ["test-amd64", "test-arm64"])
        ids = {p["SPDXID"] for p in packages}
        self.assertEqual(ids, {"SPDXRef-amd64-pkg", "SPDXRef-arm64-pkg"})
        refs = {r["licenseId"] for r in spdx["hasExtractedLicensingInfos"]}
        self.assertEqual(refs, {"LicenseRef-amd64-test", "LicenseRef-arm64-test"})
        self.assertEqual({p["licenseConcluded"] for p in packages}, refs)
        self.assertEqual({r["relatedSpdxElement"] for r in spdx["relationships"]}, ids)

    def test_reject_invalid_evidence(self):
        for defect in ("wrong-digest", SPDX, SLSA, "missing-layer", "duplicate-layer",
                       "missing-companion", "duplicate-companion", "missing-platform",
                       "duplicate-platform", "source", "revision", "modified-layer", "empty-inventory",
                       "layer-size", "companion-subject", "vcs-revision", "vcs-source"):
            with self.subTest(defect=defect):
                self.invoke(defect)

    def test_reject_untrusted_metadata(self):
        for key, value in (
            ("GITHUB_SHA", "invalid"),
            ("GITHUB_SERVER_URL", "http://github.com"),
            ("GITHUB_RUN_ID", "1/other"),
            ("GITHUB_RUN_ATTEMPT", ""),
            ("GITHUB_REPOSITORY", "owner/repo/other"),
            ("GITHUB_WORKFLOW_REF", WORKFLOW.replace("owner/", "other/")),
        ):
            with self.subTest(field=key):
                self.invoke(**{key: value})


if __name__ == "__main__":
    unittest.main()
