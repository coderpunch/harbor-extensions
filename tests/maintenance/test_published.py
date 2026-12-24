"""Release and branch checks using public-format synthetic fixtures only."""
import base64
import json
from pathlib import Path
import re
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[2]
ops = runpy.run_path(str(ROOT / "maintenance/verify_published.py"))
check_source, check_evidence = ops["check_source"], ops["check_evidence"]
SLSA, SPDX = ops["SLSA"], ops["SPDX"]
SHA = "a" * 40
DIGEST = "sha256:" + "7" * 64
REPO = "example/harbor"
SOURCE = "https://github.com/" + REPO
WORKFLOW = REPO + "/.github/workflows/image.yml@refs/heads/main"
IMAGE = "ghcr.io/example/harbor-core"
TAG = "v2.15.7-cp.42"
RUN = SOURCE + "/actions/runs/7/attempts/1"
POLICY = {"current": "2.16", "security": ["2.15"]}


class Published(unittest.TestCase):
    def setUp(self):
        self.meta = {"tag": TAG, "commit": SHA, "upstream": "v2.15.7", "images": {
            c: {"digest": DIGEST, "image": "ghcr.io/example/harbor-" + c} for c in ops["COMPONENTS"]}}
        self.refs = {"commits/" + TAG: {"sha": SHA}, "branches/maintenance%2F2.15": {
            "name": "maintenance/2.15", "protected": True, "commit": {"sha": SHA}}}
        self.provenance = {
            "buildDefinition": {
                "buildType": f"{SOURCE}/blob/{SHA}/signing/README.md#index-provenance-v1",
                "resolvedDependencies": [{"uri": f"git+{SOURCE}@{SHA}", "digest": {"gitCommit": SHA}}],
                "externalParameters": {"workflow": WORKFLOW, "image": IMAGE + ":" + TAG,
                                       "platforms": ["linux/amd64", "linux/arm64"]}},
            "runDetails": {"builder": {"id": "https://github.com/" + WORKFLOW}, "metadata": {"invocationId": RUN}}}
        self.sbom = {"name": IMAGE + ":" + TAG + "@" + DIGEST, "spdxVersion": "SPDX-2.3",
                     "documentNamespace": RUN + "/spdx/34c64cec-0ab0-4ab5-a2a5-f7b6c7d961b0",
                     "packages": [{"SPDXID": "SPDXRef-amd64-a"}, {"SPDXID": "SPDXRef-arm64-b"}]}

    def source(self):
        return check_source(self.meta, POLICY, "2.15", TAG, self.refs.__getitem__)

    def evidence(self):
        def fixture(image, digest, kind):
            self.assertEqual((image, digest), (IMAGE, DIGEST))
            return [{SLSA: self.provenance, SPDX: self.sbom}[kind]]
        check_evidence(REPO, self.meta, "core", fixture)

    def test_bound_to_released_revision_and_branch(self):
        self.assertEqual(self.source(), SHA)
        self.refs["commits/" + TAG]["sha"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "tag"):
            self.source()
        self.refs["commits/" + TAG]["sha"] = SHA
        self.refs["branches/maintenance%2F2.15"]["protected"] = False
        with self.assertRaisesRegex(ValueError, "unprotected"):
            self.source()

    def test_newer_changes_permitted_without_rewriting_history(self):
        head = "b" * 40
        self.refs["branches/maintenance%2F2.15"]["commit"]["sha"] = head
        compare = f"compare/{SHA}...{head}?per_page=1"
        self.refs[compare] = {"status": "ahead", "behind_by": 0}
        self.assertEqual(self.source(), head)
        self.refs[compare] = {"status": "diverged", "behind_by": 1}
        with self.assertRaisesRegex(ValueError, "history"):
            self.source()

    def test_mismatch(self):
        for field, invalid in [("tag", "v2.16.0-cp.42"), ("upstream", "v2.15.6"), ("images", {})]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_source({**self.meta, field: invalid}, POLICY, "2.15", TAG, self.refs.__getitem__)

    def test_only_trusted_subject(self):
        subject = {"name": IMAGE, "digest": {"sha256": DIGEST[7:]}}
        def signed(args, timeout):
            self.assertEqual(args[:2], ["cosign", "verify-attestation"])
            self.assertEqual(args[-2:], [SLSA, IMAGE + "@" + DIGEST])
            payload = {"subject": [subject], "predicateType": SLSA, "predicate": self.provenance}
            return json.dumps({"payload": base64.b64encode(json.dumps(payload).encode()).decode()}).encode()
        def result():
            return list(ops["predicates"](IMAGE, DIGEST, SLSA, signed))
        self.assertEqual(result(), [self.provenance])
        subject["name"] += "-other"
        self.assertEqual(result(), [])
        subject.update(name=IMAGE, digest={"sha256": "b" * 64})
        self.assertEqual(result(), [])

    def test_wrong_revision_or_builder(self):
        self.evidence()
        self.meta["commit"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.evidence()
        self.meta["commit"] = SHA
        self.provenance["runDetails"]["builder"]["id"] += "-other"
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.evidence()

    def test_missing_platform_or_wrong_assembly(self):
        self.evidence()
        for k, v in [("packages", self.sbom["packages"][:1]), ("name", "other"),
                     ("documentNamespace", self.sbom["documentNamespace"].replace("runs/7", "runs/8"))]:
            before = self.sbom[k]
            self.sbom[k] = v
            with self.subTest(key=k), self.assertRaisesRegex(ValueError, "SPDX"):
                self.evidence()
            self.sbom[k] = before

    def test_renovate_tracks_every_supported_line(self):
        policy = json.loads((ROOT / "maintenance/lines.json").read_bytes())
        config = json.loads((ROOT / "renovate.json").read_bytes())
        branches = {"maintenance/" + line for line in policy["security"]}
        self.assertEqual(set(config["baseBranchPatterns"]), {"main"} | branches)
        self.assertFalse(config["automerge"])
        notice = runpy.run_path(str(ROOT / "scripts/notify-telegram.py"))
        for line in [policy["current"], *policy["security"]]:
            self.assertIn("Verify Harbor " + line, notice["JOBS"])
        for line in policy["security"]:
            rule, = [r for r in config["packageRules"] if r.get("matchBaseBranches") == ["maintenance/" + line]]
            self.assertEqual(set(rule["matchPackageNames"]), {
                "goharbor/harbor" + tail for tail in ("", "-core", "-portal", "-jobservice")})
            versions = rule["allowedVersions"][1:-1]
            self.assertRegex("v" + line + ".42", versions)
            for other in (policy["current"], line.replace(".", "0"), "999.9"):
                self.assertIsNone(re.search(versions, "v" + other + ".1"))
