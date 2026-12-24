# SPDX-License-Identifier: Apache-2.0
"""Exercise the release and candidate paths without a registry or credentials."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "scan", Path(__file__).resolve().parents[2] / "scripts/scan-images.py")
scan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan)

INDEX = "sha256:" + "a" * 64
CONFIG = "sha256:" + "b" * 64


def report(component, arch, ref):
    results = [{"Class": "lang-pkgs", "Type": "gobinary", "Target": target,
                "Packages": [{"Name": "stdlib"}]} for target in scan.TARGETS.get(component, [])]
    if component == "portal":
        results = [{"Target": ref, "Class": "os-pkgs", "Type": "alpine", "Packages": [{"Name": "nginx"}]}]
    return {"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": ref,
            "Metadata": {"ImageID": CONFIG, "RepoDigests": [ref],
                         "ImageConfig": {"architecture": arch, "os": "linux"}}, "Results": results}


class GateTest(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(contextlib.chdir(work))
        self.enterContext(patch.dict(os.environ, {"GITHUB_REPOSITORY_OWNER": "trial",
                                                 "GITHUB_STEP_SUMMARY": "summary"}))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        images = {name: {"image": f"ghcr.io/trial/harbor-{name}", "digest": INDEX}
                  for name in scan.COMPONENTS}
        Path("release").mkdir()
        Path("release/release.json").write_text(json.dumps({"images": images}))
        self.enterContext(patch.object(scan, "layouts", return_value={
            arch: ("fixture-" + arch, CONFIG) for arch in scan.ARCHES}))
        self.run_command = self.enterContext(patch.object(scan.subprocess, "run", side_effect=self.command))
        self.calls = []
        self.fault = None

    def command(self, args, **kwargs):
        self.assertTrue(kwargs["check"])
        if args[0] == "cosign":
            self.assertTrue(args[-1].endswith("@" + INDEX))
            return
        self.assertIn("--ignore-unfixed=false", args)
        out = Path(args[args.index("--output") + 1])
        component, arch = out.stem.split("-")
        self.assertEqual(args[args.index("--platform") + 1], "linux/" + arch)
        self.calls.append(out.name)
        doc = report(component, arch, args[-1])
        if self.fault and out.name == "core-arm64.json":
            if self.fault == "error":
                raise subprocess.CalledProcessError(1, args)
            if self.fault == "missing":
                return
            if self.fault == "truncated":
                out.write_text("{")
                return
            doc["Results"][0]["Vulnerabilities"] = [
                {"Severity": self.fault, "PkgName": "trial", "VulnerabilityID": "TEST-1"}]
        out.write_text(json.dumps(doc))

    def test_both_paths_gate_all_eight_reports(self):
        for mode in ("candidate", "release"):
            for self.fault in (None, "MEDIUM", "HIGH", "CRITICAL", "bad", "error", "missing", "truncated"):
                with self.subTest(mode=mode, fault=self.fault):
                    self.calls.clear()
                    self.assertEqual(scan.gate(mode), self.fault in (None, "MEDIUM"))
                    self.assertEqual(len(set(self.calls)), 8)

    def test_wrong_artifact_os_platform_or_package_coverage(self):
        for change in (
            lambda doc: doc.update(ArtifactName="other"),
            lambda doc: doc["Metadata"].update(ImageID=INDEX),
            lambda doc: doc["Metadata"]["ImageConfig"].update(os="other"),
            lambda doc: doc["Metadata"]["ImageConfig"].update(architecture="amd64"),
            lambda doc: doc["Results"].clear(),
            lambda doc: doc["Results"].pop(),
            lambda doc: doc["Results"][0].update(Packages=[]),
            lambda doc: doc["Results"][0].update(Vulnerabilities=None),
        ):
            doc = report("core", "arm64", "fixture")
            change(doc)
            with self.assertRaises(ValueError):
                scan.inspect_report(doc, "core", "arm64", "fixture", CONFIG)

    def test_wrong_release_digest(self):
        doc = report("portal", "amd64", "fixture")
        doc["Metadata"]["RepoDigests"] = ["other"]
        with self.assertRaises(ValueError):
            scan.inspect_report(doc, "portal", "amd64", "fixture", None)

    def test_unsigned_image_stops_before_scanning(self):
        self.run_command.side_effect = subprocess.CalledProcessError(1, ["cosign"])
        with self.assertRaises(subprocess.CalledProcessError):
            scan.gate("release")
        self.assertEqual(self.run_command.call_args.args[0][:2], ["cosign", "verify"])
        self.assertFalse(self.calls)

    def test_invalid_or_incomplete_signed_inventory(self):
        for raw in ('{"images":{}}', '{"images":{},"images":{}}'):
            Path("release/release.json").write_text(raw)
            with self.assertRaises(ValueError):
                scan.gate("release")
        self.run_command.assert_not_called()
