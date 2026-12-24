import json
from pathlib import Path
import runpy
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
ops = runpy.run_path(str(ROOT / "maintenance/lines.py"))
policy, newest, authorize = (ops[k] for k in ("policy", "newest", "authorize"))


class SupportedLines(unittest.TestCase):
    def test_checked_in_config(self):
        lines = policy(json.loads((ROOT / "maintenance/lines.json").read_bytes()))
        version = subprocess.check_output([ROOT / "scripts/version.sh"], cwd=ROOT, text=True).strip()
        self.assertEqual(version.rsplit(".", 1)[0], "v" + lines[0])

    def test_invalid_lines(self):
        for old in ("2.16", "2.17", "2.15/abc", "02.5", "", None):
            with self.assertRaises(ValueError):
                policy({"current": "2.16", "security": [old]})

    def test_draft_and_unreleased(self):
        def item(tag, draft=False, pre=False):
            return {"tag_name": tag, "draft": draft, "prerelease": pre}
        rows = newest(["2.16", "2.15", "2.13"], [
            item("v2.15.5-cp.6"), item("v2.16.0-cp.10.2"), item("v2.16.0-cp.9"),
            item("v2.15.4-cp.23"), item("v2.16.0-cp.11", True),
            item("v2.17.0-cp.22"), item("v2.16.1-cp.1", pre=True), item("v2.16.0-cp.10")])
        self.assertEqual([r["tag"] for r in rows], ["v2.16.0-cp.10.2", "v2.15.5-cp.6", ""])
        self.assertEqual(rows[0]["artifact"], "release-scans")
        self.assertEqual(rows[1]["artifact"], "release-scans-2.15")

    def test_dispatch_requires_exact_protected_tip(self):
        head = "a" * 40
        def branch(path):
            self.assertEqual(path, "branches/maintenance%2F2.15")
            return dict(name="maintenance/2.15", protected=True, commit={"sha": head})
        lines = ["2.16", "2.15"]
        authorize(lines, "2.15", head, branch)
        for line, sha in (("2.16", head), ("2.14", head), ("2.15", "b" * 40), ("2.15", "abc")):
            with self.assertRaises(ValueError):
                authorize(lines, line, sha, branch)
        with self.assertRaises(ValueError):
            authorize(lines, "2.15", head, lambda p: dict(branch(p), protected=False))
