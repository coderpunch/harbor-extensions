# SPDX-License-Identifier: Apache-2.0
"""End-to-end backport tests using only synthetic, unconnected Git repositories."""
from contextlib import chdir
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).resolve().parents[2] / "maintenance/backport.py"
ADVISORY = "CVE-2026-12345"
MAIN = "refs/remotes/origin/main"
TARGET = "refs/remotes/origin/maintenance/2.16"


class Backport(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.repo = self.home / "scratch with spaces"
        self.repo.mkdir()
        self.env = dict(PATH=os.environ["PATH"], HOME=temp.name, GIT_CONFIG_NOSYSTEM="1",
                        GIT_ALLOW_PROTOCOL="", LC_ALL="C", TMPDIR=temp.name)
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Test User")
        self.git("config", "user.email", "tester@example.invalid")
        (self.repo / "scripts").mkdir()
        self.pin = "source_version=v2.16.3\ntouch " + str(self.home / "not-allowed") + "\n"
        (self.repo / "scripts/prepare.sh").write_text(self.pin)
        self.git("add", "scripts/prepare.sh")
        self.base = self.commit("component", "unpatched\n")
        self.git("update-ref", TARGET, self.base)
        self.fix = self.commit("component", "fixed\n")
        self.git("update-ref", MAIN, self.fix)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, path, content):
        (self.repo / path).write_text(content)
        self.git("add", path)
        self.git("commit", "-m", "fixture update")
        return self.git("rev-parse", "HEAD")

    def run_tool(self, *, line="2.16", commit=None, advisory=ADVISORY, create=None, error=None):
        head = self.git("rev-parse", "HEAD")
        index = (self.repo / ".git/index").read_bytes()
        worktrees = self.git("worktree", "list", "--porcelain")
        command = [sys.executable, "-I", "-B", str(TOOL), "--line", line, "--commit", commit or self.fix,
                   "--advisory", advisory]
        if create is not None:
            command.extend(["--create", create])
        result = subprocess.run(command, cwd=self.repo, env=self.env, capture_output=True, text=True)
        self.assertFalse((self.home / "not-allowed").exists())
        self.assertEqual(head, self.git("rev-parse", "HEAD"))
        self.assertEqual(index, (self.repo / ".git/index").read_bytes())
        self.assertEqual(worktrees, self.git("worktree", "list", "--porcelain"))
        if error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            self.assertEqual(result.stdout, "")
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_preview_create_and_repeat_do_not_touch_working_state(self):
        self.git("switch", "--detach", self.base)
        base = self.commit("maintenance-file", "local to stable branch")
        self.git("update-ref", TARGET, base)
        (self.repo / "component").write_text("staged\n")
        self.git("add", "component")
        (self.repo / "component").write_text("unstaged\n")
        (self.repo / "other").write_text("untracked\n")
        preview = self.run_tool()
        self.assertTrue(preview["dry_run"])
        self.assertEqual(self.git("branch", "--list", "backport/*"), "")
        plan = preview["plan"]
        self.assertEqual(plan["paths"], ["component"])
        self.assertEqual(plan["base"], base)
        self.assertEqual(plan["fix"], self.fix)
        self.assertEqual(plan["branch"], "backport/2.16/cve-2026-12345-" + self.fix[:12])
        self.run_tool(create="wrong", error="Approval mismatch")
        self.run_tool(create=preview["approval"], advisory="GHSA-j2qc-hj2v-mx9x", error="Approval mismatch")
        result = self.run_tool(create=preview["approval"])
        self.assertFalse(result["dry_run"])
        self.assertEqual(result["plan"], plan)
        branch = plan["branch"]
        self.assertEqual(self.git("rev-parse", branch), result["commit"])
        self.assertEqual(self.git("rev-parse", branch + "^"), base)
        self.assertEqual(self.git("rev-parse", branch + "^{tree}"), plan["tree"])
        self.assertEqual(self.git("show", branch + ":component"), "fixed")
        self.assertIn("(cherry picked from commit " + self.fix + ")", self.git("log", "-1", "--format=%B", branch))
        self.run_tool(create=preview["approval"], error="already exists")
        self.assertEqual((self.repo / "component").read_text(), "unstaged\n")
        self.assertEqual(self.git("show", ":component"), "staged")
        self.assertEqual((self.repo / "other").read_text(), "untracked\n")
        self.assertEqual(self.git("rev-parse", TARGET), base)

    def test_conflict_and_new_target_require_review(self):
        preview = self.run_tool(advisory="GHSA-j2qc-hj2v-mx9x")
        self.git("switch", "--detach", self.base)
        self.git("update-ref", TARGET, self.commit("other", "new target"))
        self.run_tool(advisory="GHSA-j2qc-hj2v-mx9x", create=preview["approval"], error="Approval mismatch")
        self.git("update-ref", TARGET, self.commit("component", "incompatible\n"))
        self.run_tool(error="conflicts")
        self.assertEqual(self.git("branch", "--list", "backport/*"), "")

    def test_duplicate_by_ancestry_patch_and_marker(self):
        self.git("update-ref", TARGET, self.fix)
        self.run_tool(error="already belongs")
        self.git("switch", "--detach", self.base)
        self.commit("other", "maintenance-only file")
        self.git("cherry-pick", self.fix)
        self.git("update-ref", TARGET, "HEAD")
        self.run_tool(error="already backported")
        self.git("switch", "--detach", self.base)
        self.commit("other", "different conflict resolution")
        self.git("commit", "--amend", "-m", f"fix\n\n(cherry picked from commit {self.fix})")
        self.git("update-ref", TARGET, "HEAD")
        self.run_tool(error="already backported")

    def test_wrong_series_missing_refs_and_input_validation(self):
        self.run_tool(line="2/../16", error="maintenance line")
        self.run_tool(advisory="CVE-2026-0001;bad", error="public CVE")
        self.run_tool(commit=self.fix[:10], error="full lowercase")
        self.run_tool(commit=self.base, error="single-parent")
        self.run_tool(line="2.14", error="Missing commit")
        self.git("update-ref", "refs/remotes/origin/maintenance/2.14", self.base)
        self.run_tool(line="2.14", error="source version")
        new = self.commit("scripts/prepare.sh", "source_version=v2.17.0\n")
        self.git("update-ref", MAIN, new)
        self.run_tool(commit=new, error="source version")

    def test_no_branch_written_if_fetch_races_final_publication(self):
        spec = importlib.util.spec_from_file_location("backport", TOOL)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        approval = self.run_tool()["approval"]
        original = tool.git

        def racing_git(*args, **kwargs):
            if args == ("update-ref", "--stdin"):
                self.git("update-ref", TARGET, self.fix)
            return original(*args, **kwargs)

        with chdir(self.repo), patch.dict(os.environ, self.env, clear=True), patch.object(tool, "git", racing_git):
            with self.assertRaisesRegex(tool.Refused, "References changed"):
                tool.prepare("2.16", self.fix, ADVISORY, approval)
        self.assertEqual(self.git("rev-parse", TARGET), self.fix)
        self.assertEqual(self.git("branch", "--list", "backport/*"), "")

    def test_cannot_replace_pin_script_with_a_symlink(self):
        path = self.repo / "scripts/prepare.sh"
        path.unlink()
        path.symlink_to("source_version=v2.16.1")
        self.git("add", "scripts/prepare.sh")
        self.git("commit", "-m", "test invalid pin")
        self.git("update-ref", MAIN, "HEAD")
        self.run_tool(commit=self.git("rev-parse", "HEAD"), error="regular file")

    def test_fix_must_be_merged_and_have_only_one_parent(self):
        self.git("switch", "-c", "test-branch", self.base)
        side = self.commit("newfile", "test")
        self.run_tool(commit=side, error="outside origin/main")
        self.git("switch", "main")
        self.git("merge", "--no-ff", "--no-edit", "test-branch")
        self.git("update-ref", MAIN, "HEAD")
        self.run_tool(commit=self.git("rev-parse", "HEAD"), error="single-parent")


if __name__ == "__main__":
    unittest.main()
