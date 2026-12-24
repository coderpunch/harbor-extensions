#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Preview a public security fix offline. Create one local branch only on explicit approval."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


MAIN = "refs/remotes/origin/main"
SERIES = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
ADVISORY = r"CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def git(*args, cwd=None, data=None, allowed=(0,), error=None):
    # Always use the index selected by the worktree. A local partial clone
    # must not silently fetch a missing object during this offline operation.
    env = os.environ.copy()
    for key in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE"):
        env.pop(key, None)
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
               GIT_NO_REPLACE_OBJECTS="1")
    cmd = ["git", "-c", "rerere.enabled=false", "-c", "core.fsmonitor=false"]
    if cwd is not None or args[0] == "worktree":
        cmd += ["-c", "core.hooksPath=/dev/null"]
    result = subprocess.run([*cmd, *args], cwd=cwd, env=env, input=data,
                            capture_output=True, text=True, errors="surrogateescape")
    require(result.returncode in allowed, error or f"Git {args[0]} failed. Check the local clone.")
    return result


def resolve(ref):
    return git("rev-parse", "--verify", ref + "^{commit}",
               error=f"Missing commit or tracking reference {ref}").stdout.strip()


def validate_line(tree, line):
    # Read the tracked blob. Never source or invoke a maintenance branch script.
    path = git("ls-tree", tree, "--", "scripts/prepare.sh").stdout
    require(path.startswith(("100644 blob ", "100755 blob ")), "Expected scripts/prepare.sh to be a regular file")
    pin = git("cat-file", "blob", tree + ":scripts/prepare.sh",
              error="Missing Harbor source pin").stdout
    assignments = [s for s in pin.splitlines() if s.startswith("source_version=")]
    require(len(assignments) == 1 and
            re.fullmatch("source_version=v" + re.escape(line) + r"\.[0-9]+", assignments[0]),
            "Harbor source version does not match the maintenance line")


@contextmanager
def scratch(base):
    with tempfile.TemporaryDirectory(prefix="harbor-backport-") as directory:
        checkout = Path(directory) / "candidate"
        git("worktree", "add", "--detach", str(checkout), base)
        try:
            yield checkout
        finally:
            git("worktree", "remove", "--force", str(checkout))


def prepare(line, commit, advisory, create):
    require(re.fullmatch(SERIES, line), "Use a major.minor maintenance line")
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "Specify the full lowercase fix commit SHA")
    require(re.fullmatch(ADVISORY, advisory), "Provide a public CVE or GHSA identifier")
    require(git("rev-parse", "--is-shallow-repository").stdout.strip() == "false",
            "Use a complete clone for ancestry and duplicate checks")
    target = "refs/remotes/origin/maintenance/" + line
    branch = f"backport/{line}/{advisory.lower()}-{commit[:12]}"
    main, base = resolve(MAIN), resolve(target)
    git("merge-base", main, base, error="Maintenance branch has no history in common with origin/main")
    validate_line(base, line)
    require(resolve(commit) == commit, "The fix must identify a commit")
    git("merge-base", "--is-ancestor", commit, main, error="Fix is outside origin/main")
    parents = git("rev-list", "--parents", "-n", "1", commit).stdout.split()
    require(len(parents) == 2, "Select one single-parent fix commit")
    require(git("merge-base", "--is-ancestor", commit, base, allowed=(0, 1)).returncode == 1,
            "Fix already belongs to the maintenance line")
    marker = f"(cherry picked from commit {commit})"
    previous = git("log", "-1", "--format=%H", "--fixed-strings", "--grep=" + marker, base)
    match = git("cherry", "--abbrev=40", base, commit, parents[1]).stdout.strip()
    require(not previous.stdout and match == "+ " + commit,
            "Fix or an equivalent patch was already backported")
    require(git("show-ref", "--verify", "--quiet", "refs/heads/" + branch, allowed=(0, 1)).returncode == 1,
            f"Local branch {branch} already exists")
    with scratch(base) as candidate:
        git("cherry-pick", "--no-commit", commit, cwd=candidate,
            error="Fix conflicts or cannot be applied cleanly. Review a manual backport.")
        tree = git("write-tree", cwd=candidate).stdout.strip()
        require(tree != git("rev-parse", base + "^{tree}").stdout.strip(), "Backport would be empty")
        validate_line(tree, line)
        paths = git("diff", "--name-only", "--no-renames", "-z", base, tree, "--").stdout
    plan = {"advisory": advisory, "line": line, "fix": commit, "base": base, "tree": tree,
            "branch": branch, "paths": paths.rstrip("\0").split("\0")}
    approval = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    if create is None:
        return {"dry_run": True, "approval": approval, "plan": plan}

    require(create == approval, "Approval mismatch. Preview the current target and fix again.")
    with scratch(base) as candidate:
        git("cherry-pick", "-x", commit, cwd=candidate,
            error="Cherry-pick failed. Check local committer identity, signing and conflicts.")
        head = git("rev-parse", "HEAD", cwd=candidate).stdout.strip()
        require(git("rev-parse", "HEAD^{tree}", cwd=candidate).stdout.strip() == tree,
                "Cherry-pick output differs from the reviewed tree")
        require(marker in git("log", "-1", "--format=%B", cwd=candidate).stdout,
                "Cherry-pick has no source record")
    # The only persistent branch write is conditional on both observations.
    # A concurrent fetch or a branch name collision must leave existing refs intact.
    git("update-ref", "--stdin", data=f"verify {MAIN} {main}\nverify {target} {base}\n"
        f"create refs/heads/{branch} {head}\n",
        error="References changed or branch creation was refused. Check the refs and preview again.")
    return {"dry_run": False, "commit": head, "plan": plan}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--line", required=True, metavar="MAJOR.MINOR")
    parser.add_argument("--commit", required=True, metavar="FIX_SHA")
    parser.add_argument("--advisory", required=True, metavar="PUBLIC_ID")
    parser.add_argument("--create", metavar="APPROVAL")
    try:
        print(json.dumps(prepare(**vars(parser.parse_args())), indent=2))
    except (Refused, OSError) as error:
        sys.exit(f"Backport stopped. {error}")


if __name__ == "__main__":
    main()
