#!/usr/bin/env python3
"""Choose exact release and scan inputs from the reviewed support list."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys

LINE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
TAG = re.compile(rf"v({LINE})\.(\d+)-cp\.(\d+)(?:\.(\d+))?")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def policy(doc):
    check(isinstance(doc, dict) and doc.keys() == {"current", "security"}
          and isinstance(doc["security"], list), "Invalid support list")
    lines = [doc["current"], *doc["security"]]
    check(all(isinstance(s, str) and re.fullmatch(LINE, s) for s in lines)
          and len(set(lines)) == len(lines), "Invalid or duplicate minor line")
    version = lambda s: tuple(map(int, s.split(".")))
    check(all(version(s) < version(lines[0]) for s in lines[1:]),
          "Security lines must precede current")
    return lines


def newest(lines, releases):
    """Compare numeric versions, including a rebuild suffix. Ignore other products."""
    best = {}
    for release in releases:
        if release["draft"] or release["prerelease"]:
            continue
        match = TAG.fullmatch(release["tag_name"])
        if not match or match[1] not in lines:
            continue
        order = tuple(int(n or 1) for n in match.groups()[1:])
        if match[1] not in best or order > best[match[1]][0]:
            best[match[1]] = order, match[0]
    return [{"line": line, "tag": best[line][1] if line in best else "",
             "artifact": "release-scans" if line == lines[0] else f"release-scans-{line}"}
            for line in lines]


def github(path):
    repo = os.environ["GITHUB_REPOSITORY"]
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}"]))


def authorize(lines, line, revision, fetch):
    check(line in lines[1:] and re.fullmatch(r"[0-9a-f]{40}", revision),
          "Use a listed security line and the full reviewed commit")
    branch = fetch("branches/maintenance%2F" + line)
    check(branch["name"] == "maintenance/" + line and branch["protected"] is True
          and branch["commit"]["sha"] == revision,
          "Protected maintenance branch or reviewed commit mismatch")


def main(command):
    lines = policy(json.loads(Path(__file__).with_name("lines.json").read_bytes()))
    if command == "scans":
        repo = os.environ["GITHUB_REPOSITORY"]
        pages = json.loads(subprocess.check_output(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"]))
        print(json.dumps(newest(lines, (r for page in pages for r in page)), separators=(",", ":")))
        return
    check(command == "source", "Expected source or scans")
    env = os.environ
    line, revision = "", env["GITHUB_SHA"]
    if env["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        check(env["GITHUB_REF"] == "refs/heads/main", "Dispatch only on main")
        line, revision = env["MAINTENANCE_LINE"], env["REVIEWED_COMMIT"]
        check(github("branches/main")["commit"]["sha"] == env["GITHUB_SHA"],
              "Main changed. Review the current support list")
        authorize(lines, line, revision, github)
    elif env["GITHUB_REF"] == "refs/heads/main":
        version = subprocess.check_output(["scripts/version.sh"], text=True).strip()
        check(version.rsplit(".", 1)[0] == "v" + lines[0], "Review support lines on minor upgrades")
    check(re.fullmatch(r"[0-9a-f]{40}", revision), "Invalid source revision")
    print(f"revision={revision}\nline={line}")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (IndexError, KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Release selection failed. {exc}")
