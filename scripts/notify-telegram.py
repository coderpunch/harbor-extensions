#!/usr/bin/env python3
"""Send a single plain-text alert using only allowlisted workflow metadata."""
import http.client
import json
import os
from pathlib import Path
import re
import sys

FAILURES = {"failure", "timed_out", "startup_failure", "action_required"}
JOBS = {
    "rehearse": "load or recovery drill",
    "lines": "release line selection",
    "scan": "daily image scan",
    "Verify Harbor 2.16": "Harbor 2.16 release verification",
    "Verify Harbor 2.15": "Harbor 2.15 release verification",
    "Integrations and release tooling": "integration tests",
    "version": "version selection",
    "Build and test server": "Core or Jobservice build",
    "Build and test portal": "Portal build",
    "Build and test events": "Events build",
    "Disposable Harbor regression tests": "disposable Harbor tests",
    "Scan eight candidate images": "candidate vulnerability gate",
    "publish": "signing or publication",
    "release": "release creation",
}


def failed_jobs(repo, run_id, attempt):
    # Job names are untrusted. Use fixed labels, and send the alert even if GitHub is down.
    try:
        client = http.client.HTTPSConnection("api.github.com", timeout=10)
        try:
            client.request("GET", f"/repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs",
                           headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                                    "User-Agent": "harbor-regression-alerts"})
            response = client.getresponse()
            if response.status == 200:
                jobs = json.load(response)["jobs"]
                return sorted({JOBS[j["name"]] for j in jobs if j["conclusion"] in FAILURES and j["name"] in JOBS})
        finally:
            client.close()
    except (OSError, http.client.HTTPException, TypeError, ValueError, KeyError):
        pass
    return []


def message(env, event):
    repo = env["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or env["GITHUB_REF"] != "refs/heads/main":
        raise ValueError("untrusted context")
    if env["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        if event["inputs"]["confirm"] != "true":
            return None
        run_id = int(env["GITHUB_RUN_ID"])
        text = "TEST · Harbor regression alerts\nGitHub Actions delivery check. No incident."
    elif env["GITHUB_EVENT_NAME"] == "workflow_run":
        run = event["workflow_run"]
        if run["conclusion"] not in FAILURES:
            return None
        run_id, attempt = int(run["id"]), int(run["run_attempt"])
        title = {"Harbor extensions": "Harbor build or regression check failed",
                 "Harbor release rehearsal": "Harbor load or recovery rehearsal failed",
                 "Scan signed Harbor release": "Harbor signed image scan failed"}[run["name"]]
        trigger = {"schedule": "scheduled run", "workflow_dispatch": "manual run",
                   "push": "main", "pull_request": "pull request"}.get(run["event"], "workflow")
        text = f"{title}\n{trigger} · attempt {attempt}"
        labels = failed_jobs(repo, run_id, attempt)
        if labels:
            text += "\n" + ", ".join(labels)
    else:
        raise ValueError("unsupported event")
    return f"{text}\nhttps://github.com/{repo}/actions/runs/{run_id}"


def send(text, env):
    token, chat = env["TELEGRAM_BOT_TOKEN"], env["TELEGRAM_CHAT_ID"]
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token) or not re.fullmatch(r"-?[0-9]+", chat):
        raise ValueError("invalid configuration")
    client = http.client.HTTPSConnection("api.telegram.org", timeout=20)
    try:
        body = json.dumps({"chat_id": chat, "text": text, "link_preview_options": {"is_disabled": True}})
        client.request("POST", f"/bot{token}/sendMessage", body, {"Content-Type": "application/json"})
        response = client.getresponse()
        if response.status != 200 or json.load(response).get("ok") is not True:
            raise RuntimeError("delivery failed")
    finally:
        client.close()


if __name__ == "__main__":
    try:
        alert = message(os.environ, json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()))
        if alert:
            send(alert, os.environ)
            print("Telegram accepted the notification.")
    except Exception:
        # Telegram request paths contain the token. Never print exceptions or response bodies.
        sys.exit("Telegram notification failed. Check environment settings and service availability.")
