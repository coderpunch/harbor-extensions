"""No network calls, no repository secrets."""
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("notice", Path(__file__).resolve().parents[2] / "scripts/notify-telegram.py")
notice = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notice)
CONTEXT = {"GITHUB_REPOSITORY": "example/registry", "GITHUB_REF": "refs/heads/main",
           "GITHUB_RUN_ID": "204", "GITHUB_EVENT_NAME": "workflow_run"}
EVENT = {"id": 123, "name": "Harbor extensions", "event": "pull_request",
         "run_attempt": 2, "conclusion": "failure", "head_branch": "untrusted PR metadata"}


class NotificationTests(unittest.TestCase):
    def test_only_confirmed_dispatch_on_main(self):
        env = dict(CONTEXT, GITHUB_EVENT_NAME="workflow_dispatch")
        self.assertIsNone(notice.message(env, {"inputs": {"confirm": "false"}}))
        event = {"inputs": {"confirm": "true"}}
        self.assertTrue(notice.message(env, event).startswith("TEST"))
        with self.assertRaises(ValueError):
            notice.message(dict(env, GITHUB_REF="refs/heads/topic"), event)

    @patch.object(notice, "failed_jobs", return_value=["load or recovery drill"])
    def test_scheduled_rehearsal(self, _):
        event = dict(EVENT, name="Harbor release rehearsal", event="schedule")
        text = notice.message(CONTEXT, {"workflow_run": event})
        self.assertIn("load or recovery rehearsal failed", text)
        self.assertIn("scheduled run", text)

    def test_success_and_cancellation_silent(self):
        for conclusion in ("success", "cancelled", "skipped"):
            event = {"workflow_run": dict(EVENT, conclusion=conclusion)}
            self.assertIsNone(notice.message(CONTEXT, event))

    @patch.dict("os.environ", {"GH_TOKEN": "fake"})
    @patch.object(notice.http.client, "HTTPSConnection")
    def test_failure_uses_only_fixed_labels(self, connection):
        resp = io.BytesIO(json.dumps({"jobs": [
            {"name": n, "conclusion": "failure"}
            for n in ("untrusted job", "Scan eight candidate images", "Disposable Harbor regression tests")
        ]}).encode())
        resp.status = 200
        connection.return_value.getresponse.return_value = resp
        text = notice.message(CONTEXT, {"workflow_run": EVENT})
        self.assertNotIn("untrusted", text)
        self.assertIn("vulnerability gate", text)
        self.assertIn("disposable Harbor", text)
        self.assertTrue(text.endswith("/example/registry/actions/runs/123"))

    @patch.object(notice.http.client, "HTTPSConnection", side_effect=TimeoutError)
    def test_failed_job_lookup_still_reports_scan_failure(self, _):
        event = dict(EVENT, name="Scan signed Harbor release", event="schedule")
        self.assertIn("signed image scan failed", notice.message(CONTEXT, {"workflow_run": event}))

    @patch.object(notice.http.client, "HTTPSConnection")
    def test_send_acceptance_and_rejection(self, connection):
        env = {"TELEGRAM_BOT_TOKEN": "123:dummy", "TELEGRAM_CHAT_ID": "-55"}
        client = connection.return_value
        for accepted in (True, False):
            response = io.BytesIO(json.dumps({"ok": accepted}).encode())
            response.status = 200
            client.getresponse.return_value = response
            if accepted:
                notice.send("example", env)
                client.request.assert_called_once()
                body = json.loads(client.request.call_args.args[2])
                self.assertEqual(body["text"], "example")
                self.assertNotIn("parse_mode", body)
            else:
                with self.assertRaises(RuntimeError):
                    notice.send("example", env)
