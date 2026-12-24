"""Exercise sealed appliance transitions without a hypervisor or network."""
import fcntl
import hashlib
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import region_controller as c


class Controller(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source, self.target, self.spool = [parent / s for s in ("source", "target", "spool")]
        for path in (self.source, self.target, self.spool):
            path.mkdir(mode=0o700)
        self.plan = dict(source="east.example.org", target="west.example.org", schema=c.SCHEMA,
                         created=int(time.time()), until=int(time.time()) + 900, inventory="1" * 64,
                         ticket="2" * 64, dns={}, policy={}, manifests=1)
        self.approval = c.digest(self.plan)
        self.args = (self.plan, self.approval)
        self.record = self.spool / (self.approval + ".json")
        self.file = parent / "plan.json"
        c.save(self.file, dict(plan=self.plan, approval=self.approval))
        self.payload = os.urandom(2048)
        self.active = self.source / "active.raw"
        self.base = self.source / "base.raw"
        self.active.write_bytes(self.payload)
        self.active.chmod(0o600)
        c.enroll(self.source, self.plan["source"])
        self.boot = dict(number=4, pid=1, boot_id="previous host boot")
        c.save(self.source / "boot.json", self.boot)

    def arm(self):
        with patch("region_controller.verify_lease"):
            c.arm(self.source, *self.args)

    def retire(self):
        self.arm()
        self.cut = c.retire(self.source, *self.args)
        self.staging = (*self.args, self.source, c.digest(self.cut))

    def publish(self, kind="fence", watch=False):
        root = self.source if kind == "fence" else self.target
        c.publish(root, *self.args, kind, self.spool, watch)

    def test_private_exact_approval(self):
        self.assertEqual(self.plan, c.approved(self.file, self.approval))
        with self.assertRaises(c.Refused):
            c.approved(self.file, "0" * 64)
        self.file.chmod(0o640)
        with self.assertRaises(ValueError):
            c.approved(self.file, self.approval)
        self.file.chmod(0o600)
        self.file.write_text('{"plan": {}, "plan": {}}')
        with self.assertRaises(c.Refused):
            c.approved(self.file, self.approval)

    def test_incomplete_plan_rejected_even_with_matching_digest(self):
        del self.plan["ticket"]
        approval = c.digest(self.plan)
        c.save(self.file, dict(plan=self.plan, approval=approval), replace=True)
        with self.assertRaises(c.Refused):
            c.approved(self.file, approval)

    def test_require_same_live_source_at_arm_and_no_restart(self):
        with self.assertRaises(c.Refused):
            c.arm(self.source, *self.args)
        with self.assertRaises(FileNotFoundError):
            c.retire(self.source, *self.args)
        self.arm()
        c.save(self.source / "boot.json", dict(self.boot, number=5), replace=True)
        with self.assertRaises(c.Refused):
            c.retire(self.source, *self.args)
        self.assertFalse((self.source / "retired.json").exists())

    def test_active_lease_blocks_capture_and_latch_blocks_restarts(self):
        self.arm()
        with self.active.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaises(c.StillRunning):
                c.retire(self.source, *self.args)
        with patch("os.execvp") as launch, self.assertRaisesRegex(c.Refused, "retired"):
            c.launch(self.source, 9443, 768, "tcg")
        launch.assert_not_called()
        with self.assertRaises(c.Refused):
            c.arm(self.source, *self.args)
        self.assertTrue(self.active.exists())
        self.assertFalse(self.base.exists())
        cut = c.retire(self.source, *self.args)
        self.assertEqual(cut["state"], hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(cut["watermark"], 4)
        self.assertEqual(self.base.stat().st_mode & 0o777, 0o400)
        self.assertFalse(self.active.exists())

    def test_live_launcher_even_without_lock_does_not_seal(self):
        c.save(self.source / "boot.json", dict(self.boot, pid=os.getpid(), boot_id=c.boot_id()), replace=True)
        self.arm()
        with self.assertRaisesRegex(c.Refused, "still exists"):
            c.retire(self.source, *self.args)
        self.assertFalse(self.base.exists())

    def test_interruption_after_rename_revalidates_and_reuses_one_cut(self):
        self.arm()
        with patch("region_controller.measure", side_effect=OSError()), self.assertRaises(OSError):
            c.retire(self.source, *self.args)
        self.assertTrue(self.base.exists())
        self.assertFalse((self.source / "cut.json").exists())
        cut = c.retire(self.source, *self.args)
        self.assertEqual(cut, c.retire(self.source, *self.args))
        self.base.chmod(0o600)
        self.base.write_bytes(bytes(2048))
        self.base.chmod(0o400)
        with self.assertRaisesRegex(c.Refused, "no longer matches"):
            c.retire(self.source, *self.args)

    def test_ambiguous_or_substituted_disks_refused(self):
        self.arm()
        self.base.write_bytes(self.payload)
        with self.assertRaises(c.Refused):
            c.retire(self.source, *self.args)
        self.base.unlink()
        self.active.rename(self.source / "detached")
        self.active.write_bytes(self.payload)
        self.active.chmod(0o600)
        with self.assertRaises(c.Refused):
            c.retire(self.source, *self.args)

    def test_approved_disk_replicated_and_observed(self):
        self.retire()
        self.publish()
        fence = c.read(self.record)
        self.assertTrue(fence["durable_isolation"])
        c.install(self.target, *self.staging)
        self.assertEqual((self.target / "active.raw").read_bytes(), self.payload)
        self.assertEqual((self.target / "base.raw").read_bytes(), self.payload)
        boot = dict(self.boot, number=1, checkpoint=c.digest(self.cut))
        c.save(self.target / "boot.json", boot)
        with patch("region_controller.verify_lease") as check:
            self.publish("replica")
            check.assert_called_once()
        replica = c.read(self.record)
        self.assertTrue(replica["fully_replayed"])
        self.assertEqual({k: replica[k] for k in c.CUT_FIELDS}, self.cut)
        c.save(self.target / "boot.json", dict(boot, number=2), replace=True)
        with self.assertRaisesRegex(c.Refused, "first recovery boot"):
            self.publish("replica")
        self.assertFalse(self.record.exists())

    def test_corrupt_or_untrusted_transfer_rejected(self):
        self.retire()
        with self.assertRaisesRegex(c.Refused, "Independent"):
            c.install(self.target, *self.args, self.source, "0" * 64)
        self.assertFalse(any(self.target.iterdir()))
        self.base.chmod(0o600)
        self.base.write_bytes(os.urandom(2048))
        self.base.chmod(0o400)
        with self.assertRaises(c.Refused):
            c.install(self.target, *self.staging)
        self.assertFalse((self.target / "site.json").exists())
        self.assertFalse((self.target / "active.raw").exists())
        with self.assertRaises(c.Refused):
            self.publish()

    def test_active_disk_revalidated_before_first_boot(self):
        self.retire()
        c.install(self.target, *self.staging)
        (self.target / "active.raw").write_bytes(os.urandom(2048))
        with self.assertRaisesRegex(c.Refused, "before boot"), patch("os.execvp") as launch:
            c.launch(self.target, 9443, 768, "tcg")
        launch.assert_not_called()

    def test_expired_and_mismatched_plans(self):
        self.retire()
        changed = dict(self.plan, target="other.example.org")
        with self.assertRaises(c.Refused):
            c.install(self.target, changed, c.digest(changed), self.source, c.digest(self.cut))
        with patch("time.time", return_value=self.plan["until"]):
            for operation in (self.publish, lambda: c.install(self.target, *self.staging),
                              lambda: c.retire(self.source, *self.args)):
                with self.assertRaises(c.Refused):
                    operation()
        self.assertFalse(self.record.exists())

    def test_observers_withdraw_on_changed_seal_or_reappearing_source(self):
        self.retire()

        def change(_):
            self.assertTrue(self.record.is_file())
            self.active.touch()

        with patch("time.sleep", side_effect=change), self.assertRaises(c.Refused):
            self.publish(watch=True)
        self.assertFalse(self.record.exists())
        self.active.unlink()
        self.publish()
        self.base.chmod(0o600)
        with self.assertRaises(c.Refused):
            self.publish()
        self.assertFalse(self.record.exists())

    def test_moving_seal_with_same_mode_and_size_drops_observation(self):
        self.retire()

        def change(_):
            previous = self.base.stat()
            self.base.chmod(0o600)
            self.base.write_bytes(os.urandom(previous.st_size))
            self.base.chmod(0o400)
            os.utime(self.base, ns=(previous.st_atime_ns, previous.st_mtime_ns + 1000000000))

        with patch("time.sleep", side_effect=change), self.assertRaisesRegex(c.Refused, "Seal"):
            self.publish(watch=True)
        self.assertFalse(self.record.exists())

    def test_substituted_links_and_shared_directories_rejected(self):
        self.retire()
        link = self.source / "old.raw"
        self.base.rename(link)
        self.base.symlink_to(link)
        with self.assertRaises(c.Refused):
            self.publish()
        self.base.unlink()
        os.link(link, self.base)
        with self.assertRaises(ValueError):
            self.publish()
        link.unlink()
        self.spool.chmod(0o750)
        with self.assertRaises(ValueError):
            self.publish()

    def test_changed_launch_receipt_rejected_before_exec(self):
        self.retire()
        c.install(self.target, *self.staging)
        c.save(self.target / "cut.json", dict(self.cut, state="2" * 64), replace=True)
        with patch("os.execvp") as launch, self.assertRaisesRegex(c.Refused, "receipt changed"):
            c.launch(self.target, 9443, 768, "tcg")
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
