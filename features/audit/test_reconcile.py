# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest

compare = runpy.run_path(str(Path(__file__).with_name("reconcile.py")))["compare"]


class Reconciliation(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.journal, self.receipts = Path(tmp.name) / "journal", Path(tmp.name) / "receipts"
        self.row = {"source": "audit", "type": "update_feature", "stream_id": "f" * 32,
                    "source_id": "2", "project_id": 0, "successful": True, "sequence": "4",
                    "occur_at": 1, "time_unix_nano": "1000000000", "observed_time_unix_nano": "1000000001",
                    "action": "toggle", "scope_hash": "a" * 64, "user_hash": "b" * 64}
        self.first = json.dumps(self.row) + "\n"
        self.last = json.dumps(dict(self.row, sequence="5", source_id="3")) + "\n"
        self.journal.write_text(self.first + self.last)

    def test_duplicates_and_reordering(self):
        self.receipts.write_text(self.last + self.first + self.first)
        result = compare(self.journal, self.receipts, 4, 5)
        self.assertEqual((result["matched"], result["duplicates"], result["missing"]), (2, 1, 0))

    def test_missing_or_truncated(self):
        self.receipts.write_text(self.first)
        self.assertEqual(compare(self.journal, self.receipts, 4, 5)["first_missing"], [5])
        for body in (self.last, self.first, self.first + self.first):
            self.journal.write_text(body)
            with self.assertRaises(ValueError):
                compare(self.journal, self.receipts, 4, 5)

    def test_wrong_record(self):
        for change in ({"stream_id": "0"*32}, {"successful": False}, {"source_id": "4"},
                       {"action": "repair"}, {"scope_hash": "f"*64}, {"sequence": "6"}):
            self.receipts.write_text(json.dumps(dict(self.row, **change)) + "\n" + self.last)
            with self.assertRaises(ValueError):
                compare(self.journal, self.receipts, 4, 5)

    def test_ambiguous_fields(self):
        self.receipts.write_text('{"sequence":"7",' + self.first[1:])
        with self.assertRaises(ValueError):
            compare(self.journal, self.receipts, 4, 5)


if __name__ == "__main__":
    unittest.main()
