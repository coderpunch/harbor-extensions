"""Exercise S3 behavior and capture boundaries without an SDK, credentials or a network."""
from copy import deepcopy
from hashlib import sha256
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import s3_export as s3


RAW = dict(bucket="backup-trial", region="us-east-1", owner="123456789012",
           prefix="test/docker/registry/v2/", maxObjects=8, maxVersions=16, maxBytes=4_000_000)
CFG = s3.load_config(RAW)
PAYLOAD = b"private" * 200_000
DIGEST = sha256(PAYLOAD).hexdigest()
BLOB = f"{CFG.prefix}blobs/sha256/{DIGEST[:2]}/{DIGEST}/data"
LINK = CFG.prefix + "repositories/project/nested/_manifests/tags/prod/current/link"
VALUE = ("sha256:" + DIGEST).encode()
DELETED = CFG.prefix + "repositories/old/_uploads/pending/data"


def row(key, vid, body):
    return dict(Key=key, VersionId=vid, Size=len(body), IsLatest=True, ETag='"opaque-3"')


class Store:
    def __init__(self):
        self.versions = [row(BLOB, "a", PAYLOAD), row(LINK, "b", VALUE)]
        self.deleted = [dict(Key=DELETED, VersionId="d", IsLatest=True)]
        self.history = [dict(row(DELETED, "c", b"old"), IsLatest=False)]
        self.data = {BLOB: PAYLOAD, LINK: VALUE}
        self.missing = set()
        self.downloads = []
        self.reply = {}
        self.versioning = "Enabled"
        self.uploads = []
        self.closed = False

    def get_bucket_versioning(self, **kwargs):
        assert kwargs == CFG.target
        return {"Status": self.versioning}

    def list_multipart_uploads(self, **kwargs):
        assert kwargs == dict(CFG.target, Prefix=CFG.prefix, MaxUploads=1)
        return dict(IsTruncated=False, Uploads=self.uploads)

    def list_object_versions(self, **kwargs):
        second = "KeyMarker" in kwargs
        opts = dict(CFG.target, Prefix=CFG.prefix)
        result = dict(Name=CFG.bucket, Prefix=CFG.prefix, IsTruncated=not second)
        if not second:
            result.update(NextKeyMarker=BLOB, NextVersionIdMarker="a", Versions=self.versions[:1])
        else:
            opts.update(KeyMarker=BLOB, VersionIdMarker="a")
            result.update(Versions=self.versions[1:] + self.history, DeleteMarkers=self.deleted)
        assert kwargs == opts
        return deepcopy(result)

    def list_objects_v2(self, **kwargs):
        second = "ContinuationToken" in kwargs
        opts = dict(CFG.target, Prefix=CFG.prefix)
        result = dict(Name=CFG.bucket, Prefix=CFG.prefix, IsTruncated=not second)
        if not second:
            result["NextContinuationToken"] = "next"
        else:
            opts["ContinuationToken"] = "next"
        assert kwargs == opts
        rows = self.versions[1:] if second else self.versions[:1]
        result["Contents"] = [dict(Key=item["Key"], Size=item["Size"], ETag=item["ETag"])
                              for item in rows if item["Key"] not in self.missing]
        result["KeyCount"] = len(result["Contents"])
        return result

    def get_object(self, **kwargs):
        key = kwargs["Key"]
        entry = next(item for item in self.versions if item["Key"] == key)
        assert kwargs == dict(CFG.target, Key=key, VersionId=entry["VersionId"],
                              IfMatch=entry["ETag"], ChecksumMode="ENABLED")
        self.downloads.append(key)
        result = dict(VersionId=entry["VersionId"], ETag=entry["ETag"],
                      ContentLength=entry["Size"], Body=io.BytesIO(self.data[key]))
        return {**result, **self.reply}

    def close(self):
        self.closed = True


class Export(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name).resolve()
        self.store = Store()
        factory = patch.object(s3, "_client", return_value=self.store)
        self.factory = factory.start()
        self.addCleanup(factory.stop)

    def refuse(self, cfg=CFG):
        with self.assertRaises(s3.Refused):
            with s3.stage(cfg, self.parent):
                self.fail("An unsafe export was staged")
        self.assertFalse(any(self.parent.iterdir()))

    def test_validation_has_no_client_side_effects(self):
        for wrong in ({"region": "bad"}, {"endpoint": "https://example.org"},
                      {"owner": "test"}, {"prefix": "/docker/registry/v2/"},
                      {"prefix": "../docker/registry/v2/"}, {"prefix": "test/"},
                      {"bucket": "s3://bucket"}, {"maxVersions": 2}, {"maxObjects": True},
                      {"maxBytes": -1}, {"maxBytes": 1.1}, {"maxVersions": 2**63}):
            with self.subTest(wrong=wrong), self.assertRaises(s3.Refused):
                s3.load_config({**RAW, **wrong})
        self.factory.assert_not_called()

    def test_probe_pins_one_link_read(self):
        s3.probe(CFG)
        self.assertEqual(self.store.downloads, [LINK])
        self.assertTrue(self.store.closed)

    def test_paginated_read_omits_deleted_keys_and_cleans_up(self):
        with s3.stage(CFG, self.parent) as directory:
            self.assertEqual(self.store.downloads, [BLOB, LINK])
            for name, body in self.store.data.items():
                target = directory / name[len(CFG.prefix):]
                self.assertEqual(target.read_bytes(), body)
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.store.closed)
        self.assertFalse(any(self.parent.iterdir()))

    def test_limits_and_uploads(self):
        for wrong in (dict(maxObjects=1), dict(maxBytes=len(PAYLOAD)),
                      dict(maxVersions=3, maxObjects=3)):
            with self.subTest(wrong=wrong):
                self.refuse(s3.load_config({**RAW, **wrong}))
        self.store.uploads = [{"Key": "partial"}]
        self.refuse()
        self.store.uploads.clear()
        self.store.versioning = "Suspended"
        self.refuse()
        self.assertFalse(self.store.downloads)

    def test_untrusted_destination(self):
        self.parent.chmod(0o755)
        self.refuse()
        self.parent.chmod(0o700)
        other = self.parent / "older"
        other.write_text("old")
        with self.assertRaises(s3.Refused):
            with s3.stage(CFG, self.parent):
                self.fail()
        self.assertEqual(other.read_text(), "old")
        self.factory.assert_not_called()

    def test_reject_unknown_keys_before_any_download(self):
        for key in (CFG.prefix + "../escape", CFG.prefix + "/tmp/unsafe", CFG.prefix + "repositories///link",
                    CFG.prefix + "repositories/x/_uploads/incomplete/data", "outside"):
            self.store.versions[1]["Key"] = key
            self.refuse()
        self.assertFalse(self.store.downloads)

    def test_listing_disagreement_or_unversioned_key(self):
        self.store.missing.add(LINK)
        self.refuse()
        self.store.missing.clear()
        self.store.versions[0]["VersionId"] = "null"
        self.refuse()
        self.assertFalse(self.store.downloads)

    def test_bad_cursors_and_incomplete_history(self):
        page = self.store.list_object_versions(**CFG.target, Prefix=CFG.prefix)
        with patch.object(self.store, "list_object_versions", return_value=page):
            self.refuse()
            del page["NextKeyMarker"]
            self.refuse()
        self.store.deleted.clear()
        self.refuse()
        self.assertFalse(self.store.downloads)

    def test_reject_modified_or_truncated_reads(self):
        for bad in (dict(ContentLength=11), dict(VersionId="later"), dict(ETag='"different"'),
                    dict(ContentRange="bytes 0-1/2"), dict(ChecksumType="FULL_OBJECT", ChecksumSHA256="bad")):
            self.store.reply = bad
            self.refuse()
        self.store.reply = {}
        for invalid in (PAYLOAD[:-1], PAYLOAD + b"!", PAYLOAD[:-1] + b"!"):
            self.store.data[BLOB] = invalid
            self.refuse()
        self.store.data[BLOB] = PAYLOAD
        self.store.data[LINK] = b"sha256:" + b"0" * 64
        self.refuse()

    def test_reject_changes_including_identical_data(self):
        with self.assertRaisesRegex(s3.Refused, "changed during capture"):
            with s3.stage(CFG, self.parent):
                self.store.versions[0]["VersionId"] = "new"
        self.assertFalse(any(self.parent.iterdir()))
        with self.assertRaisesRegex(s3.Refused, "changed during capture"):
            with s3.stage(CFG, self.parent):
                self.store.history.clear()
        self.assertFalse(any(self.parent.iterdir()))

    def test_change_during_download(self):
        original = self.store.get_object

        def replace(**kwargs):
            reply = original(**kwargs)
            self.store.versions[0]["VersionId"] = "replacement"
            return reply

        with patch.object(self.store, "get_object", side_effect=replace):
            self.refuse()

    def test_sdk_errors_redacted_and_local_failures_preserved(self):
        with patch.object(self.store, "get_object", side_effect=RuntimeError("do not echo")):
            with self.assertRaisesRegex(s3.Refused, "^S3 export failed") as err:
                with s3.stage(CFG, self.parent):
                    self.fail()
            self.assertNotIn("do not echo", str(err.exception))
        with self.assertRaisesRegex(RuntimeError, "caller"):
            with s3.stage(CFG, self.parent):
                raise RuntimeError("caller")
        self.assertFalse(any(self.parent.iterdir()))


if __name__ == "__main__":
    unittest.main()
