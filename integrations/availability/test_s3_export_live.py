"""Optional disposable Harbor + versioned Moto S3 + PostgreSQL + GnuPG recovery drill."""
import json
import os
from pathlib import Path
import socket
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_capture_live as trial

PREFIX = "demo/docker/registry/v2/"
BUCKET = "disposable-harbor-registry"
REGION = "us-east-1"


def exercise(root, source, ca, site):
    # This fixture uses synthetic credentials and an in-process emulator only.
    from moto import mock_aws
    import boto3

    original = socket.socket.connect

    def local(sock, address):
        if sock.family != socket.AF_UNIX and address[0] not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError("Only loopback services are permitted")
        return original(sock, address)

    with patch.object(socket.socket, "connect", local), patch.dict(
            os.environ, AWS_EC2_METADATA_DISABLED="true", AWS_ACCESS_KEY_ID="testing",
            AWS_SECRET_ACCESS_KEY="testing", AWS_CONFIG_FILE="/dev/null",
            AWS_SHARED_CREDENTIALS_FILE="/dev/null"), mock_aws():
        storage = boto3.client("s3", region_name=REGION)
        storage.create_bucket(Bucket=BUCKET)
        storage.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        config = trial.configuration(root, source, ca)
        registry = Path(config["registry"])
        files = {PREFIX + str(p.relative_to(registry)): p.read_bytes()
                 for p in registry.rglob("*") if p.is_file()}
        key = next(key for key in files if key.endswith("/link"))
        storage.put_object(Bucket=BUCKET, Key=key, Body=b"obsolete")
        for name, body in files.items():
            storage.put_object(Bucket=BUCKET, Key=name, Body=body)
        staging = root / "s3"
        staging.mkdir(mode=0o700)
        config.update(registry=str(staging), s3=dict(bucket=BUCKET, region=REGION,
                      owner="123456789012", prefix=PREFIX, maxObjects=500, maxVersions=1000,
                      maxBytes=16777216))
        plan = trial.capture.run(config, site)
        pending = storage.create_multipart_upload(Bucket=BUCKET, Key=key)
        try:
            trial.capture.run(config, site, plan["approval"])
        except trial.backup.Refused as error:
            trial.harness.check("multipart" in str(error) and not trial.drill.status(site)
                                and not any((root / "state").iterdir()), "Preflight changed writer state")
        else:
            raise AssertionError("Active upload accepted")
        storage.abort_multipart_upload(Bucket=BUCKET, Key=key, UploadId=pending["UploadId"])
        print("PASS active S3 upload blocked before closing writes")
        data = trial.capture.run(config, site, plan["approval"])
        trial.harness.check(not data["read_only"] and not trial.drill.status(site)
                            and not any(staging.iterdir()), "Source did not resume cleanly")
        record = json.loads((root / "state" / (data["sha256"] + ".json")).read_bytes())
        trial.verify_trial(root, record)
        site("/projects/private/repositories/app/artifacts/latest/tags", "POST", {"name": "later"})
        print("PASS encrypted capture through a versioned S3 prefix with obsolete versions")

        # Replacing an object with identical bytes changes only its version.
        make_tar = trial.backup.capture_tar
        before = set((root / "output").iterdir())
        touched = False

        def changed(*args, **kwargs):
            nonlocal touched
            result = make_tar(*args, **kwargs)
            storage.put_object(Bucket=BUCKET, Key=key, Body=files[key])
            touched = True
            return result

        with patch.object(trial.backup, "capture_tar", side_effect=changed):
            try:
                trial.capture.run(config, site, plan["approval"])
            except trial.backup.Refused:
                trial.harness.check(touched and trial.drill.status(site)
                                    and not any(staging.iterdir())
                                    and set((root / "output").iterdir()) == before,
                                    "Failed S3 export did not leave the source safely fenced")
            else:
                raise AssertionError("Unexpected acceptance of a changed S3 version")
        print("PASS changed S3 version kept the writer fenced and prevented new archive publication")
        return data


if __name__ == "__main__":
    with patch.object(trial, "capture_trial", exercise):
        trial.main()
