"""Exercise automatic capture and cold recovery on disposable loopback services."""
import json
import os
from pathlib import Path
import sys
import tarfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup
import capture
import drill
import verify_capture
from drill import harness


def configuration(root, source, ca):
    port = int((source / "postgres/postmaster.pid").read_text().splitlines()[3])
    password = (source / "pg-secret").read_text().strip()
    service = harness.local_file(source / "capture.ini", f"""
[capture]
host=127.0.0.1
port={port}
user=postgres
password={password}
sslmode=verify-full
sslrootcert={ca}
""")
    return dict(source=drill.WEST, revision="7", scratch=str(root / "scratch"),
                postgres=dict(serviceFile=str(service), service="capture", database="postgres"),
                registry=str(source / "data/docker/registry/v2"), configuration=str(source / "conf"),
                recipient=str(root / "public.gpg"), output=str(root / "output"),
                coordination=dict(state=str(root / "state"), quietSeconds=6, resumeWrites=True,
                                  extraFiles={name: str(source / name) for name in ("key", "private_key.pem")}))


def verify_trial(root, record):
    receipts = root / "receipts"
    policy = dict(source=drill.WEST, revision="7", records=str(root / "state"), archives=str(root / "output"),
                  scratch=str(root / "scratch"), keyring=str(root / "keys"), receipts=str(receipts), maxAgeHours=24)
    harness.check(verify_capture.run(policy, False)["dry_run"] and not list(receipts.iterdir()),
                  "Verification preview wrote output")
    outcome = verify_capture.run(policy, True)
    receipt, = receipts.glob("*.json")
    saved = json.loads(receipt.read_bytes())
    harness.check(saved["schema"] == backup.RESTORE and
                  all(outcome[field] == saved[field] == record[field] for field in ("sha256", "source"))
                  and not list((root / "scratch").iterdir()), "Recovery evidence or cleanup mismatch")
    harness.check(verify_capture.run(policy, False)["dry_run"] and list(receipts.glob("*.json")) == [receipt],
                  "Verification preview after restoration modified the receipt set")
    print("PASS automatic archive verification, recovery receipt and scratch cleanup")


def readiness_trial(args, root, record, expected):
    # The original site is gone. The only image bytes and grants available to
    # this fresh Core come from the selected ciphertext.
    policy = dict(source=drill.WEST, revision="7", records=str(root / "trusted"), archives=str(root / "output"),
                  scratch=str(root / "scratch"), keyring=str(root / "keys"), receipts=str(root / "receipts"),
                  maxAgeHours=24)
    (root / "trusted").mkdir(mode=0o700)
    capture.record(root / "trusted" / (record["sha256"] + ".json"),
                   {k: record[k] for k in ("source", "revision", "created", "sha256", "archive")})
    reader = harness.local_file(root / "reader", expected.reader[1])
    probe = dict(core=str(args.core), migrations=str(args.migrations), coreSHA256=capture.file_digest(args.core),
                 repository=drill.REPO, tag="latest", digest=drill.digest(expected.manifest),
                 user=expected.reader[0], passwordFile=str(reader))
    preview = verify_capture.run(policy, False, probe)
    harness.check(preview["dry_run"] and preview["schema"] == backup.READY, "Wrong rehearsal preview")
    outsider = harness.local_file(root / "outsider", expected.outsider[1])
    try:
        verify_capture.run(policy, True, dict(probe, user=expected.outsider[0], passwordFile=str(outsider)))
    except backup.Refused:
        harness.check(not list((root / "receipts").glob("readiness-*.json"))
                      and not list((root / "scratch").iterdir()), "Failed access published a proof or leaked data")
    else:
        raise RuntimeError("Unrelated account authorized a private pull")
    print("PASS unrelated account failed to produce upgrade evidence")
    result = verify_capture.run(policy, True, probe)
    receipt = json.loads(Path(result["receipt"]).read_bytes())
    backup.require_readiness(receipt)
    harness.check(receipt["sha256"] == record["sha256"] and receipt["checks"]["image"] == probe["digest"]
                  and receipt["checks"]["verifiedBlobs"] == 2 and not list((root / "scratch").iterdir()),
                  "Private pull receipt mismatch or residual plaintext")
    print("PASS isolated upgrade readiness, exact private image pull, graph verification and anonymous denial")


def capture_trial(root, source, ca, site):
    config = configuration(root, source, ca)
    pending = root / "state" / (site.host + ".pending.json")
    plan = capture.run(config, site)
    harness.check(plan["dry_run"] and not drill.status(site), "Preview closed writes")
    try:
        capture.run(dict(config, revision="8"), site, plan["approval"])
    except backup.Refused:
        harness.check(not drill.status(site) and not list((root / "output").iterdir()),
                      "Stale approval affected the writer or published an archive")
    else:
        raise RuntimeError("Stale approval accepted")
    print("PASS preview and changed-revision rejection left the source writable")

    make_tar = backup.capture_tar

    def observed_tar(*args, **kwargs):
        # An independent libpq connection must see the transaction protecting
        # Harbor's data and the API must be blocking writes at the same time.
        site.probe()
        locks = backup.Database(config).query("""
            SELECT bool_and(EXISTS (
                SELECT 1 FROM pg_locks
                WHERE relation = c.oid AND mode = 'ShareLock' AND granted
                    AND database = (SELECT oid FROM pg_database WHERE datname=current_database())
            )) FROM pg_class c WHERE relnamespace='public'::regnamespace AND relkind IN ('r', 'p')
        """)
        harness.check(locks == "t", "Missing database write barrier during capture")
        return make_tar(*args, **kwargs)

    with patch.object(backup, "capture_tar", side_effect=observed_tar) as create:
        data = capture.run(config, site, plan["approval"])
        create.assert_called_once()
    harness.check(not data["dry_run"] and not data["read_only"] and not drill.status(site),
                  "Verified capture did not reopen the source")
    harness.check(all(not (source / "conf" / name).exists() for name in config["coordination"]["extraFiles"]),
                  "Extra files leaked into source configuration")
    harness.check(Path(data["archive"]).is_file() and not list((root / "scratch").iterdir()),
                  "Missing archive or residual plaintext scratch data")
    receipt = root / "state" / (data["sha256"] + ".json")
    record = json.loads(receipt.read_bytes())
    harness.check(not pending.exists() and receipt.stat().st_mode & 0o777 == 0o600
                  and all(record[field] == data[field] for field in ("source", "revision", "archive", "sha256")),
                  "Capture did not publish a matching private receipt")
    verify_trial(root, record)
    # A post-capture tag proves that the original writer actually accepts writes.
    site("/projects/private/repositories/app/artifacts/latest/tags", "POST", {"name": "later"})
    print("PASS automatic fencing, database writer locks, capture, scratch cleanup and resumed writes")

    # Damage one staged byte, leaving the original database and files intact.
    corrupted = False

    def corrupt_tar(*args, **kwargs):
        nonlocal corrupted
        archive, manifest = observed_tar(*args, **kwargs)
        with tarfile.open(archive, "r:") as tar:
            offset = tar.getmember(backup.DUMP).offset_data
        with archive.open("r+b") as staged:
            staged.seek(offset)
            byte = staged.read(1)[0]
            staged.seek(offset)
            staged.write(bytes([byte ^ 1]))
        corrupted = True
        return archive, manifest

    # A recurring capture can reuse the same policy approval after new pushes.
    before = set((root / "output").iterdir())
    with patch.object(backup, "capture_tar", side_effect=corrupt_tar) as create:
        try:
            capture.run(config, site, plan["approval"])
        except backup.Refused:
            create.assert_called_once()
            harness.check(corrupted, "Unexpected failure before damaging the staged archive")
        else:
            raise RuntimeError("Failed capture reported success")
    harness.check(drill.status(site) and set((root / "output").iterdir()) == before and pending.is_file()
                  and not list((root / "scratch").iterdir()),
                  "Failure exposed writes, published output, left scratch data or lost its pending record")
    site.probe()
    print("PASS damaged staging kept the source fenced and published no new archive")
    return record


def origin_trial(args, root, health):
    with harness.fixture() as (source, env, ca, key), drill.registry(
            source, args, env, ca, key, PORTAL_URL=health, JOBSERVICE_URL=health,
            REGISTRY_CONTROLLER_URL=health) as (origin, admin, public_key):
        site = drill.Region(drill.WEST, origin, harness.local_file(source / "admin", admin), ca)
        site("/projects", "POST", {"project_name": "private", "metadata": {"public": "false"}})
        manifest = drill.push(origin, admin, repo=drill.REPO, tag="latest", payload=os.urandom(65536))
        reader, outsider = drill.create_accounts(origin, admin)
        expected = drill.Original(admin, reader, outsider, public_key, manifest,
                                  drill.digest((source / "conf/app.conf").read_bytes()))
        deadline = time.monotonic() + 35
        while site("/health")["status"] != "healthy":
            harness.check(time.monotonic() < deadline, "Disposable source did not become healthy")
            time.sleep(0.4)
        with patch.dict(os.environ, env, clear=True):
            return capture_trial(root, source, ca, site), expected, drill.digest((source / "key").read_bytes())


def main():
    args = harness.arguments()
    with harness.fixture() as (root, env, ca, key), drill.auxiliary_health() as health:
        for name in ("keys", "scratch", "output", "state", "receipts"):
            (root / name).mkdir(mode=0o700)
        keys = root / "keys"
        try:
            harness.run("gpg", "--homedir", keys, "--batch", "--pinentry-mode", "loopback",
                        "--passphrase", "", "--quick-gen-key", "Trial <capture@example.invalid>",
                        "rsa2048", "encr", "1d", env=env)
            harness.run("gpg", "--homedir", keys, "--batch", "--output", root / "public.gpg",
                        "--export", env=env)
            data, expected, key_digest = origin_trial(args, root, health)
            # The source services and all their state have been destroyed.
            readiness_trial(args, root, data, expected)
            with drill.database(root, env, ca, key) as (port, password):
                target = drill.restore(root, data, port)
                harness.check(drill.digest((target / "configuration/app.conf").read_bytes()) ==
                              expected.config_digest, "Restored configuration mismatch")
                harness.check(drill.digest((target / "configuration/key").read_bytes()) == key_digest,
                              "Restored Core key mismatch")
                harness.run("psql", "-Xw", "-h", root, "-p", str(port), "-U", "drill", "-d", "postgres",
                            "-v", "ON_ERROR_STOP=1", "-c", "ALTER ROLE trial_owner NOCREATEDB", env=env)
                with drill.boot(args, target, ca, key, env, health, port, password) as origin:
                    drill.verify_access(origin, expected, ca, target)
                    site = drill.LocalSite(origin, target / "admin", ca)
                    tags = site("/projects/private/repositories/app/artifacts/latest/tags")
                    harness.check({tag["name"] for tag in tags} == {"latest"}, "Unexpected restored tags")
                    print("PASS post-capture writes excluded from restored image")
        finally:
            harness.run("gpgconf", "--homedir", keys, "--kill", "gpg-agent", env=env)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"Capture rehearsal stopped ({type(error).__name__}). Check local prerequisites.")
