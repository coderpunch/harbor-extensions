#!/usr/bin/env python3
"""Run backup guard tests and, when available, a real local PostgreSQL and GPG drill."""
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import backup


class Guards(unittest.TestCase):
    def test_readiness_requires_a_verified_private_pull_for_the_same_archive(self):
        base = dict(schema=backup.RESTORE, source="west.example.test", revision="7",
                    created=100, restored=200, sha256="a" * 64)
        proof = backup.readiness(base, graph_sha256="b" * 64, image="sha256:" + "c" * 64,
                                 core_sha256="d" * 64, blobs=2)
        backup.require_readiness(json.loads(json.dumps(proof)))
        for invalid in (base, dict(base, schema=backup.READY), dict(proof, binding=None),
                        dict(proof, sha256="e" * 64), dict(proof, source="other.example.test"),
                        dict(proof, revision="8"), dict(proof, created=99), dict(proof, restored=201)):
            with self.subTest(invalid=invalid), self.assertRaises(backup.Refused):
                backup.require_readiness(invalid)
        for change in (dict(privatePull=False), dict(anonymousDenied=False), dict(privatePull=1),
                       dict(anonymousDenied=1), dict(verifiedBlobs=1), dict(verifiedBlobs=True),
                       dict(repositoryGraph="e" * 64), dict(coreSHA256="f" * 64),
                       dict(image="sha256:" + "e" * 64), dict(extra=True)):
            with self.subTest(change=change), self.assertRaises(backup.Refused):
                backup.require_readiness(dict(proof, checks={**proof["checks"], **change}))
        for key in proof["checks"]:
            partial = proof["checks"].copy()
            del partial[key]
            with self.subTest(missing=key), self.assertRaises(backup.Refused):
                backup.require_readiness(dict(proof, checks=partial))

    def test_fence_must_be_closed(self):
        with patch("backup.preflight", return_value=False), patch("backup.confirm_fence") as probe:
            with self.assertRaises(backup.Refused):
                backup.fence(object())
            probe.assert_not_called()

    @contextmanager
    def capture_fixture(self, fences=(True, True)):
        """Exercise real snapshots, tar writing and publication with local doubles for services."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = {name: root / name for name in ("registry", "configuration", "output")}
            for path in paths.values():
                path.mkdir()
            paths["recipient"] = root / "public.gpg"
            blob = b"fixture"
            key = hashlib.sha256(blob).hexdigest()
            obj = paths["registry"] / "blobs" / "sha256" / key[:2] / key
            obj.mkdir(parents=True)
            (obj / "data").write_bytes(blob)
            (paths["configuration"] / "site").write_bytes(b"config")
            with patch.dict(os.environ, HARBOR_USER="fixture", HARBOR_PASSWORD_FILE="fixture"), \
                    patch("backup.Site"), patch("backup.Database") as db, \
                    patch("backup.preflight", side_effect=fences), patch("backup.confirm_fence"), \
                    patch("backup.execute") as encrypt:
                db.return_value.state.return_value = {"digests": ["sha256:" + key], "counts": "1|1|1|1"}
                db.return_value.dump.side_effect = lambda file: file.write_bytes(b"dump")

                def capture():
                    return backup.create(dict(source="registry.example.invalid", revision="7"), paths, root)

                yield capture, db.return_value, paths, encrypt

    def test_capture_rechecks_the_fence_before_publishing(self):
        with self.capture_fixture(fences=(True, False)) as (capture, _, paths, encrypt):
            with self.assertRaisesRegex(backup.Refused, "Fence"):
                capture()
            encrypt.assert_not_called()
            self.assertEqual(list(paths["output"].iterdir()), [])

    def test_capture_refuses_changes_during_dump(self):
        for mutation in ("configuration", "database"):
            with self.subTest(mutation=mutation), self.capture_fixture() as (capture, db, paths, encrypt):
                def dump(file):
                    file.write_bytes(b"dump")
                    if mutation == "configuration":
                        (paths["configuration"] / "site").write_text("changed during dump")
                    else:
                        db.state.return_value = dict(db.state.return_value, counts="2|1|1|1")

                db.dump.side_effect = dump
                with self.assertRaisesRegex(backup.Refused, "Source changed"):
                    capture()
                encrypt.assert_not_called()
                self.assertEqual(list(paths["output"].iterdir()), [])

    def test_failed_encryption_removes_partial_archive(self):
        def interrupted(command, stdout):
            stdout.write(b"partial")
            raise backup.Refused("Encryption interrupted")

        with self.capture_fixture() as (capture, _, paths, encrypt):
            encrypt.side_effect = interrupted
            with self.assertRaisesRegex(backup.Refused, "Encryption interrupted"):
                capture()
            self.assertEqual(list(paths["output"].iterdir()), [])

    def test_publish_never_overwrites_a_competing_archive(self):
        with self.capture_fixture() as (capture, _, paths, encrypt):
            encrypt.side_effect = lambda command, stdout: stdout.write(b"encrypted")
            # Simulate a competing writer between staging and the final atomic link.
            link = os.link

            def compete(staged, dest):
                dest.write_bytes(b"existing")
                link(staged, dest)

            with patch("backup.os.link", side_effect=compete) as publish, self.assertRaises(FileExistsError):
                capture()
            destination = publish.call_args.args[1]
            self.assertEqual(list(paths["output"].iterdir()), [destination])
            self.assertEqual(destination.read_bytes(), b"existing")

    def test_capture_shares_the_local_cutover_lock(self):
        with backup.transition_lock("promote"):
            with self.assertRaises(backup.Refused), backup.transition_lock("capture"):
                self.fail("local cutover lock was bypassed")

    def test_detect_missing_and_corrupt_blob(self):
        key = "a" * 64
        state = {"digests": ["sha256:" + key]}
        for files in ({}, {f"registry/blobs/sha256/aa/{key}/data": "b" * 64}):
            with self.assertRaises(backup.Refused):
                backup.check_blobs(files, state)

    def test_symlinks_are_never_backed_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {name: Path(tmp) / name for name in ("registry", "configuration")}
            for directory in paths.values():
                directory.mkdir()
                (directory / "ok").touch()
            (paths["registry"] / "link").symlink_to(paths["configuration"])
            with self.assertRaises(backup.Refused):
                backup.snapshot(paths)

    def test_unsafe_members_or_changed_manifest(self):
        for name, kind, reason in [
                ("/absolute", tarfile.REGTYPE, "Unsafe archive member"),
                ("configuration/../escape", tarfile.REGTYPE, "Unsafe archive member"),
                ("registry/link", tarfile.SYMTYPE, "Unsafe archive member"),
                ("registry/link", tarfile.LNKTYPE, "Unsafe archive member"),
                ("registry/fifo", tarfile.FIFOTYPE, "Unsafe archive member"),
                ("another", tarfile.REGTYPE, "Unexpected archive member"),
                ("registry/duplicate", tarfile.REGTYPE, "Unsafe archive member"),
                ("configuration/changed", tarfile.REGTYPE, "Incomplete backup or checksum mismatch")]:
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as tmp:
                if name.startswith("/"):
                    name = tmp + name
                payload = io.BytesIO()
                with tarfile.open(fileobj=payload, mode="w") as out:
                    for entry in ("registry/duplicate", backup.DUMP, name):
                        member = tarfile.TarInfo(entry)
                        member.type = kind if name == entry else tarfile.REGTYPE
                        out.addfile(member)
                    invalid = json.dumps({"schema": backup.SCHEMA, "files": {}}).encode()
                    member = tarfile.TarInfo("manifest.json")
                    member.size = len(invalid)
                    out.addfile(member, io.BytesIO(invalid))
                payload.seek(0)
                with tarfile.open(fileobj=payload) as tar, self.assertRaisesRegex(backup.Refused, reason):
                    backup.unpack(tar, Path(tmp))


def postgres_bin():
    if shutil.which("initdb"):
        return Path(shutil.which("initdb")).parent
    # Ubuntu places server programs outside PATH.
    return next((p.parent for p in sorted(Path("/usr/lib/postgresql").glob("*/bin/initdb"), reverse=True)), None)


class RecoveryDrill(unittest.TestCase):
    def test_disposable_cluster(self):
        binaries = postgres_bin()
        if os.getuid() == 0 or binaries is None or not shutil.which("gpg"):
            if os.environ.get("HARBOR_RECOVERY_DRILL") == "1":
                self.fail("Run unprivileged with local PostgreSQL server programs and GPG")
            self.skipTest("Real restore needs an unprivileged user, PostgreSQL and GPG")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "HARBOR_", "GPG"))}
            env.update(HOME=tmp, PATH=f"{binaries}:{os.environ['PATH']}", GNUPGHOME=tmp + "/keys",
                       PGHOST=tmp, PGUSER="drill", LC_ALL="C")
            previous = os.umask(0o077)
            try:
                with patch.dict(os.environ, env, clear=True):
                    self.trial(root)
            finally:
                os.umask(previous)

    def trial(self, root):
        def run(*command, stderr=None):
            return subprocess.run(command, check=True, cwd=root, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=stderr, text=True).stdout.strip()

        data = root / "pg"
        keys = root / "keys"
        keys.mkdir(mode=0o700)
        run("initdb", "-D", data, "--no-locale", "-U", "drill", "--auth-local=trust", "--auth-host=reject")
        run("pg_ctl", "-D", data, "-l", root / "postgres.log", "-o", f"-h '' -k {root}", "-w", "start")
        try:
            run("gpg", "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "",
                "--quick-gen-key", "Disposable <restore@example.invalid>", "rsa2048", "encr", "1d")
            run("gpg", "--batch", "--output", root / "public.gpg", "--export")
            run("createdb", "origin")
            blob = b"isolated registry object"
            key = hashlib.sha256(blob).hexdigest()
            run("psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "origin", "-c", f"""
                CREATE ROLE trial_owner NOSUPERUSER CREATEDB LOGIN;
                GRANT pg_read_all_data TO trial_owner;
                CREATE TABLE project(id int);
                CREATE TABLE repository(id int);
                CREATE TABLE blob(id int);
                CREATE TABLE artifact(digest text);
                CREATE TABLE artifact_blob(digest_blob text);
                INSERT INTO project VALUES (42);
                INSERT INTO artifact VALUES ('sha256:{key}');
                INSERT INTO artifact_blob VALUES ('sha256:{key}');
            """)
            service = root / "service"
            service.write_text(f"[drill]\nhost={root}\nuser=trial_owner\n")
            registry, config = root / "registry", root / "config"
            obj = Path("blobs/sha256") / key[:2] / key / "data"
            (registry / obj).parent.mkdir(parents=True)
            (registry / obj).write_bytes(blob)
            config.mkdir()
            (config / "site").write_text("fixture")
            for folder in ("scratch", "output"):
                (root / folder).mkdir()
            source = dict(source="registry.example.invalid", revision="7", scratch=str(root / "scratch"),
                          postgres=dict(service="drill", database="origin", serviceFile=str(service)),
                          recipient=str(root / "public.gpg"), output=str(root / "output"),
                          registry=str(registry), configuration=str(config))
            settings = root / "config.json"
            settings.write_text(json.dumps(source))
            with patch.dict(os.environ, HARBOR_USER="fixture", HARBOR_PASSWORD_FILE=str(config / "site")), \
                    patch("backup.fence") as fence, patch("sys.stdout", new_callable=io.StringIO) as output, \
                    patch.object(sys, "argv", ["backup.py", "create", "--config", str(settings)]):
                backup.main()
                self.assertEqual(fence.call_count, 2)
                created = json.loads(output.getvalue())
            self.assertEqual(Path(created["archive"]).stat().st_mode & 0o777, 0o600)
            encrypted = Path(created["archive"]).read_bytes()
            self.assertNotIn(blob, encrypted)
            self.assertEqual(hashlib.sha256(encrypted).hexdigest(), created["sha256"])
            self.assertEqual(len(list((root / "output").iterdir())), 1)
            self.assertEqual(list((root / "scratch").iterdir()), [])
            target, receipt = root / "restored", root / "receipt.json"
            restore = dict(source=source["source"], revision="7", scratch=source["scratch"], keyring=str(keys),
                           postgres=dict(source["postgres"], database="recovered"), target=str(target))

            def recover(action, digest=created["sha256"]):
                settings.write_text(json.dumps(restore))
                return run(sys.executable, "-B", str(Path(backup.__file__).resolve()), action, "--config", settings,
                           "--archive", created["archive"], "--sha256", digest,
                           *(["--receipt", receipt] if action == "restore" else []), stderr=subprocess.PIPE)

            with self.assertRaises(subprocess.CalledProcessError):
                recover("restore", "0" * 64)
            restore["revision"] = "8"
            with self.assertRaises(subprocess.CalledProcessError):
                recover("restore")
            restore["revision"] = "7"
            self.assertTrue(json.loads(recover("verify"))["verified"])
            self.assertFalse(target.exists())
            self.assertFalse(receipt.exists())
            target.mkdir()
            with self.assertRaises(subprocess.CalledProcessError):
                recover("restore")
            target.rmdir()
            restored = json.loads(recover("restore"))
            self.assertEqual(json.loads(receipt.read_text()), restored)
            self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
            self.assertEqual(restored, dict(schema="coderpunch.harbor/restore-v1", source=source["source"],
                                             revision="7", sha256=created["sha256"], created=created["created"],
                                             restored=restored["restored"]))
            self.assertEqual((target / "registry" / obj).read_bytes(), blob)
            self.assertFalse((target / "registry/repositories").exists())
            with self.assertRaisesRegex(backup.Refused, "private pull"):
                backup.require_readiness(restored)
            self.assertEqual((target / "configuration/site").read_text(), "fixture")
            restore["target"] = str(root / "another")
            receipt = root / "another.json"
            with self.assertRaises(subprocess.CalledProcessError):
                recover("restore")
            self.assertFalse(receipt.exists())
            self.assertEqual(list((root / "another").iterdir()), [])
            self.assertEqual(run("psql", "-XAt", "-d", "recovered", "-c", "SELECT id FROM project"), "42")
            self.check_failed_restores(root, restore, created, obj)
        finally:
            run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")
            run("gpgconf", "--homedir", keys, "--kill", "gpg-agent")

    def check_failed_restores(self, root, restore, created, obj):
        """Never signal readiness for a partial, altered or competing recovery."""
        def recover(name):
            target = root / name
            config = dict(restore, target=str(target), postgres=dict(restore["postgres"], database=name))
            with tempfile.TemporaryDirectory(dir=config["scratch"]) as tmp:
                backup.recover(config, backup.validate(config, False), Path(tmp), created["archive"],
                               created["sha256"], target.with_suffix(".json"))

        # Each attempt uses the real encrypted archive and a fresh PostgreSQL database.
        with patch.object(backup.Database, "state", return_value={"digests": []}), \
                self.assertRaisesRegex(backup.Refused, "Restored database mismatch"):
            recover("mismatch")
        self.assertFalse((root / "mismatch.json").exists())
        self.assertEqual(list((root / "mismatch").iterdir()), [])

        copy = shutil.copyfileobj

        def corrupt(src, dst, length):
            copy(src, dst, length)
            if Path(dst.name).name == "data":
                dst.write(b"extra")

        with patch("backup.shutil.copyfileobj", side_effect=corrupt), \
                self.assertRaisesRegex(backup.Refused, "Restored file mismatch"):
            recover("altered")
        self.assertTrue((root / "altered" / "registry" / obj).read_bytes().endswith(b"extra"))
        self.assertFalse((root / "altered.json").exists())

        # A conflicting receipt arrives after validation but before publication.
        receipt = root / "competing.json"

        def compete(src, dst, length):
            copy(src, dst, length)
            if Path(dst.name).name == "data":
                receipt.write_bytes(b"other restore")

        with patch("backup.shutil.copyfileobj", side_effect=compete), self.assertRaises(FileExistsError):
            recover("competing")
        self.assertEqual(receipt.read_bytes(), b"other restore")
        self.assertFalse(list(root.glob(".receipt-*")))
        self.assertEqual(list((root / "scratch").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
