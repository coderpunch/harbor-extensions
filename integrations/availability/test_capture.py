"""Write-coordination and publication checks with isolated local storage."""
from contextlib import contextmanager
import hashlib
import json
import time
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import backup
import capture
import switchover
import verify_capture
import verify_capture_access


class Origin:
    host = 'origin.example.test'
    frozen = False

    def __init__(self):
        self.changes = []
        self.serial = 1

    def rows(self, path):
        return []

    def probe(self):
        if not self.frozen:
            raise AssertionError("Missing fence")

    def __call__(self, endpoint, method='GET', body=None):
        if method == 'PUT':
            self.frozen = body['read_only']
            self.serial += 1
            self.changes.append(self.frozen)
            return
        return {
            '/users/current': {'sysadmin_flag': True},
            '/systeminfo': {'external_url': 'https://' + self.host},
            '/health': {'status': 'healthy'},
            '/configurations': {'read_only': {'value': self.frozen, 'editable': True}},
        }[endpoint]


class Capture(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = base = Path(work.name)
        self.origin = Origin()
        for name in ('output', 'state', 'scratch', 'configuration', 'registry'):
            (base / name).mkdir(mode=0o700)
        for name in ('configuration/settings', 'key', 'service', 'recipient'):
            (base / name).write_text(name)
        self.config = {
            'source': self.origin.host, 'revision': '42', 'configuration': str(base / 'configuration'),
            'registry': str(base / 'registry'), 'scratch': str(base / 'scratch'),
            'output': str(base / 'output'), 'recipient': str(base / 'recipient'),
            'postgres': dict(database='test', service='trial', serviceFile=str(base / 'service')),
            'coordination': dict(state=str(base / 'state'), quietSeconds=6, resumeWrites=True,
                                 extraFiles={'key': str(base / 'key')})
        }
        layer = hashlib.sha256(b'{}').hexdigest()
        self.layer = base / 'registry/blobs/sha256' / layer[:2] / layer / 'data'
        self.layer_link = base / 'registry/repositories/alpine/hello/_layers/sha256' / layer / 'link'
        manifest = json.dumps(dict(schemaVersion=2, config=dict(size=2, digest='sha256:' + layer), layers=[]))
        key = hashlib.sha256(manifest.encode()).hexdigest()
        self.blob = base / 'registry/blobs/sha256' / key[:2] / key / 'data'
        self.link = base / 'registry/repositories/alpine/hello/_manifests/revisions/sha256' / key / 'link'
        self.digest = 'sha256:' + key
        for path, value in ((self.blob, manifest), (self.link, self.digest), (self.layer, '{}'),
                            (self.layer_link, 'sha256:' + layer)):
            path.parent.mkdir(parents=True)
            path.write_text(value)
        self.query_idle = 't'
        self.do_capture = lambda: None
        self.locked = False
        self.saved = {}

        def query(sql):
            return {
                capture.READ_ONLY: ('true:' if self.origin.frozen else 'false:') + str(self.origin.serial),
                capture.IDLE: self.query_idle,
                capture.INVENTORY: json.dumps(['alpine/hello', self.digest, 'latest'])
            }[sql]

        @contextmanager
        def barrier(db):
            self.assertTrue(self.origin.frozen)
            self.locked = True
            try:
                yield
            finally:
                self.locked = False

        def dump(path):
            self.assertTrue(self.locked)
            self.do_capture()
            path.write_bytes(b'fake dump')

        def encrypted(command, stdout):
            self.assertFalse(self.locked)
            with backup.tarfile.open(command[-1], 'r:') as tar:
                self.saved.update({item.name: tar.extractfile(item).read() for item in tar})
            stdout.write(b'encrypted')

        def install(name, **kwargs):
            context = patch(name, **kwargs)
            self.addCleanup(context.stop)
            return context.start()

        database = install('backup.Database').return_value
        database.state.return_value = {'counts': '1|1|1|1', 'digests': [self.digest]}
        database.query.side_effect = query
        database.dump.side_effect = dump
        install('capture.time.sleep')
        install('capture.barrier', side_effect=barrier)
        install('backup.execute', side_effect=encrypted)

    def plan(self):
        return capture.run(self.config, self.origin)['approval']

    def apply(self):
        return capture.run(self.config, self.origin, self.plan())

    def failed_closed(self):
        with self.assertRaisesRegex(backup.Refused, 'Origin fenced'):
            self.apply()
        self.assertTrue(self.origin.frozen)
        self.assertNotIn(False, self.origin.changes)
        self.assertFalse(list((self.root / 'output').iterdir()))
        self.assertFalse(list((self.root / 'scratch').iterdir()))
        self.assertEqual(len(list((self.root / 'state').glob('*.pending.json'))), 1)
        self.origin.frozen = False
        with self.assertRaisesRegex(backup.Refused, 'previous incomplete'):
            self.plan()

    def test_reusable_approval_and_immutable_capture(self):
        approval = self.plan()
        self.assertFalse(self.origin.changes)
        result = capture.run(self.config, self.origin, approval)
        self.assertEqual(self.origin.changes, [True, False])
        self.assertFalse(result['read_only'])
        self.assertEqual(self.saved['configuration/settings'], b'configuration/settings')
        self.assertEqual(self.saved['configuration/key'], b'key')
        self.assertFalse((self.root / 'configuration/key').exists())
        receipt = self.root / 'state' / (result['sha256'] + '.json')
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(receipt.read_text())['archive'], result['archive'])
        self.assertEqual(Path(result['archive']).read_bytes(), b'encrypted')
        self.assertEqual(self.plan(), approval)

    def test_writer_can_remain_closed(self):
        self.config['coordination']['resumeWrites'] = False
        self.assertTrue(self.apply()['read_only'])
        self.assertEqual(self.origin.changes, [True])
        with self.assertRaises(backup.Refused):
            self.plan()
        self.assertEqual(self.origin.changes, [True])

    def test_approval_pins_secret_config_recipient_and_service(self):
        approval = self.plan()
        for key in ('key', 'configuration/settings', 'recipient', 'service'):
            with self.subTest(path=key):
                (self.root / key).write_text('changed')
                with self.assertRaisesRegex(backup.Refused, 'settings changed'):
                    capture.run(self.config, self.origin, approval)
                (self.root / key).write_text(key)
        self.config['coordination']['resumeWrites'] = False
        with self.assertRaisesRegex(backup.Refused, 'settings changed'):
            capture.run(self.config, self.origin, approval)
        self.assertFalse(self.origin.changes)

    def test_missing_link_and_digest_errors(self):
        self.link.write_text('sha256:' + '0' * 64)
        self.failed_closed()

    def test_missing_repository_link_rejected_despite_intact_blob(self):
        self.layer_link.unlink()
        self.assertTrue(self.layer.is_file())
        self.failed_closed()

    def test_recovery_rechecks_links_after_successful_file_restore(self):
        self.layer_link.unlink()
        self.assertTrue(self.layer.is_file())
        self.origin.frozen = True
        policy = dict(self.config, keyring=str(self.root))
        restored = dict(created=10, revision=policy['revision'], source=policy['source'],
                        schema=backup.RESTORE, restored=20, sha256='a' * 64)
        with patch('backup.validate', return_value={'target': self.root}), \
                patch('backup.recover', return_value=restored), self.assertRaises(FileNotFoundError) as missing:
            verify_capture.restore(policy, restored, self.root / 'archive.gpg', self.root, {})
        self.assertEqual(Path(missing.exception.filename), self.layer_link)

    def test_corrupt_blob_prevents_publication(self):
        self.layer.write_text('[]')
        self.failed_closed()

    def test_replacement_of_fence(self):
        self.do_capture = lambda: setattr(self.origin, 'serial', self.origin.serial + 1)
        self.failed_closed()

    def test_configuration_changed_during_capture(self):
        self.do_capture = lambda: (self.root / 'key').write_text('other')
        self.failed_closed()

    def test_registry_write_during_capture(self):
        self.do_capture = lambda: (self.root / 'registry/file').write_text('other')
        self.failed_closed()

    def test_failed_publication_or_disk(self):
        self.do_capture = lambda: self.blob.unlink()
        self.failed_closed()

    def test_ambiguous_resume_refences_and_leaves_marker(self):
        real = switchover.set_mode

        def mode(site, frozen):
            real(site, frozen)
            if not frozen:
                raise TimeoutError

        with patch('capture.set_mode', side_effect=mode), self.assertRaises(backup.Refused):
            self.apply()
        self.assertEqual(self.origin.changes, [True, False, True])
        self.assertTrue(self.origin.frozen)
        self.assertTrue(list((self.root / 'state').glob('*.pending.json')))

    def test_unconfirmed_fence_requires_external_isolation(self):
        with patch('capture.set_mode', side_effect=TimeoutError), self.assertRaisesRegex(
                backup.Refused, 'Isolate writes immediately'):
            self.apply()
        self.assertFalse(list((self.root / 'output').iterdir()))
        self.assertTrue(list((self.root / 'state').glob('*.pending.json')))

    def test_pending_jobs_and_uploads_refused_before_closing(self):
        self.query_idle = 'f'
        with self.assertRaises(backup.Refused):
            self.plan()
        self.query_idle = 't'
        upload = self.root / 'registry/repositories/hello/_uploads/pending/data'
        upload.parent.mkdir(parents=True)
        upload.touch()
        with self.assertRaisesRegex(backup.Refused, 'uploads'):
            self.plan()
        self.assertFalse(self.origin.changes)

    def test_dangerous_inputs(self):
        for name in ('../foo', 'settings', 'sub/file', '.'):
            self.config['coordination']['extraFiles'] = {name: str(self.root / 'key')}
            with self.assertRaises(backup.Refused):
                self.plan()
        self.config['coordination']['extraFiles'] = {}
        self.config['coordination']['quietSeconds'] = 1
        with self.assertRaises(backup.Refused):
            self.plan()
        self.config['coordination']['quietSeconds'] = 6
        (self.root / 'output').chmod(0o755)
        with self.assertRaises(backup.Refused):
            self.plan()
        self.assertFalse(self.origin.changes)

    def test_stale_object_export_refuses_final_publication(self):
        # Final object revalidation can fail after an encrypted file is staged.
        @contextmanager
        def stage(*args):
            yield self.root / 'registry'
            raise backup.Refused('source changed')

        with patch('capture.stage_registry', side_effect=stage):
            self.failed_closed()
        self.assertTrue(self.saved)

    def test_competing_transition(self):
        approval = self.plan()
        with backup.transition_lock(True), self.assertRaisesRegex(backup.Refused, 'Another'):
            capture.run(self.config, self.origin, approval)
        self.assertFalse(self.origin.changes)


class Verify(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = dict(source='origin.example.test', revision='42', maxAgeHours=24)
        for name in ('scratch', 'keyring', 'records', 'archives', 'receipts'):
            folder = self.root / name
            folder.mkdir(mode=0o700)
            self.config[name] = str(folder)
        self.now = int(time.time()) - 10
        self.item, self.archive = self.make('a', self.now, '42')

    def make(self, char, created, revision):
        archive = self.root / 'archives' / f'origin.example.test-{created}-{char * 12}.tar.gpg'
        archive.touch()
        item = dict(source=self.config['source'], created=created, revision=revision,
                    sha256=char * 64, archive='/remote/' + archive.name)
        capture.record(self.root / 'records' / (item['sha256'] + '.json'), item)
        return item, archive

    def test_preview_never_decrypts(self):
        with patch('verify_capture.disposable') as db, patch('backup.recover') as decrypt:
            result = verify_capture.run(self.config)
            self.assertTrue(result['dry_run'])
            self.assertEqual(result['sha256'], self.item['sha256'])
            db.assert_not_called()
            decrypt.assert_not_called()

    def probe(self):
        core = self.root / 'core'
        core.write_bytes(b'local executable')
        core.chmod(0o700)
        reader = self.root / 'reader'
        reader.write_bytes(b'test-reader')
        reader.chmod(0o400)
        return dict(core=str(core), coreSHA256=capture.file_digest(core), migrations=str(self.root),
                    repository='private/app', tag='known', digest='sha256:' + '6' * 64,
                    user='robot$reader', passwordFile=str(reader))

    def test_probe_is_local_and_pinned(self):
        probe = self.probe()
        with patch('verify_capture_access.prove') as inspect:
            self.assertEqual(verify_capture.run(self.config, False, probe)['schema'], backup.READY)
            for change in (dict(coreSHA256='a' * 64), dict(repository='../private'),
                           dict(tag='?'), dict(digest='latest'), dict(origin='https://other.test'),
                           dict(passwordFile='password'), dict(user='')):
                with self.subTest(change=change), self.assertRaises(backup.Refused):
                    verify_capture.run(self.config, True, dict(probe, **change))
            Path(probe['passwordFile']).chmod(0o644)
            with self.assertRaisesRegex(backup.Refused, 'private reader'):
                verify_capture.run(self.config, True, probe)
            inspect.assert_not_called()

    def test_only_private_hosted_tag_is_eligible(self):
        probe = verify_capture_access.settings(self.probe())
        selected = json.dumps([probe.repository, probe.digest, probe.tag])
        for names, inventory in [('', selected), ('private', selected.replace('known', 'different'))]:
            with self.subTest(names=names), patch('backup.Database') as db:
                db.query.return_value = names
                with self.assertRaisesRegex(backup.Refused, 'private hosted project'):
                    verify_capture_access.verify_image(probe, self.root, db, inventory)

    def test_failed_or_partial_probe_never_publishes(self):
        probe = self.probe()
        base = {k: v for k, v in self.item.items() if k != 'archive'}
        other = backup.readiness(dict(base, schema=backup.RESTORE, restored=self.now + 1, sha256='b' * 64),
                                 graph_sha256='c' * 64, image=probe['digest'],
                                 core_sha256=probe['coreSHA256'], blobs=2)
        for result in (backup.Refused('pull failed'), dict(schema=backup.RESTORE), other):
            with self.subTest(result=result), patch('verify_capture_access.prove', side_effect=[result]):
                with self.assertRaises(backup.Refused):
                    verify_capture.run(self.config, True, probe)
                self.assertEqual(list((self.root / 'receipts').iterdir()), [])
                self.assertEqual(list((self.root / 'scratch').iterdir()), [])

    def test_cli_refuses_access_probe_on_connected_host(self):
        probe = self.root / 'probe.json'
        probe.write_text(json.dumps(self.probe()))
        command = ['verify_capture.py', '--config', 'unread', '--probe', str(probe), '--apply']
        with patch('sys.argv', command), patch('verify_capture.os.umask'), \
                patch('socket.if_nameindex', return_value=[(1, 'lo'), (2, 'eth0')]), \
                patch('verify_capture.run') as run, self.assertRaisesRegex(SystemExit, 'only loopback'):
            verify_capture.main()
        run.assert_not_called()

    def test_untrusted_file_or_missing_new_archive(self):
        new, archive = self.make('b', self.now + 1, '42')
        self.assertEqual(verify_capture.run(self.config)['sha256'], new['sha256'])
        archive.unlink()
        with self.assertRaisesRegex(backup.Refused, 'Missing or unexpected'):
            verify_capture.run(self.config)
        archive.symlink_to(self.archive)
        with self.assertRaisesRegex(backup.Refused, 'Missing or unexpected'):
            verify_capture.run(self.config)

    def test_stale_or_future(self):
        with patch('verify_capture.time.time', return_value=self.now + 86401):
            with self.assertRaisesRegex(backup.Refused, 'fresh latest'):
                verify_capture.run(self.config)
        with patch('verify_capture.time.time', return_value=self.now - 1):
            with self.assertRaisesRegex(backup.Refused, 'Invalid trusted'):
                verify_capture.run(self.config)

    def test_no_fallback_to_older_revision(self):
        self.make('b', self.now + 1, '43')
        with self.assertRaisesRegex(backup.Refused, 'fresh latest'):
            verify_capture.run(self.config)

    def test_ambiguous_latest_and_incomplete(self):
        self.make('b', self.now, '42')
        with self.assertRaisesRegex(backup.Refused, 'fresh latest'):
            verify_capture.run(self.config)
        (self.root / 'records/unfinished.pending.json').touch()
        with self.assertRaisesRegex(backup.Refused, 'pending'):
            verify_capture.run(self.config)

    def test_refuse_shared_trust_directories(self):
        with self.assertRaisesRegex(backup.Refused, 'separate'):
            verify_capture.run(dict(self.config, records=self.config['archives']))

    def test_failed_db_never_writes_receipt(self):
        with patch('verify_capture.disposable', side_effect=backup.Refused('failed')), self.assertRaises(
                backup.Refused):
            verify_capture.run(self.config, True)
        self.assertEqual(list((self.root / 'receipts').iterdir()), [])
        self.assertEqual(list((self.root / 'scratch').iterdir()), [])


if __name__ == '__main__':
    unittest.main()
