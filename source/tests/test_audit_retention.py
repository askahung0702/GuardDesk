"""Offline retention regressions with synthetic data, fake NAS and fake Graph."""
import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from guarddesk import audit_archive, audit_retention as retention, event_storage, mail_reports
from guarddesk.audit_reports import AuditError, TAIPEI
from guarddesk.store import Store

NAS = r'\\nas\NAS\GuardDesk'
NOW = dt.datetime(2026, 11, 30, 12, tzinfo=TAIPEI).timestamp()
DAY = 86400


class RetentionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Store(self.root / 'center' / 'control.sqlite3')
        self.nas = self.root / 'fake-nas'
        self.nas.mkdir()
        self.worker = object.__new__(audit_archive.ArchiveWorker)
        self.worker.store = self.store
        self.worker.stop = threading.Event()
        self.enterContext(patch.dict(os.environ, {retention.NAS_ROOT_ENV: NAS}))
        self.enterContext(patch.object(retention, 'nas_directory', return_value=self.nas))

    def event(self, identifier, received, occurred=None):
        with patch('time.time', return_value=received), self.store.connect() as db:
            Store.event(db, 'fixture', 'file.moved', 'info', {'path': r'D:\archive-me'}, identifier, occurred)

    def enqueue(self):
        with self.store.connect() as db:
            return retention.create(db, 'mis', {'destination': NAS, 'keep_days': 30, 'confirm': True}, NOW)

    def job(self):
        with self.store.connect(flush_events=False) as db:
            return dict(db.execute('SELECT * FROM audit_retention_jobs').fetchone())

    def live_events(self):
        with self.store.connect() as db:
            return [r[0] for r in db.execute("SELECT event_id FROM events WHERE device_id='fixture' ORDER BY id")]

    def drain(self):
        for _ in range(10):
            if not retention.process(self.worker):
                return
        self.fail('retention job did not finish')

    def test_archives_legacy_and_daily_reclaims_day_and_preserves_cutoff(self):
        self.event('legacy-older', NOW - 45 * DAY)
        with self.store.connect() as db:
            event_storage.enable(db, self.store.path, snapshot_backup=False)
        self.event('daily-older', NOW - 40 * DAY)
        self.event('daily-cutoff', NOW - 30 * DAY)
        self.event('late-arrival', NOW - DAY, NOW - 100 * DAY)
        old_day = event_storage.day_file(self.store.path, '20261021')
        self.assertTrue(old_day.is_file())
        queued = self.enqueue()
        self.assertEqual(queued['cutoff'], '2026-10-31')
        self.drain()
        j = self.job()
        self.assertEqual((j['state'], j['archived'], j['removed']), ('completed', 2, 2), j)
        self.assertGreater(j['released'], 0)
        self.assertFalse(old_day.exists())
        self.assertEqual(self.live_events(), ['daily-cutoff', 'late-arrival'])
        self.assertEqual(len(list(self.nas.glob('GuardDesk-*/manifest.json'))), 2)
        self.assertTrue(self.store.verify()['valid'])
        self.event('daily-older', NOW)
        self.assertEqual(self.live_events(), ['daily-cutoff', 'late-arrival'])

    def test_published_backup_corruption_preserves_local_data(self):
        self.event('old', NOW - 45 * DAY)
        self.enqueue()
        write = self.worker.write_directory

        def corrupt(*args, **kwargs):
            result = write(*args, **kwargs)
            manifest = args[1] / 'manifest.json'
            data = json.loads(manifest.read_bytes())
            data['snapshot_head'] = 'wrong-head'
            manifest.write_text(json.dumps(data), encoding='utf-8')
            return result

        with patch.object(self.worker, 'write_directory', side_effect=corrupt):
            self.drain()
        j = self.job()
        self.assertEqual((j['state'], j['removed']), ('failed', 0))
        self.assertIn('備份清單', j['error'])
        self.assertEqual(self.live_events(), ['old'])

    def test_windows_id_replay_across_legacy_daily_and_archive_keeps_other_devices(self):
        from guarddesk.windows_events import record_ids
        kind = 'application.blocked'
        details = dict(source='windows_applocker',windows_event_id=8004,record_id=581,path='blocked.exe')
        stamp = NOW-45*DAY
        legacy, scoped = record_ids('fixture',kind,details,stamp)
        def send(device,eid):
            with patch('time.time',return_value=stamp),self.store.connect() as db:
                Store.event(db,device,kind,'warning',details,eid,stamp)
        # Seed a real old-format audit record (the old binary predates scoped IDs).
        with patch('guarddesk.windows_events.record_ids',return_value=None):
            send('fixture',legacy)
        send('fixture',scoped)
        with self.store.connect() as db:event_storage.enable(db,self.store.path,snapshot_backup=False)
        send('fixture',scoped)
        send('another-device',legacy)
        send('another-device',record_ids('another-device',kind,details,stamp)[1])
        with self.store.connect() as db:self.assertEqual(db.execute('SELECT count(*) FROM events').fetchone()[0],2)
        self.enqueue()
        self.drain()
        send('fixture',legacy)
        send('fixture',scoped)
        send('another-device',legacy)
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM events WHERE kind='application.blocked'").fetchone()[0],0)
            self.assertEqual(db.execute('SELECT count(*) FROM event_archive_links').fetchone()[0],2)
        self.assertTrue(self.store.verify()['valid'])

    def test_restart_revalidates_receipt_and_continues_without_duplicate_deletion(self):
        self.event('old1', NOW - 45 * DAY)
        self.event('old2', NOW - 45 * DAY)
        self.enqueue()
        remove = retention.remove_batch

        def stop_after_one(*args):
            result = remove(*args)
            self.worker.stop.set()
            return result

        with patch.object(retention.endpoint_purge, 'BATCH', 1), patch.object(retention, 'remove_batch', side_effect=stop_after_one):
            self.assertTrue(retention.process(self.worker))
        j = self.job()
        self.assertEqual((j['state'], j['archived'], j['removed']), ('running', 2, 1))
        manifest = self.nas / j['folder'] / 'manifest.json'
        saved = manifest.read_bytes()
        manifest.write_bytes(b'{}')
        self.worker.stop.clear()
        self.drain()
        self.assertEqual(self.live_events(), ['old2'])
        self.assertEqual(self.job()['state'], 'failed')
        manifest.write_bytes(saved)
        with self.store.connect() as db:
            retention.retry(db, 'mis', {'id': j['id']})
        self.drain()
        self.assertEqual(self.job()['removed'], 2)
        self.assertEqual(len(list(self.nas.iterdir())), 1)
        self.assertTrue(self.store.verify()['valid'])

    def test_unc_boundary_and_conflicting_export(self):
        for invalid in (r'D:\mine', r'\\?\UNC\nas\NAS', r'\\nas\NAS\Other', NAS + r'\..\Other',
                        NAS + r'\NUL.txt', NAS + r'\file:stream', r'\\other\NAS\GuardDesk'):
            with self.subTest(invalid=invalid), self.assertRaises(AuditError):
                retention.destination(invalid)
        self.assertEqual(retention.destination(NAS.lower() + r'\歷史日誌'), NAS.lower() + r'\歷史日誌')
        self.enqueue()
        with self.store.connect() as db, self.assertRaises(AuditError):
            audit_archive.create_job(db, 'mis', {'start': '2026-11-26', 'end': '2026-11-26'})

    def test_nas_loss_after_catalog_commit_keeps_day_file(self):
        with self.store.connect() as db:
            event_storage.enable(db, self.store.path, snapshot_backup=False)
        self.event('old', NOW - 40 * DAY)
        path = event_storage.day_file(self.store.path, '20261021')
        self.enqueue()
        remove = retention.remove_batch

        def lose_nas(store, job):
            result = remove(store, job)
            if result:
                (self.nas / job['folder'] / 'manifest.json').unlink()
            return result

        with patch.object(retention, 'remove_batch', side_effect=lose_nas):
            self.drain()
        self.assertTrue(path.is_file())
        self.assertEqual((self.job()['state'], self.job()['released']), ('failed', 0))
        self.assertTrue(self.store.verify()['valid'])

    def test_original_export_still_creates_zip_without_removing_events(self):
        self.event('old', NOW - 40 * DAY)
        self.worker.root = self.root / 'LocalArchives'
        with self.store.connect() as db:
            jid = audit_archive.create_job(db, 'mis', {'start': '2026-10-21', 'end': '2026-10-21'})['id']
            job = dict(db.execute('SELECT * FROM audit_exports WHERE id=?', (jid,)).fetchone())
        result = self.worker.export(job)
        self.assertEqual(result['rows'], 1)
        self.assertEqual(audit_archive.sha_file(self.worker.root / jid / 'archive.zip'), result['zip_sha256'])
        self.assertEqual(self.live_events(), ['old'])

    def storage_mail(self):
        with self.store.connect() as db:
            mail_reports.save(db, {'body': {**mail_reports.DEFAULT, 'sender': 'server@example.test',
                'tenant_id': '12345678-1234-1234-1234-123456789012',
                'client_id': '12345678-1234-1234-1234-123456789012',
                'recipients': ['daily@example.test']}, 'revision': 0}, 'mis')
            retention.save_alert(db, 'mis', {'recipient': 'storage-admin@example.test'})
        self.enterContext(patch.dict(os.environ, {mail_reports.SECRET_ENV: 'fixture-secret'}))
        worker = mail_reports.MailWorker(self.store, start=False)
        self.addCleanup(worker.close)
        return worker

    def test_low_disk_alert_sent_once_per_taipei_day_to_configured_contact_only(self):
        worker = self.storage_mail()
        midnight = dt.datetime(2026, 12, 1, tzinfo=TAIPEI).timestamp()
        with patch.object(retention, 'sample_volume') as free, \
                patch.object(mail_reports, 'token', return_value='fixture-token'), \
                patch.object(mail_reports, 'send_message') as send:
            free.return_value = retention.THRESHOLD
            self.assertFalse(worker.process(midnight - 150))
            free.return_value -= 1
            self.assertTrue(worker.process(midnight - 120))
            self.assertFalse(worker.process(midnight - 90))
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args.args[2]['toRecipients'], [{'emailAddress': {'address': 'storage-admin@example.test'}}])

            free.return_value = retention.THRESHOLD
            self.assertFalse(worker.process(midnight - 60))
            worker.close()
            restarted = mail_reports.MailWorker(Store(self.store.path), start=False)
            self.addCleanup(restarted.close)
            free.return_value -= 1
            self.assertFalse(restarted.process(midnight - 30))
            self.assertEqual(send.call_count, 1)
            self.assertTrue(restarted.process(midnight))
            self.assertFalse(restarted.process(midnight + 30))
            self.assertEqual(send.call_count, 2)

    def test_alert_ready_after_midnight_only_sends_the_new_days_notice(self):
        worker = self.storage_mail()
        midnight = dt.datetime(2026, 12, 1, tzinfo=TAIPEI).timestamp()
        current = midnight - 1

        def token_at_midnight(*args):
            nonlocal current
            current = midnight
            return 'fixture-token'

        with patch('time.time', side_effect=lambda: current), \
                patch.object(retention, 'sample_volume', return_value=retention.THRESHOLD - 1), \
                patch.object(mail_reports, 'token', side_effect=token_at_midnight), \
                patch.object(mail_reports, 'send_message') as send:
            self.assertTrue(worker.process())
            send.assert_not_called()
            self.assertTrue(worker.process())
            send.assert_called_once()
        with self.store.connect() as db:
            self.assertEqual([tuple(r) for r in db.execute(
                "SELECT day,state FROM mail_report_jobs WHERE kind='storage' ORDER BY day")],
                [('2026-11-30', 'cancelled'), ('2026-12-01', 'accepted')])
