"""Synthetic current-state and dispatch fixtures only. No service, trust or network changes."""
import ctypes
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_update_dispatch as fixtures
from guarddesk import (fleet, installation_health as local, installer_trust, native_installer, native_usb,
                       update_dispatch, update_health as health, update_progress, updater_maintenance, updates)
from guarddesk.management import ControlPlane, ManagementError

OK = dict.fromkeys(local.FIELDS, 'ok')
TARGET = '0.4.145'


class LocalEvidenceTest(unittest.TestCase):
    def test_machine_publisher_must_be_confirmed_before_install(self):
        with patch.object(installer_trust,'publisher_pin',return_value='aa'*32), \
             patch.object(local,'machine_root',side_effect=['missing','unknown',OSError('private'),'ok']):
            for expected in ('缺少公司簽署憑證','讀取未確認','無法核對'):
                with self.assertRaisesRegex(PermissionError,expected) as failure:
                    local.require_machine_publisher()
                self.assertNotIn('private',str(failure.exception))
            local.require_machine_publisher()

    def test_native_and_broker_preflight_use_the_actual_worker_and_all_trust_fields(self):
        from guarddesk import update_native, updater_refresh
        from guarddesk.update_client import RetryUpdate
        worker=object.__new__(update_native.NativeAdapter)
        broker=object.__new__(updater_refresh.WindowsAdapter)
        with tempfile.TemporaryDirectory() as temp:
            broker.current=Path(temp)/'Updater'
            worker.agent=broker.agent=SimpleNamespace()
            worker.native=broker.native=Path(temp)/'USBControl'
            with patch.object(local,'inspect_installation') as inspect, \
                 patch.object(updater_refresh,'verify_update_programs'):
                for field in local.TRUST_FIELDS:
                    inspect.return_value={**OK,field:'unknown'}
                    with self.assertRaises(RetryUpdate):worker.check_installation_trust()
                    with self.assertRaises(PermissionError):broker.baseline()
                    inspect.assert_called_with(worker.agent,native_image=worker.native/'GuardDesk.exe')
                inspect.return_value={**OK,'refresh':'unknown'}
                worker.check_installation_trust()
                self.assertFalse(local.complete(None))
                self.assertTrue(local.complete(inspect.return_value))

    def test_missing_pin_does_not_prove_missing_certificate_or_damaged_signature(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            agent = SimpleNamespace(config_path=root/'config.json', config={})
            with patch.object(installer_trust, 'release_directory', return_value=root/'standard'/TARGET), \
                    patch.object(local, 'machine_root') as lookup:
                before = list(root.iterdir())
                result = local.inspect_installation(agent)
                self.assertEqual(result, dict(publisher='missing', enrollment='missing', signature='unknown', broker_signature='unknown',
                                              root='unknown', refresh='unknown'))
                self.assertEqual(list(root.iterdir()), before)
                lookup.assert_not_called()

    def test_publisher_and_enrollment_checks_are_independent_and_private(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            agent = SimpleNamespace(config_path=root/'config.json', config={})
            for name in ('publisher.sha256','company-ca.pem','enrollment-trust.json'):
                (root/name).write_bytes(b'opaque')
            image = root/'USBControl'/'GuardDesk.exe'
            image.parent.mkdir()
            image.write_bytes(b'fixture')
            self.enterContext(patch.object(local.sys, 'executable', str(image)))
            with patch.object(installer_trust, 'release_directory', return_value=root/'standard'/TARGET), \
                    patch.object(installer_trust, 'publisher_pin', return_value='ab'*32), \
                    patch.object(local, 'machine_root', return_value='missing') as lookup, \
                    patch.object(installer_trust, 'verify_publisher', side_effect=PermissionError('private')) as verify, \
                    patch.object(installer_trust, 'require_enrollment_authority') as authority:
                result = local.inspect_installation(agent)
                self.assertEqual(result, {**OK, 'root':'missing', 'signature':'invalid',
                                          'broker_signature':'missing', 'refresh':'unknown'})
                authority.assert_called_once_with({}, b'opaque')
                (root/'Updater').mkdir()
                (root/'Updater'/'GuardDesk.exe').write_bytes(b'fixture')
                lookup.side_effect = OSError('private')
                verify.side_effect = None
                authority.side_effect = ValueError('private')
                self.assertEqual(local.inspect_installation(agent),
                                 {**OK, 'root':'unknown', 'enrollment':'invalid', 'refresh':'unknown'})

    def test_read_only_store_distinguishes_signed_hresult_from_access_failure(self):
        api = Mock()
        api.CertOpenStore.return_value = 123
        api.CertFindCertificateInStore.side_effect = [0, 0, 321]
        with patch.object(ctypes, 'WinDLL', return_value=api, create=True), \
                patch.object(ctypes, 'get_last_error', side_effect=[0x80092004 - 2**32, 5], create=True):
            self.assertEqual([local.machine_root('12'*32) for _ in range(3)], ['missing','unknown','ok'])
        api.CertOpenStore.assert_called_with(10, 0, None, 0x2c000, 'ROOT')
        api.CertFreeCertificateContext.assert_called_once_with(321)
        self.assertEqual(api.CertCloseStore.call_count, 3)

    def test_sample_expires_and_carries_no_exception_text(self):
        agent = SimpleNamespace(installation_sample=(10, OK), updater_check='identity_error')
        with patch.object(local.time, 'monotonic', return_value=11):
            self.assertEqual(local.snapshot(agent), {**OK, 'refresh':'identity_error'})
            agent.idle_revision = 1
            self.assertIsNone(local.snapshot(agent))
            agent.idle_revision = 0
        with patch.object(local.time, 'monotonic', return_value=610):
            self.assertIsNone(local.snapshot(agent))
        self.assertIsNone(local.snapshot(SimpleNamespace()))

    def test_unverified_existing_files_keep_installer_blocked(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(installer_trust, 'verify_programs', side_effect=OSError('private')):
            for role, exists, message in [('Updater',True,'既有獨立更新器的簽章'),('USBControl',False,'缺少必要')]:
                root = Path(folder)/role
                root.mkdir()
                if exists:
                    (root/'GuardDesk.exe').write_bytes(b'fixture')
                with self.assertRaisesRegex(PermissionError, message) as raised:
                    native_installer.Windows.verify_programs(None, root)
                self.assertNotIn('private', str(raised.exception))
                self.assertEqual((root/'GuardDesk.exe').exists(), exists)


class AcceptanceTest(unittest.TestCase):
    setUp = fixtures.DispatchTest.setUp
    release = fixtures.DispatchTest.release
    device = fixtures.DispatchTest.device
    confirm = fixtures.DispatchTest.confirm
    poll = fixtures.DispatchTest.poll

    def evidence(self, db, did, checks=OK, broker=TARGET, main=TARGET, native=TARGET, readback=True):
        at = time.time()
        db.execute('UPDATE devices SET last_seen=?,inventory=? WHERE id=?',
                   (at,json.dumps(dict(agent_version=main)),did))
        packet = dict(version=1,usb_mode='block',registry={'Deny_Read':1,'Deny_Write':int(readback)},
                      status='configured_replug_required',worker_version=native)
        if checks is not None:
            packet['installation_health'] = checks
        native_usb.accept_status(db,{'id':did},packet)
        if broker:
            update_dispatch.observe(db,did,broker,time.time())

    def status(self, db, did, goal=TARGET):
        return health.evaluate(health.observations(db,[did])[did],time.time(),goal)

    def isolate(self, db, did, restored=False):
        state = dict(read_status='ok',service_state='stopped',received_at=self.now,
                     observed_at=self.now,quarantined_at=self.now-60)
        if restored:
            state.update(last_restore_seen_at=self.now-10,restored_at=self.now-10)
        db.execute('UPDATE devices SET defender_health=? WHERE id=?',(json.dumps(state),did))

    def test_old_protocol_missing_evidence_and_malformed_reports_never_turn_green(self):
        with self.store.connect() as db:
            did = self.device(db,1)
            self.evidence(db,did,None,None)
            status = self.status(db,did)
            self.assertIn('trust_unknown',status['issues'])
            self.assertIn('unknown_broker',status['issues'])
            self.assertNotIn('root',status['issues'])
            self.assertFalse(status['verified'] or status['review'])
            for bad in ({**OK,'token':'private'},{**OK,'root':'private'},{'signature':'ok'},[OK]):
                with self.assertRaises(ValueError):
                    self.evidence(db,did,bad)
            self.assertNotIn('private',db.execute('SELECT body FROM native_usb_status').fetchone()[0])

    def test_explicit_fresh_version_and_real_usb_readback_required(self):
        with self.store.connect() as db:
            did = self.device(db,1)
            self.evidence(db,did)
            self.assertTrue(self.status(db,did)['verified'])
            self.evidence(db,did,readback=False)
            self.assertIn('usb_pending',self.status(db,did)['issues'])
            self.evidence(db,did,main='0.4.139')
            self.assertIn('different_version',self.status(db,did)['issues'])
            self.evidence(db,did)
            row = health.observations(db,[did])[did]
            self.assertIn('stale',health.evaluate(row,time.time()+120)['issues'])
            self.assertFalse(health.evaluate(row,time.time(),TARGET,time.time()+1)['verified'])
            self.assertFalse(health.evaluate(row,time.time(),'0.4.146')['verified'])
            db.execute("UPDATE devices SET heartbeat_only=1 WHERE id=?",(did,))
            self.assertIn('paused',self.status(db,did)['issues'])

    def test_certificate_evidence_waits_on_supported_workers_and_clears_after_confirmation(self):
        with self.store.connect() as db:
            did=self.device(db,1)
            goal='0.4.147'
            for checks in (None,{**OK,'root':'unknown'},{**OK,'signature':'unknown'}):
                self.evidence(db,did,checks,broker='0.4.146',native='0.4.146')
                self.assertIn('等候電腦憑證',health.dispatch_hold(db,did,time.time(),goal))
            self.evidence(db,did,{**OK,'root':'missing'},native='0.4.146')
            self.assertIn('公司群組原則',health.dispatch_hold(db,did,time.time(),goal))
            self.evidence(db,did,OK,native='0.4.146')
            self.assertFalse(health.dispatch_hold(db,did,time.time(),goal))
            self.evidence(db,did,None,native='0.4.145')
            self.assertNotIn('root',self.status(db,did)['issues'])
            self.assertFalse(self.status(db,did)['verified'])

    def test_legacy_broker_despite_new_workers_enters_review_and_pending_until_rechecked(self):
        with self.store.connect() as db:
            did = self.device(db,1)
            rid = self.release(db,TARGET)
            self.evidence(db,did,None,'0.4.126')
            before = self.status(db,did)
            self.assertTrue(before['review'])
            self.assertIn('old_broker',before['issues'])
            self.assertIn('legacy',before['issues'])
            self.assertNotIn('root',before['issues'])
            f = update_progress.parameters(db,{'state':['not_updated']},rid)
            pending = update_progress.devices(db,f,time.time())['pending_devices']
            self.assertEqual(pending[0]['update_health']['broker'],'0.4.126')
            self.assertEqual(fleet.page(db,ControlPlane(db),{'health':['review']})['total'],1)
            self.evidence(db,did)
            self.assertEqual(update_progress.devices(db,f,time.time())['pending_devices'],[])
            for query in ('review','unverified'):
                self.assertEqual(fleet.page(db,ControlPlane(db),{'health':[query]})['total'],0)
            db.execute('DELETE FROM update_broker_presence')
            self.assertEqual(len(update_progress.devices(db,f,time.time())['pending_devices']),1)
            old = self.release(db,'0.4.117')
            old_filter = update_progress.parameters(db,{'state':['not_updated']},old)
            self.assertEqual(update_progress.devices(db,old_filter,time.time())['pending_devices'],[])

    def test_single_preflight_cannot_override_confirmed_missing_trust_or_legacy(self):
        with self.store.connect() as db:
            did = self.device(db,1)
            rid = self.release(db,TARGET)
            body = dict(release_id=rid,device_ids=[did],legacy_preflight_confirmed=True)
            for key, value in [('publisher','missing'),('enrollment','invalid'),('root','missing'),
                               ('signature','invalid'),('broker_signature','missing'),('refresh','identity_error'),('broker','0.4.126')]:
                self.evidence(db,did,OK if key=='broker' else {**OK,key:value},value if key=='broker' else TARGET)
                preview = update_dispatch.preview(db,self.user,body)
                self.assertEqual(preview['targets'][0]['state'],'needs_check')
                self.assertEqual(self.confirm(db,preview)['skipped'],1)
                with self.assertRaises(ManagementError):
                    updates.create_jobs(db,self.user,{**body,'confirm':'deploy'})
            self.assertEqual(db.execute('SELECT count(*) FROM update_jobs').fetchone()[0],0)

    def test_mixed_batch_keeps_healthy_peer_and_rechecks_a_stopped_service(self):
        with self.store.connect() as db:
            rid = self.release(db,TARGET)
            ids = [self.device(db,n) for n in (1,2,3)]
            for did in ids:
                self.evidence(db,did,broker='0.4.126' if did==ids[0] else TARGET)
            preview = update_dispatch.preview(db,self.user,dict(release_id=rid,device_ids=ids))
            stopped = dict(read_status='unknown',service_state='stopped',observed_at=self.now,received_at=self.now)
            db.execute('UPDATE devices SET defender_health=? WHERE id=?',(json.dumps(stopped),ids[1]))
            self.assertIn('stopped',self.status(db,ids[1])['issues'])
            summary = self.confirm(db,preview)
            self.assertEqual((summary['scheduled'],summary['skipped']),(1,2))
            self.assertEqual(db.execute('SELECT device_id FROM update_jobs').fetchone()[0],ids[2])

    def test_recheck_between_preview_confirm_poll_download_and_updater_authorization(self):
        with self.store.connect() as db:
            rid = self.release(db,TARGET)
            did = self.device(db,1)
            self.evidence(db,did)
            body = dict(release_id=rid,device_ids=[did])
            first = update_dispatch.preview(db,self.user,body)
            self.assertEqual(first['targets'][0]['state'],'ready')
            self.isolate(db,did)
            self.assertEqual(self.confirm(db,first)['skipped'],1)
            self.assertIn('quarantined',self.status(db,did)['issues'])
            db.execute("UPDATE devices SET defender_health='{}'")
            job = self.confirm(db,update_dispatch.preview(db,self.user,body))['job_ids'][0]
            self.isolate(db,did,restored=True)
            self.assertEqual(self.poll(db,did,TARGET)['waiting_for'],'needs_check')
            self.assertEqual(updates.catalog(db)['jobs'][0]['delivery']['code'],'needs_check')
            self.assertIn('restored_pending',self.status(db,did)['issues'])
            db.execute("UPDATE update_jobs SET status='pending'")
            db.execute("UPDATE update_status SET state='downloading' WHERE role='native'")
            with self.assertRaisesRegex(ManagementError,'隔離'):
                updates.begin_download(db,{'id':did},job,'native',None)
            db.execute("UPDATE update_status SET state='healthy',version=? WHERE role='native'",(TARGET,))
            poll = updates.agent_route(self.store,db,{'id':did},'/poll',dict(role='main',version=TARGET))
            self.assertEqual(poll['waiting_for'],'needs_check')
            db.execute("UPDATE update_jobs SET status='completed'")
            answer = updater_maintenance.route(self.store,db,{'id':did},'/prepare',dict(job_id=job,version=TARGET))
            self.assertEqual(answer,dict(authorization=None,waiting_for='needs_check'))

    def test_completed_is_preserved_but_current_acceptance_can_change(self):
        with self.store.connect() as db:
            did = self.device(db,1)
            rid = self.release(db,TARGET)
            jid = updates.record_job(db,did,rid,self.user,self.now,self.now,False,False,status='completed')
            db.execute("UPDATE update_status SET state='healthy',version=? WHERE job_id=?",(TARGET,jid))
            self.evidence(db,did,None,'0.4.126')
            job = updates.catalog(db)['jobs'][0]
            self.assertEqual(job['status'],'completed')
            self.assertFalse(job['verified'])
            self.evidence(db,did)
            self.assertTrue(updates.catalog(db)['jobs'][0]['verified'])
            for check in ('identity_error','unknown','error'):
                self.evidence(db,did,{**OK,'refresh':check})
                self.assertFalse(updates.catalog(db)['jobs'][0]['verified'])
            self.evidence(db,did)
            db.execute('INSERT INTO updater_refresh VALUES (?,?,?,?,?,?,?)',
                       (did,'a'*32,jid,TARGET,self.now,self.now+300,'active'))
            self.assertIn('refreshing',self.status(db,did)['issues'])
            db.execute("UPDATE updater_refresh SET state='rolled_back'")
            self.assertIn('refresh_failed',self.status(db,did)['issues'])
            self.assertEqual(db.execute('SELECT status FROM update_jobs').fetchone()[0],'completed')
