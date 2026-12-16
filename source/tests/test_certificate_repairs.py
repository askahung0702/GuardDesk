"""Owned SQLite and API fixtures. No service, registry or machine certificate changes."""
import ctypes
import json
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_update_health as fixtures
from guarddesk import certificate_repairs as repair, installation_health, native_usb, update_dispatch, update_progress, updates
from guarddesk.management import ManagementError
from guarddesk.server import Handler, APIError

NEW = '0.4.148'
OLD = '0.4.147'
OK = fixtures.OK
MISSING = dict(OK, root='missing')


class RepairTest(unittest.TestCase):
    device = fixtures.AcceptanceTest.device
    evidence = fixtures.AcceptanceTest.evidence
    release = fixtures.AcceptanceTest.release
    poll = fixtures.AcceptanceTest.poll
    isolate = fixtures.AcceptanceTest.isolate

    def setUp(self):
        fixtures.AcceptanceTest.setUp(self)
        self.db = self.enterContext(self.store.connect())
        self.did = self.device(self.db, 1)
        self.rid = self.release(self.db, '0.4.149')
        self.seed(self.did)

    def seed(self, did, checks=MISSING, worker=NEW):
        self.evidence(self.db, did, checks, broker=worker, main=worker, native=worker)

    def status(self, checks, token=None, expiry=None, version=NEW):
        packet = dict(version=1, usb_mode='allow', registry=dict(Deny_Read=None, Deny_Write=None),
                      status='configured_replug_required', worker_version=version)
        if checks is not None:
            packet['installation_health'] = checks
        if token is not None:
            packet['certificate_check'] = token
        if expiry is not None:
            packet['publisher_expires'] = expiry
        return native_usb.accept_status(self.db, {'id':self.did}, packet)

    def ticket(self):
        return self.db.execute('SELECT * FROM certificate_repairs WHERE device_id=? ORDER BY created DESC LIMIT 1',
                               (self.did,)).fetchone()

    def operate(self, action, expected=None):
        ticket = self.ticket()
        if expected is None:
            expected = ticket['id'] if ticket and ticket['finished'] is None else ''
        return repair.perform(self.db, self.user, dict(action=action, confirm=action,
            targets=[dict(device_id=self.did, ticket=expected)]))

    def reserve(self, ids=None, include=True):
        preview = update_dispatch.preview(self.db, self.user, dict(release_id=self.rid,device_ids=ids or [self.did]))
        data = dict(preview_id=preview['preview_id'], confirm='deploy', ready_only=False, reserve_repairs=include)
        result = updates.create_jobs(self.db,self.user,data)
        self.assertEqual(result, updates.create_jobs(self.db,self.user,data))
        return result

    def test_batch_preview_is_opt_in_and_does_not_block_healthy_peer(self):
        self.assertEqual(self.reserve(include=False)['skipped'],1)
        peer = self.device(self.db, 2)
        self.seed(peer,OK)
        result = self.reserve([self.did,peer])
        self.assertEqual([result[k] for k in ('scheduled','reserved','repairs','skipped')],[1,1,1,0])
        self.assertIsNotNone(self.poll(self.db,peer,NEW)['job'])
        self.assertEqual(self.poll(self.db,self.did,NEW)['waiting_for'],'certificate_repair')
        self.assertEqual(self.ticket()['state'],'requested')

    def test_verify_after_approval_and_automatic_claim_of_same_reservation(self):
        jid = self.reserve()['job_ids'][0]
        before = self.status(MISSING)['certificate_check']
        self.assertEqual(self.operate('approve')['changed'],[self.did])
        latest = self.status(OK,before,int(time.time()+86400))['certificate_check']
        self.assertNotEqual(latest,before)
        self.assertIsNone(self.poll(self.db,self.did,NEW)['job'])
        self.status(OK,latest)
        self.assertEqual(self.ticket()['state'],'approved')
        self.status(dict(OK,broker_signature='invalid'),latest,int(time.time()+86400))
        self.assertTrue(repair.blocked(self.db,jid))
        self.status(OK,latest,int(time.time()+86400))
        self.assertEqual(self.ticket()['state'],'verified')
        self.assertEqual(repair.catalog(self.db,{})['rows'][0]['last'],'verified')
        self.assertEqual(self.poll(self.db,self.did,NEW)['job']['payload']['id'],jid)
        self.assertFalse(repair.blocked(self.db,jid))
        self.assertEqual(self.db.execute('SELECT count(*) FROM update_jobs').fetchone()[0],1)
        self.assertEqual(repair.catalog(self.db,{'device_id':[self.did]})['history'][0]['approved_by'],self.user['username'])

    def test_replay_before_approval_and_without_new_read_does_not_unlock(self):
        jid=self.reserve()['job_ids'][0]
        challenge=self.status(MISSING)['certificate_check']
        self.status(OK,challenge,int(time.time()+10000))
        self.assertEqual(self.ticket()['state'],'requested')
        self.operate('approve')
        self.status(OK,challenge,int(time.time()+10000))
        self.assertTrue(repair.blocked(self.db,jid))
        self.status(OK,version=OLD)
        self.assertTrue(repair.blocked(self.db,jid))
        self.assertIsNone(self.poll(self.db,self.did,NEW)['job'])

    def test_old_worker_waits_out_cached_evidence_and_rechecks_after_reconnect(self):
        self.seed(self.did,worker=OLD)
        self.reserve()
        self.operate('approve')
        self.status(OK,version=OLD)
        self.assertEqual(self.ticket()['state'],'approved')
        self.db.execute('UPDATE certificate_repairs SET requested=requested-601')
        self.status(OK,version=OLD)
        self.assertEqual(self.ticket()['state'],'verified')
        self.assertIsNotNone(self.poll(self.db,self.did,OLD)['job'])

    def test_recheck_without_install_reports_and_rotates_challenge(self):
        self.operate('recheck')
        first=self.status(MISSING)['certificate_check']
        self.assertEqual(self.operate('recheck')['changed'],[])
        self.db.execute('UPDATE certificate_repairs SET requested=requested-31')
        self.operate('recheck')
        second=self.status(MISSING,first)['certificate_check']
        self.assertNotEqual(first,second)
        self.status(MISSING,second)
        self.assertEqual(self.ticket()['state'],'checked')
        self.assertEqual(self.db.execute('SELECT count(*) FROM update_jobs').fetchone()[0],0)
        self.assertNotIn(second,self.db.execute('SELECT body FROM native_usb_status').fetchone()[0])

    def test_stale_browser_cannot_approve_replacement_or_repeat_approval(self):
        self.operate('request')
        old = self.ticket()['id']
        self.operate('cancel')
        self.operate('request')
        self.assertEqual(self.operate('approve',old)['changed'],[])
        self.assertEqual(self.operate('approve')['changed'],[self.did])
        self.assertEqual(self.operate('approve')['changed'],[])
        self.operate('fail')
        self.assertEqual(self.ticket()['state'],'failed')
        self.assertEqual(len(repair.catalog(self.db,{'device_id':[self.did]})['history']),2)

    def test_quarantine_signature_failure_and_revocation_are_not_root_only(self):
        self.seed(self.did,dict(MISSING,signature='invalid'))
        self.assertEqual(self.operate('request')['changed'],[])
        self.assertEqual(repair.catalog(self.db,{})['counts']['review'],1)
        self.seed(self.did)
        self.isolate(self.db,self.did)
        self.assertEqual(self.reserve()['skipped'],1)
        self.assertEqual(self.operate('request')['changed'],[])
        self.db.execute('UPDATE devices SET revoked=1')
        self.assertEqual(repair.catalog(self.db,{})['rows'],[])
        self.assertEqual(self.operate('recheck')['changed'],[])

    def test_cancel_reservation_closes_ticket_and_vice_versa(self):
        jid = self.reserve()['job_ids'][0]
        updates.cancel(self.db,self.user,dict(job_id=jid))
        self.assertEqual(self.ticket()['state'],'cancelled')
        jid = self.reserve()['job_ids'][0]
        update_progress.cancel_waiting(self.db,self.user,dict(job_ids=[jid],confirm='cancel_waiting'))
        self.assertEqual(self.ticket()['state'],'cancelled')
        jid = self.reserve()['job_ids'][0]
        self.operate('fail')
        self.assertEqual(self.db.execute('SELECT status FROM update_jobs WHERE id=?',(jid,)).fetchone()[0],'cancelled')
        self.assertIsNone(self.poll(self.db,self.did,NEW)['job'])

    def test_expired_and_quarantine_during_repair_cannot_release(self):
        self.reserve()
        self.operate('approve')
        token=self.status(MISSING)['certificate_check']
        self.isolate(self.db,self.did)
        self.status(OK,token,int(time.time()+86400))
        self.assertEqual(self.ticket()['state'],'failed')
        self.db.execute("UPDATE devices SET defender_health='{}'")
        self.seed(self.did)
        self.reserve()
        self.db.execute('UPDATE certificate_repairs SET expires=0 WHERE finished IS NULL')
        self.status(MISSING)
        self.assertEqual(self.ticket()['state'],'expired')
        self.assertIsNone(self.poll(self.db,self.did,NEW)['job'])

    def test_diagnostics_bounds_expiry_windows_and_no_forged_extra_fields(self):
        now=int(time.time())
        for days,expected in [(91,'ok'),(90,'90'),(60,'60'),(30,'30'),(0,'expired')]:
            self.status(OK,expiry=now+days*86400)
            entry=repair.catalog(self.db,{})['rows'][0]
            self.assertEqual(entry['level'],expected)
        self.assertEqual(entry['status'],'review')
        for expiry in (True,-1,'123',253402300800):
            with self.assertRaises(ValueError):self.status(OK,expiry=expiry)
        with self.assertRaises(ValueError):self.status(MISSING,expiry=now)
        with self.assertRaises(ValueError):self.status(OK,token='bad')
        with self.assertRaises(ValueError):self.status(None,token='b'*32)
        self.status(None)
        self.assertEqual(repair.catalog(self.db,{})['counts']['unknown'],1)
        with self.assertRaises(ManagementError):
            repair.perform(self.db,self.user,dict(action='request',confirm='request',targets=[],certificate='bad'))

    def test_console_route_admin_only_no_trial_or_install_payload(self):
        path='/api/updates/certificates'
        handler=Handler.__new__(Handler)
        handler.path=path
        handler.server=SimpleNamespace(endpoint_source=None)
        handler.session=Mock(return_value=dict(self.user,role='audit'))
        with self.assertRaises(APIError):handler.route(self.db,'GET',path,{})
        handler.session.return_value=dict(self.user,role='admin')
        handler.server.endpoint_source='trial'
        with self.assertRaises(APIError):handler.route(self.db,'GET',path,{})
        handler.server.endpoint_source=None
        result,headers,_=handler.route(self.db,'GET',path,{})
        self.assertEqual(headers['Cache-Control'],'no-store')
        self.assertEqual(result['counts']['missing'],1)
        body=dict(action='request',confirm='request',targets=[dict(device_id=self.did,ticket='')])
        self.assertEqual(handler.route(self.db,'POST',path,body)[0]['changed'],[self.did])
        handler.session.assert_called_with(self.db,mutate=True,admin=True)
        self.assertNotIn('challenge',json.dumps(repair.catalog(self.db,{})))

    def test_link_only_unclaimed_preexisting_reservation(self):
        self.seed(self.did,OK)
        jid=self.reserve(include=False)['job_ids'][0]
        self.seed(self.did)
        self.operate('request')
        self.assertEqual(self.ticket()['job_id'],jid)
        self.assertEqual(self.poll(self.db,self.did,NEW)['waiting_for'],'certificate_repair')
        self.operate('cancel')
        self.assertIsNone(self.poll(self.db,self.did,NEW)['job'])

    def test_legacy_removal_handshake_does_not_consult_repair_queue(self):
        with patch.object(repair,'current',side_effect=AssertionError('legacy report touched new work')):
            for worker in ('0.4.121','0.4.145','','invalid'):
                self.assertEqual(self.status(None,version=worker),{'ok':True})
        self.assertEqual(self.operate('recheck')['changed'],[])

    def test_expiry_audit_not_repeated_every_poll(self):
        with patch.object(repair.Store,'event',wraps=repair.Store.event) as events:
            at=int(time.time())
            for days in (100,90,90,60,60,30,30,0,0):
                self.status(OK,expiry=at+days*86400)
            self.assertEqual([e.args[4]['level'] for e in events.call_args_list
                              if e.args[2]=='certificate.expiry'],['90','60','30','expired'])

    def test_expiry_read_uses_matching_public_context_before_free(self):
        from ctypes import wintypes as w
        class Context(ctypes.Structure):
            _fields_=[('encoding',w.DWORD),('encoded',ctypes.c_void_p),('size',w.DWORD)]
        data=ctypes.create_string_buffer(b'owned')
        item=Context(1,ctypes.addressof(data),5)
        api=Mock()
        api.CertOpenStore.return_value=123
        api.CertFindCertificateInStore.return_value=ctypes.addressof(item)
        with patch.object(ctypes,'WinDLL',return_value=api,create=True), \
                patch('cryptography.x509.load_der_x509_certificate') as load:
            load.return_value.not_valid_after_utc.timestamp.return_value=2000000000
            details={}
            self.assertEqual(installation_health.machine_root('ab'*32,details=details),'ok')
            load.assert_called_once_with(b'owned')
            self.assertEqual(details,dict(publisher_expires=2000000000))
            api.CertFreeCertificateContext.assert_called_once_with(ctypes.addressof(item))
            api.CertCloseStore.assert_called_once_with(123,0)

    def test_worker_recheck_is_bounded_and_does_not_change_cache_until_read(self):
        wake=threading.Event()
        a=SimpleNamespace(certificate_wake=wake,installation_sample=(time.monotonic(),OK,{}))
        installation_health.request_check(a,'not a request')
        self.assertFalse(wake.is_set())
        installation_health.request_check(a,'a'*32)
        self.assertTrue(wake.is_set())
        extras={}
        installation_health.snapshot(a,details=extras)
        self.assertEqual(extras,{})
        wake.clear()
        installation_health.request_check(a,'a'*32)
        self.assertFalse(wake.is_set())
        a.installation_sample=(time.monotonic(),OK,dict(certificate_check='a'*32,publisher_expires=2000000000))
        installation_health.snapshot(a,details=extras)
        self.assertEqual(extras['certificate_check'],'a'*32)
