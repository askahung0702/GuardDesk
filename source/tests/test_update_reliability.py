"""Offline regressions for protected state, admission and post-switch evidence."""
from contextlib import nullcontext
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import test_update_dispatch as jobs
import test_update_health as acceptance
import test_updates as transactions
from guarddesk import native_usb, update_health, update_dispatch, update_native, updates, usb_records
from guarddesk.management import ManagementError
from guarddesk import update_packages as packages, updater_maintenance
from guarddesk.transport_errors import CenterTransportError
from guarddesk.update_client import RetryUpdate, Transaction
from guarddesk.windows_controls import WindowsControls


class UsbRecordTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('CREATE TABLE state(key TEXT PRIMARY KEY, value TEXT)')
        self.agent = SimpleNamespace(config_path=self.root/'config.json', config={'update_key':True,'device_id':'test'},
            idle_revision=0, db=lambda:self.db, wal_session=nullcontext, call=Mock(), _process_sampler=Mock())
        self.agent._process_sampler.sample.return_value = {}
        self.worker = object.__new__(native_usb.UsbWorker)
        self.worker.agent = self.agent
        self.controls = self.worker.controls = WindowsControls(self.agent)
        self.controls.directory.mkdir()
        self.original = self.controls.directory/'usb-original.json'
        self.managed = self.controls.directory/'usb-managed.json'
        self.values = {'Deny_Read':(0,4), 'Deny_Write':(1,4)}
        self.data = {k:dict(value=v,kind=t) for k,(v,t) in self.values.items()}
        self.registry = MagicMock(REG_DWORD=4)
        self.registry.QueryValueEx.side_effect = lambda _,k:self.values[k]
        self.registry.SetValueEx.side_effect = lambda _,k,res,t,v:self.values.update({k:(v,t)})
        self.enterContext(patch.dict('sys.modules',{'winreg':self.registry}))
        self.enterContext(patch.object(native_usb,'is_admin',return_value=True))

    def test_incoming_worker_with_older_broker_does_not_ack_missing_machine_trust(self):
        self.enterContext(patch.object(native_usb,'background_work',nullcontext))
        self.enterContext(patch('guarddesk.single_instance.machine_instance',return_value=nullcontext()))
        self.enterContext(patch('guarddesk.decommission.native_step',return_value='normal'))
        self.enterContext(patch('guarddesk.machine_service.enabled',return_value=True))
        self.enterContext(patch('guarddesk.machine_agent.eligible',return_value=True))
        sessions=self.enterContext(patch('guarddesk.machine_agent.Supervisor')).return_value.start.return_value
        sessions.snapshot.return_value={}
        sessions.local_process_diagnostics.return_value={}
        self.enterContext(patch('guarddesk.remote_trial.native_diagnostics',return_value=None))
        self.enterContext(patch('guarddesk.remote_trial.session_diagnostics',return_value=None))
        sessions.report_main_update.side_effect=CenterTransportError('temporary_network')
        self.enterContext(patch('guarddesk.software_client.start'))
        self.enterContext(patch('guarddesk.custom_client.CustomClient'))
        self.enterContext(patch('guarddesk.application_control.ExtendedWorker'))
        self.enterContext(patch('guarddesk.updater_refresh.start'))
        self.enterContext(patch.object(native_usb.installation_health,'start'))
        self.agent.feature_status={}
        self.worker.cycle=Mock()
        path=self.root/'native-health.json'
        for state in (None,'missing','unknown','ok'):
            with self.subTest(state=state):
                evidence={**acceptance.OK,'root':state} if state else None
                stop=Mock()
                stop.is_set.side_effect=[False,True]
                with patch.object(native_usb.installation_health,'snapshot',return_value=evidence):
                    self.worker.run(stop,extended=True)
                self.assertEqual(path.exists(),state=='ok')
        self.assertEqual(self.worker.cycle.call_count,4)
        sessions.report_main_update.assert_called_once()

    def test_corrupt_file_reports_failure_without_losing_worker_liveness(self):
        usb_records.publish(self.original,self.data)
        self.managed.write_bytes(bytes(68))
        self.agent.call.side_effect=[dict(version=1,usb_mode='read_only',device_id='test'),{'ok':True}]
        stop=Mock()
        stop.is_set.side_effect=[False,True]
        with patch.object(native_usb,'background_work',nullcontext), \
             patch('guarddesk.single_instance.machine_instance',return_value=nullcontext()), \
             patch('guarddesk.decommission.native_step',return_value='normal'):
            self.worker.run(stop)
        route,body=self.agent.call.call_args.args
        self.assertEqual(route,'/api/agent/native-usb-status')
        self.assertEqual((body['status'],body['error'],body['registry']),('failed',usb_records.INVALID,{}))
        self.assertTrue((self.root/'native-health.json').exists())
        self.assertEqual(self.managed.read_bytes(),bytes(68))
        self.registry.CreateKeyEx.assert_not_called()
        adapter=object.__new__(update_native.NativeAdapter)
        adapter.agent=self.agent
        with self.assertRaisesRegex(RetryUpdate,'USB 管理紀錄'):
            adapter.check_usb_records()

    def test_never_recreate_damaged_or_missing_backup_or_accept_ambiguous_input(self):
        usb_records.publish(self.managed,self.data)
        for bad in (None,b'',b'\xff',b'{}',b'null',b' '*1025,b'\0'*68,
                    b'{"Deny_Read":null,"Deny_Read":null,"Deny_Write":null}',
                    b'{"Deny_Read":{"kind":4,"value":true},"Deny_Write":null}',
                    b'{"Deny_Read":{"kind":1,"value":1},"Deny_Write":null}'):
            with self.subTest(size=None if bad is None else len(bad)):
                if bad is not None:self.original.write_bytes(bad)
                with self.assertRaisesRegex(OSError,'損壞'):
                    self.controls.apply_usb('allow')
                self.assertEqual(self.original.read_bytes() if self.original.exists() else None,bad)
        self.registry.CreateKeyEx.assert_not_called()

    def test_access_denied_is_not_a_missing_or_corrupt_record(self):
        with patch.object(Path,'open',side_effect=PermissionError('private')), \
             self.assertRaisesRegex(OSError,'無法安全讀取') as caught:
            self.controls.apply_usb('block')
        self.assertNotIn('private',str(caught.exception))
        self.registry.CreateKeyEx.assert_not_called()

    def test_publish_interruption_retains_last_good_record_and_removes_only_own_temp(self):
        usb_records.publish(self.managed,self.data)
        old=self.managed.read_bytes()
        other=self.controls.directory/'other.tmp'
        other.write_bytes(b'keep')
        for op in ('fsync','replace'):
            with patch.object(usb_records.os,op,side_effect=OSError('disk')), self.assertRaises(OSError):
                usb_records.publish(self.managed,dict.fromkeys(usb_records.KEYS))
            self.assertEqual(self.managed.read_bytes(),old)
            self.assertEqual(list(self.controls.directory.glob('*.tmp')),[other])

    def test_unchanged_records_are_not_rewritten_and_external_restrictions_survive(self):
        self.values['Deny_Read']=(1,4)
        self.controls.apply_usb('read_only')
        with patch.object(usb_records,'publish') as publish:
            self.controls.apply_usb('read_only')
            publish.assert_not_called()
        self.controls.apply_usb('allow')
        self.assertEqual(self.values['Deny_Read'],(1,4))
        self.values['Deny_Write']=(0,4)
        self.registry.CreateKeyEx.reset_mock()
        for missing in (False,True):
            if missing:self.managed.unlink()
            with self.assertRaisesRegex(OSError,'outside GuardDesk'):
                self.controls.apply_usb('block')
            self.registry.CreateKeyEx.assert_not_called()

    def test_malformed_and_future_process_observations_cannot_confirm_health(self):
        adapter=object.__new__(update_native.NativeAdapter)
        adapter.agent=self.agent
        for record in (None,[],{'version':'v','time':'1'}, {'version':'v','time':time.time()+3600,'pid':1},
                       {'version':'v','time':time.time(),'pid':True}):
            (self.root/'native-health.json').write_text(json.dumps(record),encoding='utf-8')
            with patch.object(update_native.ctypes,'WinDLL',create=True) as api:
                self.assertFalse(adapter.health('v',0,0))
                api.assert_not_called()


class AdmissionTest(unittest.TestCase):
    setUp=jobs.DispatchTest.setUp
    device=jobs.DispatchTest.device
    release=jobs.DispatchTest.release
    poll=jobs.DispatchTest.poll
    report=jobs.DispatchTest.report
    confirm=jobs.DispatchTest.confirm
    evidence=acceptance.AcceptanceTest.evidence
    isolate=acceptance.AcceptanceTest.isolate
    target='0.4.146'

    def test_partial_diagnosis_prioritizes_rollback_and_expires_with_contact(self):
        with self.store.connect() as db:
            did=self.device(db,3)
            self.evidence(db,did)
            now=time.time()
            db.execute('UPDATE devices SET last_seen=?,last_contact=? WHERE id=?',(now-180,now,did))
            db.execute('UPDATE native_usb_status SET received=? WHERE device_id=?',(now-130,did))
            row=update_health.observations(db,[did])[did]
            h=update_health.evaluate(row,now)
            self.assertIn('120 秒',h['connection_hint'])
            self.assertTrue(update_health.wait_reason(h,self.target))
            db.execute('INSERT INTO update_diagnostics VALUES (?,?,?,?,?)',(did,'native','recovery_failed',self.target,now+1))
            row=update_health.observations(db,[did])[did]
            self.assertIn('復原未完成',update_health.evaluate(row,now+2)['connection_hint'])
            self.assertEqual(update_health.evaluate(row,now+90)['connection_hint'],'')

    def release_file(self, version):
        root=self.store.path.parent
        staging=root/'staging'
        staging.mkdir(exist_ok=True)
        (root/'update-packages').mkdir(exist_ok=True)
        archive=transactions.release(root/'source.zip',version,contents={
            'GuardDesk/GuardDesk.exe':b'fixture only',
            'GuardDesk/GuardDeskAgent.exe':b'fixture only',
            'GuardDesk/_internal/runtime.dll':version.encode()})
        return updates.add_release(self.store,archive,staging,'fixture')['id']

    def test_same_archive_cannot_relabel_a_published_release(self):
        rid=self.release_file('8.0.1')
        with self.store.connect() as db:
            manifest=json.loads(db.execute('SELECT envelope FROM update_releases').fetchone()[0])['payload']
            previous=db.execute('SELECT body FROM update_release_scope').fetchone()[0]
        archive=self.store.path.parent/'update-packages'/(rid+'.zip')
        copy=self.store.path.parent/'duplicate.zip'
        copy.write_bytes(archive.read_bytes())
        with self.assertRaisesRegex(ManagementError,'另一版本'):
            updates.register_package(self.store,{**manifest,'version':'8.0.2'},copy,'fixture')
        self.assertEqual(copy.read_bytes(),archive.read_bytes())
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT body FROM update_release_scope').fetchone()[0],previous)
            self.assertEqual(updates.target_release(db,rid,self.store)['version'],'8.0.1')
        self.assertEqual(updates.register_package(self.store,manifest,copy,'fixture')['id'],rid)

    def test_two_signed_rounds_with_reconnect_lease_and_missing_ack(self):
        # Real in-memory handlers, signatures, ZIP bytes and journals. No sockets,
        # Windows service actions or execution of the synthetic fixture files.
        self.enterContext(patch('socket.socket.connect',side_effect=AssertionError('network forbidden')))
        clock=self.enterContext(patch('time.time',return_value=time.time()))
        root=self.store.path.parent
        with self.store.connect() as db:
            did=self.device(db,1)
        device={'id':did}
        key=packages.public_key(packages.signer(root))
        cfg=dict(update_key=key,server='https://example.invalid',token='fixture',device_id=did)
        current='0.4.145'
        workers={}
        for role in ('native','main'):
            base=root/role
            base.mkdir()
            workers[role]=transactions.Adapter(base)
            workers[role].value=current
        for goal in ('8.0.1','8.0.2'):
            clock.return_value+=120
            rid=self.release_file(goal)
            with self.store.connect() as db:
                self.evidence(db,did,broker=current,main=current,native=current)
                plan=update_dispatch.preview(db,self.user,dict(release_id=rid,device_ids=[did]),self.store)
                self.assertEqual(plan['targets'][0]['state'],'ready')
                jid=self.confirm(db,plan)['job_ids'][0]
                dropped=set()

                def report(path,body):
                    reply=updates.agent_route(self.store,db,device,path,body)
                    if body['state']=='healthy' and body['role']=='native' and not dropped:
                        dropped.add('ack')
                        raise CenterTransportError('temporary_network')
                    return reply

                def poll(role):
                    body=dict(role=role,version=current,resume_protocol=True)
                    if role=='native':body['broker_version']=current
                    return updates.agent_route(self.store,db,device,'/poll',body)

                def stream(request,timeout):
                    release,size,offset,lease=updates.begin_download(db,device,jid,role,None)
                    payload=(root/'update-packages'/(release+'.zip')).read_bytes()
                    updates.finish_download(db,lease,True)
                    result=io.BytesIO(payload)
                    result.status=200
                    result.headers={'Content-Length':str(len(payload))}
                    return result

                db.execute('UPDATE native_usb_status SET received=?',(time.time()-122,))
                self.assertIsNone(poll('native')['job'])
                self.assertEqual(updates.busy_slots(db,'native',time.time()),0)
                self.evidence(db,did,broker=current,main=current,native=current)
                for role,adapter in workers.items():
                    adapter.probe=lambda path:goal
                    envelope=poll(role)['job']
                    self.assertEqual(envelope['payload']['id'],jid)
                    agent=SimpleNamespace(config=cfg,config_path=adapter.root/'config.json',call=report)
                    tx=Transaction(agent,role,adapter)
                    with patch('guarddesk.update_client.transport',return_value=SimpleNamespace(open=stream)):
                        tx.apply(envelope)
                    if role=='native':
                        self.assertFalse(json.loads(tx.journal.read_text(encoding='utf8'))['reported'])
                        tx.recover()
                    self.assertTrue(json.loads(tx.journal.read_text(encoding='utf8'))['reported'])
                    self.assertEqual(adapter.value,goal)
                self.assertEqual(updates.catalog(db)['jobs'][0]['status'],'completed')
                self.assertFalse(updates.catalog(db)['jobs'][0]['verified'])
                auth=updater_maintenance.route(self.store,db,device,'/prepare',dict(job_id=jid,version=goal))
                lease=packages.verify(auth['authorization'],key)
                self.assertEqual(lease['job_id'],jid)
                updater_maintenance.route(self.store,db,device,'/complete',dict(id=lease['id'],state='healthy'))
                current=goal
                clock.return_value+=1
                self.evidence(db,did,broker=current,main=current,native=current)
                observed=updates.catalog(db)['jobs']
                self.assertTrue(next(j for j in observed if j['id']==jid)['verified'])
                self.assertEqual(sum(1 for j in observed if j['verified']),1)
        self.assertEqual([(w.stops,w.switches) for w in workers.values()],[(2,2),(2,2)])

    def test_mixed_batch_waits_without_a_slot_and_resumes_same_reservation(self):
        with self.store.connect() as db:
            rid=self.release(db,self.target)
            ids=[self.device(db,n) for n in range(1,6)]
            for did in ids:self.evidence(db,did)
            db.execute('UPDATE native_usb_status SET received=? WHERE device_id=?',(self.now-125,ids[0]))
            for did,error in zip(ids[1:3],(usb_records.INVALID,usb_records.UNREADABLE)):
                native_usb.accept_status(db,{'id':did},dict(version=1,usb_mode='block',worker_version='0.4.145',
                                                         registry={},status='failed',error=error))
            db.execute('DELETE FROM native_usb_status WHERE device_id=?',(ids[3],))
            plan=update_dispatch.preview(db,self.user,dict(device_ids=ids,release_id=rid))
            self.assertEqual([r['state'] for r in plan['targets']],['waiting','needs_check','needs_check','waiting','ready'])
            result=self.confirm(db,plan)
            self.assertEqual((result['scheduled'],result['reserved'],result['skipped']),(1,2,2))
            for did in (ids[0],ids[3]):
                self.assertIsNone(self.poll(db,did,'0.4.145')['job'])
            self.assertEqual(updates.busy_slots(db,'native',time.time()),0)
            self.assertTrue(self.poll(db,ids[-1],'0.4.145')['job'])
            self.evidence(db,ids[0])
            job=self.poll(db,ids[0],'0.4.145')['job']['payload']
            self.assertIn(job['id'],result['job_ids'])
            self.assertEqual(updates.busy_slots(db,'native',time.time()),2)

    def test_final_authorization_rechecks_trust_and_freshness_but_rollback_can_close(self):
        with self.store.connect() as db:
            did=self.device(db,1)
            self.evidence(db,did)
            rid=self.release(db,self.target)
            jid=self.confirm(db,update_dispatch.preview(db,self.user,dict(device_ids=[did],release_id=rid)))['job_ids'][0]
            self.assertTrue(self.poll(db,did,'0.4.145')['job'])
            self.report(db,did,jid,'verifying')
            db.execute('UPDATE native_usb_status SET received=?',(self.now-120,))
            with self.assertRaisesRegex(ManagementError,'過期'):
                self.report(db,did,jid,'applying')
            self.evidence(db,did)
            self.isolate(db,did)
            with self.assertRaisesRegex(ManagementError,'隔離'):
                self.report(db,did,jid,'applying')
            self.assertEqual(updates.component(db,jid,'native')['state'],'verifying')
            db.execute("UPDATE devices SET defender_health='{}'")
            self.report(db,did,jid,'applying','0.4.145')
            self.report(db,did,jid,'restarting',self.target)
            self.assertEqual(db.execute("SELECT version FROM update_presence WHERE role='native'").fetchone()[0],'0.4.145')
            self.isolate(db,did)
            self.report(db,did,jid,'rolled_back','0.4.145')
            self.assertEqual(updates.component(db,jid,'native')['state'],'rolled_back')

    def test_completed_job_needs_observations_after_both_components_finish(self):
        with self.store.connect() as db:
            did=self.device(db,1)
            self.evidence(db,did)
            target=acceptance.TARGET
            rid=self.release(db,target)
            jid=updates.record_job(db,did,rid,self.user,self.now,self.now,False,False,status='completed')
            db.execute("UPDATE update_status SET state='healthy',version=?,received=? WHERE job_id=?",
                       (target,time.time()+2,jid))
            self.assertFalse(updates.catalog(db)['jobs'][0]['verified'])
            with patch('time.time',return_value=time.time()+4):
                self.evidence(db,did)
                self.assertTrue(updates.catalog(db)['jobs'][0]['verified'])

    def test_pause_and_failed_readback_wait_until_normal_report(self):
        with self.store.connect() as db:
            did=self.device(db,1)
            self.evidence(db,did,readback=False)
            self.assertIn('回讀',update_health.dispatch_hold(db,did,time.time(),self.target))
            self.evidence(db,did)
            db.execute('UPDATE devices SET heartbeat_only=1')
            self.assertIn('只回報心跳',update_health.dispatch_hold(db,did,time.time(),self.target))
            db.execute('UPDATE devices SET heartbeat_only=0')
            self.assertFalse(update_health.dispatch_hold(db,did,time.time(),self.target))


class InterruptedUpdateTest(unittest.TestCase):
    setUp=transactions.UpdateTransactionTest.setUp

    def test_cancelled_download_waits_for_terminal_ack_then_accepts_next_release(self):
        from guarddesk.machine_agent_windows import Platform
        platform=SimpleNamespace(agent=self.agent)
        adapter=transactions.Adapter(self.root)
        tx=Transaction(self.agent,'native',adapter)
        with patch('guarddesk.update_client.download',side_effect=RetryUpdate('offline')):
            with self.assertRaises(RetryUpdate):tx.apply(self.envelope)
        self.assertEqual(tx.recover(),self.payload['id'])
        closed=dict(job_id=self.payload['id'],device_id=self.payload['device_id'],release_id=self.payload['release_id'],reason='cancelled')
        for wrong in (None,{},dict(closed,job_id='7'*32),dict(closed,release_id='7'*64),dict(closed,device_id='7'*24)):
            self.assertFalse(tx.close_download(wrong))
        with patch('guarddesk.__version__','0.4.11'):
            with patch.object(self.agent,'call',side_effect=CenterTransportError('temporary_network')):
                self.assertTrue(tx.close_download(closed))
                self.assertFalse(Platform.can_launch(platform))
            tx.recover()
            self.assertTrue(Platform.can_launch(platform))
            self.assertFalse(tx.close_download(closed))
        self.assertEqual(adapter.stops,0)
        tx.apply(packages.sign(self.private,dict(self.payload,id='c'*32,created=time.time())))
        self.assertEqual((adapter.value,adapter.stops),('0.4.12',1))

    def test_failed_broker_staging_requires_signed_evidence_and_ack(self):
        from guarddesk.transaction_status import session_can_resume
        from guarddesk.update_client import save
        import test_updater_refresh
        fixture=test_updater_refresh.RefreshTransactionTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.stage_error=True
        fixture.offline=True
        with self.assertRaises(ValueError):fixture.client.step()
        path=fixture.client.state
        config=fixture.agent.config
        self.assertFalse(session_can_resume(path,config))
        with patch.object(fixture.agent,'call',return_value={'ok':False}):fixture.client.recover()
        self.assertFalse(session_can_resume(path,config))
        fixture.offline=False
        fixture.client.recover()
        self.assertTrue(session_can_resume(path,config))
        self.assertNotIn('stop',fixture.events)
        broken=json.loads(path.read_text())
        broken['before_stop_lease']['payload']['id']='1'*32
        save(path,broken)
        self.assertFalse(session_can_resume(path,config))

    def test_only_confirmed_before_stop_failure_releases_existing_user_session(self):
        from guarddesk.machine_agent_windows import Platform
        from guarddesk.protected_files import assert_quiescent
        from guarddesk.transaction_status import JournalStateError
        platform=SimpleNamespace(agent=self.agent)
        adapter=transactions.Adapter(self.root)
        tx=Transaction(self.agent,'native',adapter)
        adapter.budget=Mock(side_effect=OSError('capacity'))
        with self.assertRaises(OSError):tx.apply(self.envelope)
        self.assertEqual((adapter.stops,adapter.switches),(0,0))
        state=json.loads(tx.journal.read_text())
        with self.assertRaises(JournalStateError):assert_quiescent(self.agent.config_path.parent)
        with patch('guarddesk.__version__','0.4.11'):
            self.assertTrue(Platform.can_launch(platform))
            for delta in ({'reported':False},{'version':'0.4.10'},{'phase':'stopping'},
                          {'phase':'restarting'},{'rollback_failure':{}},{'backup':'x'},
                          {'job':dict(self.payload,device_id='c'*24)},
                          {'failure':{'stage':'capacity','winerror':225}},{'failure':{'stage':'health'}}):
                with self.subTest(delta=delta):
                    tx.write({**state,**delta})
                    self.assertFalse(Platform.can_launch(platform))
            tx.write(state)
            self.assertTrue(Platform.can_launch(platform))
            witness=tx.root/'last-update-failure-native.json'
            original=witness.read_bytes()
            witness.write_bytes(b'{}')
            self.assertFalse(Platform.can_launch(platform))
            witness.write_bytes(original)
            self.assertTrue(Platform.can_launch(platform))
            bad=json.loads(tx.journal.read_text())
            bad['job']['release']['payload']['version']='0.4.99'
            tx.write(bad)
            self.assertFalse(Platform.can_launch(platform))
            tx.write(state)
        self.assertFalse(Platform.can_launch(platform))

    def test_incomplete_heartbeat_is_sanitized_and_the_next_request_works(self):
        import http.client
        from guarddesk.endpoint_transport import request
        response=MagicMock()
        response.__enter__.return_value.read.side_effect=[http.client.IncompleteRead(b'private'),b'{"ok":true}']
        opener=Mock()
        opener.open.return_value=response
        with self.assertRaises(CenterTransportError) as err:
            request('https://example.invalid','/api/agent/heartbeat',{},opener=opener)
        self.assertEqual(err.exception.category,'invalid_reply')
        self.assertNotIn('private',str(err.exception))
        self.assertEqual(request('https://example.invalid','/api/agent/heartbeat',{},opener=opener),{'ok':True})

    def test_restart_launch_precedes_network_progress(self):
        adapter=transactions.Adapter(self.root)
        tx=Transaction(self.agent,'native',adapter)
        adapter.start=Mock(side_effect=lambda *a:self.reports.append({'state':'local_start'}))
        tx.apply(self.envelope)
        self.assertEqual([r['state'] for r in self.reports[-3:]],['local_start','restarting','healthy'])

    def test_restarting_keeps_only_remaining_window_on_broker_restart(self):
        adapter=transactions.Adapter(self.root)
        tx=Transaction(self.agent,'native',adapter)
        for elapsed,error,wanted in [(5,False,55),(70,False,2),(-120,False,2),(3,True,2)]:
            state=dict(job=self.payload,phase='restarting',old_version='0.4.11',target='0.4.12',started=1000)
            if error:state['failure']={'stage':'health'}
            tx.write(state)
            with patch.object(adapter,'health',return_value=True) as health,patch('time.time',return_value=1000+elapsed):
                tx.recover()
                health.assert_called_once_with('0.4.12',1000,timeout=wanted)
                self.assertEqual(json.loads(tx.journal.read_text())['phase'],'healthy')

    def test_lease_expiring_during_probe_does_not_stop_old_program(self):
        adapter=transactions.Adapter(self.root)
        tx=Transaction(self.agent,'native',adapter)
        with patch('time.time',return_value=self.payload['created']+1) as clock:
            def late_probe(path):
                clock.return_value=self.payload['expires']
                return '0.4.12'
            adapter.probe=late_probe
            with self.assertRaisesRegex(ValueError,'到期'):tx.apply(self.envelope)
        self.assertEqual((adapter.stops,adapter.switches),(0,0))
        self.assertEqual(self.reports[-1]['state'],'failed')
