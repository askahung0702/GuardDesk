"""Isolated durable-outbox tests. All transport is an in-memory ACK function."""
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from guarddesk.agent import Agent, private_write
from guarddesk import event_upload
from guarddesk.serialization import canonical


class EventUploadTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.config = root/'agent.json'
        private_write(self.config, {'watch': str(root), 'device_id': 'device-a'})
        self.agent = Agent(self.config)
        self.batches = []

    def accept(self, path, body):
        self.assertEqual(path, '/api/agent/events')
        events = body['events']
        self.batches.append(events)
        return {'accepted': [e['event_id'] for e in events]}

    def test_visit_lookup_only_accepts_fresh_same_device_receipts(self):
        visits = {'one':None, 'two':None, 'three':None, 'four':None, 'five':'five'}
        now = event_upload.RECEIPT_SECONDS + 100
        with self.agent.db() as db, patch('time.time',return_value=now):
            db.executemany('INSERT INTO upload_receipts VALUES (?,?,?)', [
                (canonical(['device-a','id:one']),'one',None),
                (canonical(['device-a','id:two']),'two',now+1),
                (canonical(['device-a','id:three']),'three',99),
                (canonical(['device-a','id:four']),'four',100),
                (canonical(['device-a','obs:five']),'legacy-wire',now)])
            self.assertEqual(event_upload.confirmed_visits(db,'device-a',visits),{'four','five'})
            self.assertEqual(event_upload.confirmed_visits(db,'device-b',visits),set())
            self.assertEqual(event_upload.confirmed_visits(db,None,visits),set())
            self.assertEqual(event_upload.confirmed_visits(db,'device-a',{}),set())

    def test_receipt_ack_updates_aliases_once_and_refreshes_expired_mapping(self):
        with self.agent.db() as db, patch('time.time',return_value=100):
            db.executemany('INSERT INTO upload_receipts VALUES (?,?,?)',
                           [('main','wire',None),('alias','wire',None),('old','prior',1)])
            before = db.total_changes
            event_upload.confirm(db,{'main':'wire','old':'wire','failed':'other'}, {'wire'})
            self.assertEqual(db.total_changes-before,3)
            self.assertEqual(db.execute('SELECT * FROM upload_receipts ORDER BY observation').fetchall(),
                             [('alias','wire',100),('main','wire',100),('old','wire',100)])

    def test_idle_windows_polls_do_not_rewrite_progress_and_reset_still_alerts(self):
        from guarddesk.windows_events import AppLockerCollector, SecurityCollector
        from unittest.mock import Mock
        source = Mock()
        source.bounds.return_value = (1, 10)
        source.after.return_value = []
        security = SecurityCollector(self.agent,source)
        applocker = AppLockerCollector(self.agent)
        with patch('guarddesk.windows_events.EventLog', return_value=source) as factory:
            security.poll({}); applocker.poll()
            with self.agent.db() as db:
                db.execute("CREATE TRIGGER reject_idle_cursor BEFORE INSERT ON state WHEN NEW.key='security_cursor' "
                           "OR NEW.key GLOB 'applocker_cursor_*' BEGIN SELECT RAISE(ABORT,'repeat cursor'); END")
            security.poll({}); applocker.poll()
            self.assertEqual(factory.call_count, 2)
            with self.agent.db() as db:
                db.execute("DROP TRIGGER reject_idle_cursor")
            source.bounds.return_value = (1, 2)
            security.poll({}); applocker.poll()
        with self.agent.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM state WHERE key LIKE '%cursor%' AND value='2'").fetchone()[0],3)
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush()['sent'], 3)
        self.assertCountEqual([e['severity'] for e in self.batches[0]], ['critical','warning','warning'])

    def test_zero_loss_batch_avoids_redundant_state_writes(self):
        from guarddesk.document_queue import CandidateQueue
        q = CandidateQueue(self.agent)
        q.initialize()
        with self.agent.db() as db:
            db.execute("CREATE TRIGGER reject_zero BEFORE INSERT ON state WHEN NEW.key IN "
                       "('document_copy_overflow','document_trace_loss') AND NEW.value='0' "
                       "BEGIN SELECT RAISE(ABORT,'redundant counters'); END")
        q.add({'path':'sample.txt'}, 30, 'file.opened')
        self.assertEqual(q.flush()['pending_document_events'], 1)
        self.assertEqual(self.agent.queue_status()['pending'], 1)

    def write(self, eid, when=30, **fields):
        evidence = dict(source='windows_etw_file_io', aggregation='completed_write_burst',
                        path='sample.txt', native_open_id=1, process_id=123,
                        process=r'C:\Apps\writer.exe', process_identity_status='creation_time_checked',
                        first_write_observed=when, last_write_observed=when)
        return self.agent.queue('file.written', {**evidence, **fields}, occurred=when, event_id=eid)

    def test_low_memory_flush_uses_small_batches_and_keeps_the_remaining_rows(self):
        for i in range(38):
            self.agent.queue('agent.audit_gap',{'source':str(i)},'warning',event_id='gap-'+str(i))
        with patch.object(self.agent._memory_pressure,'active',return_value=True),patch.object(self.agent,'call',self.accept):
            first=self.agent.flush(max_batches=1,require_empty=False)
            self.assertEqual(first,{'sent':25,'pending':True})
            self.assertEqual(self.agent.flush(),{'sent':13,'pending':False})
        self.assertEqual(len({event['event_id'] for batch in self.batches for event in batch}),38)

    def test_pressure_flush_advances_oldest_even_when_new_priority_events_keep_arriving(self):
        with self.agent.db() as db:
            self.agent.queue('test.large',{'value':'x'*70000},event_id='old-large',db=db)
            for i in range(30):self.agent.queue('file.created',{'n':i},db=db)
            for i in range(30):self.agent.queue('web.navigation',{'url':'https://example.com/'+str(i)},db=db)
        with patch.object(self.agent._memory_pressure,'active',return_value=True),patch.object(self.agent,'call',self.accept):
            for _ in range(2):self.agent.flush(max_batches=1,require_empty=False)
        self.assertEqual([e['event_id'] for e in self.batches[0]],['old-large'])
        self.assertEqual([e['kind'] for e in self.batches[1]].count('web.navigation'),6)
        self.assertEqual([e['kind'] for e in self.batches[1]].count('file.created'),19)

    def test_pressure_waits_for_two_clear_samples(self):
        from guarddesk.performance import MemoryPressure
        pressure=MemoryPressure();mib=1024**2
        with patch('guarddesk.performance.time.monotonic',side_effect=[100,110,130,160]),patch(
                'guarddesk.performance.memory_headroom',side_effect=[(10*mib,4096*mib,500*mib,4096*mib),
                (3000*mib,4096*mib,500*mib,4096*mib),(3000*mib,4096*mib,500*mib,4096*mib)]) as sample:
            self.assertEqual([pressure.active() for _ in range(4)],[True,True,True,False])
            self.assertEqual(sample.call_count,3)

    def test_queue_rejects_unconfirmed_writes_and_preserves_other_audit(self):
        self.assertIsNone(self.write('kernel', process_id=4))
        self.assertIsNone(self.write('missing-image', process=None))
        self.assertIsNone(self.write('missing-proof', process_identity_status=None))
        self.assertEqual(self.write('known', user=None), 'known')
        self.agent.queue('file.created', {'path':'sample.txt'}, event_id='name-change')
        self.agent.queue('agent.audit_gap', {'source':'windows_etw_file_io'}, 'warning', event_id='gap')
        self.agent.queue('file.written', {'process_id':4}, 'warning', event_id='write-warning')
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush(), {'sent':4,'pending':False})
        self.assertEqual({e['event_id'] for e in self.batches[0]}, {'known','name-change','gap','write-warning'})

    def test_upgrade_drops_unconfirmed_backlog_before_transport_and_preserves_ack_retry(self):
        with self.agent.db() as db:
            for eid, details in [('kernel', {'process_id':4,'process_identity_status':'not_resolved'}),
                                 ('exited', {'process_id':123,'process_identity_status':'unavailable_or_process_replaced'})]:
                event = dict(event_id=eid,kind='file.written',severity='info',occurred=1,details=details)
                db.execute('INSERT INTO outbox VALUES (?,?,?)', (eid,canonical(event),1))
                db.execute('INSERT INTO outbox_priority VALUES (?,?)', (eid,1))
                db.execute('INSERT INTO upload_receipts VALUES (?,?,NULL)', (eid,eid))
        with patch.object(self.agent,'call') as call:
            self.assertEqual(self.agent.flush(), {'sent':0,'pending':False})
            call.assert_not_called()
        self.write('known')
        with self.agent.db() as db:
            db.execute('INSERT INTO outbox VALUES (?,?,?)', (eid,canonical(event),1))
        with patch.object(self.agent,'call',return_value={'accepted':[]}) as call, self.assertRaises(ConnectionError):
            self.agent.flush()
        self.assertEqual([item['event_id'] for item in call.call_args.args[1]['events']],['known'])
        with self.agent.db() as db:
            self.assertEqual(db.execute('SELECT event_id FROM outbox').fetchall(),[('known',)])
            self.assertEqual(db.execute('SELECT event_id FROM outbox_priority').fetchall(),[])
            self.assertEqual(db.execute('SELECT wire_id, acknowledged FROM upload_receipts').fetchall(),[('known',None)])
        self.agent = Agent(self.config)
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush(), {'sent':1,'pending':False})
        self.assertEqual(self.batches[0][0]['event_id'],'known')

    def test_two_envelopes_one_upload_distinct_saves_and_users_preserved(self):
        self.write('a')
        self.write('duplicate')
        self.write('another-save', when=30.001)
        self.write('another-open', native_open_id=9)
        self.write('another-user', user='other')
        for eid in ('c', 'd'):
            self.agent.queue('file.created', {'path':'sample.txt'}, occurred=30, event_id=eid)
        with patch.object(self.agent, 'call', self.accept):
            self.assertEqual(self.agent.flush(), {'sent':6, 'pending':False})
        self.assertEqual({e['event_id'] for e in self.batches[0]},
                         {'a','another-save','another-open','another-user','c','d'})

    def test_domain_policy_merges_legacy_visits_before_send_and_after_lost_ack(self):
        from guarddesk.policy import DEFAULT_POLICY
        details = dict(user=r'EXAMPLE\reader', browser='chrome', source='browser_history', coverage='saved_visit')
        with self.agent.db() as db:
            packet = {'version':1, 'body':{**DEFAULT_POLICY, 'browser_audit':True, 'browser_visit_detail':'domain'}}
            db.execute("INSERT OR REPLACE INTO state VALUES ('policy',?)", (canonical(packet),))
        def visit(eid, when, **extra):
            self.agent.queue('web.navigation', {**details, 'url':'https://docs.example.test/'+eid,
                             'visit_id':eid, **extra}, occurred=when, event_id=eid)
        for number in range(4):
            visit(str(number), 60+number/10)
        def lose_ack(path, body):
            self.accept(path, body)
            raise ConnectionError('lost ACK')
        with patch.object(self.agent,'call',lose_ack), self.assertRaises(ConnectionError):
            self.agent.flush()
        self.assertEqual(len(self.batches[0]),1)
        self.assertEqual(self.agent.queue_status()['pending'],4)
        self.agent = Agent(self.config)
        with patch.object(self.agent,'call',self.accept):
            self.agent.flush()
            self.assertEqual(self.batches[1], self.batches[0])
            visit('late',60.9,user=r'example\READER')
            visit('next-second',61)
            visit('other-browser',60.1,browser='edge')
            visit('other-user',60.1,user=r'EXAMPLE\other')
            visit('other-domain',60.1,url='https://other.example.test/')
            self.agent.flush()
        self.assertEqual({e['event_id'] for e in self.batches[2]},
                         {'next-second','other-browser','other-user','other-domain'})
        self.assertEqual(self.agent.queue_status()['pending'],0)
        self.assertTrue(all('url' not in e['details'] for batch in self.batches for e in batch))

    def test_ack_loss_and_restart_reuse_first_wire_id(self):
        self.write('first')
        self.write('second')
        def lose_ack(path, body):
            self.accept(path, body)
            return {'accepted':['wrong']}
        with patch.object(self.agent,'call',lose_ack), self.assertRaises(ConnectionError):
            self.agent.flush()
        self.assertEqual(self.agent.queue_status()['pending'],2)
        self.agent = Agent(self.config)
        with self.agent.db() as db:
            db.execute("UPDATE outbox SET created=0 WHERE event_id='second'")
        with patch.object(self.agent, 'call', self.accept):
            self.agent.flush()
            self.write('new-envelope')
            self.agent.flush()
        self.assertEqual(self.batches[0],self.batches[1])
        self.assertEqual(len(self.batches),2)
        self.assertEqual(self.agent.queue_status()['pending'],0)

    def test_partial_ack_only_retries_missing_groups_after_restart(self):
        self.write('first');self.write('same-write')
        self.agent.queue('application.started',{'path':'editor.exe'},event_id='process')
        self.agent.queue('file.created',{'path':'report.txt'},event_id='created')
        for malformed in (['first','unknown'],['first','first']):
            with patch.object(self.agent,'call',return_value={'accepted':malformed}),self.assertRaises(ConnectionError):
                self.agent.flush()
            self.assertEqual(self.agent.queue_status()['pending'],4)
        with patch.object(self.agent,'call',return_value={'accepted':['first','process']}),self.assertRaises(ConnectionError):
            self.agent.flush()
        self.agent=Agent(self.config)
        self.assertEqual(self.agent.queue_status()['pending'],1)
        with patch.object(self.agent,'call',self.accept):
            self.agent.flush()
        self.assertEqual([e['event_id'] for e in self.batches[0]],['created'])

    def test_receipts_after_ack_expire_and_isolate_devices(self):
        for stamp, device in [(100, 'a'),(180, 'a'),(180, 'b'),(221, 'a'),
                              (101+event_upload.RECEIPT_SECONDS, 'a')]:
            self.agent.config['device_id'] = device
            with patch('time.time',return_value=stamp), patch.object(self.agent,'call',self.accept):
                self.agent.queue('web.navigation',{'domain':'fixture.test'},occurred=90,event_id='history-repeat')
                self.agent.flush()
        self.assertEqual(len(self.batches),3)

    def test_native_replay_at_capacity_after_restart_and_after_receipt_expiry(self):
        from guarddesk.document_queue import CandidateQueue
        details=dict(source='windows_etw_file_io',path='report.txt',native_open_id=9,
                     process_id=47,evidence='completed_native_read',read_bytes=64)
        observe=CandidateQueue(self.agent)
        def read(queue,when=19.25,**change):
            queue.add({**details,**change},when,'file.opened')
        with patch('guarddesk.document_queue.MAX_PENDING',1), patch('time.time',return_value=100):
            read(observe);observe.flush();read(observe)
            status=observe.flush()
            self.assertEqual((status['pending_document_events'],status['suppressed_candidates_unreported']),(1,0))
            with patch.object(self.agent,'call',self.accept):
                self.agent.flush()
        self.agent=Agent(self.config)
        observe=CandidateQueue(self.agent)
        with patch('time.time',return_value=500), patch.object(self.agent,'call',self.accept):
            read(observe);read(observe,19.26);read(observe,native_open_id=10)
            observe.flush()
            self.assertEqual(self.agent.flush()['sent'],2)
        with patch('time.time',return_value=501+event_upload.RECEIPT_SECONDS), patch.object(self.agent,'call',self.accept):
            read(observe);observe.flush();self.agent.flush()
        self.assertEqual(self.batches[0],self.batches[-1])
        self.assertEqual(len({e['event_id'] for b in self.batches for e in b}),3)
        from guarddesk.store import Store
        from guarddesk import event_storage
        for mode in ('legacy','daily'):
            store=Store(self.config.parent/(mode+'.sqlite3'))
            with store.connect() as db:
                if mode=='daily':event_storage.enable(db,store.path,snapshot_backup=False)
            for batch in self.batches:
                with store.connect() as db:
                    for e in batch:
                        Store.event(db,'device-a',e['kind'],e['severity'],e['details'],e['event_id'],e['occurred'])
            with store.connect() as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM events WHERE device_id='device-a'").fetchone()[0],3)
            self.assertTrue(store.verify()['valid'])

    def test_delayed_verified_reads_share_one_wire_event_across_flush_and_restart(self):
        from guarddesk.document_queue import CandidateQueue
        from guarddesk.file_access import AccessBursts
        details = dict(source='windows_etw_file_io', process_id=47, process_created=45,
                       process_session_id=1, process=r'C:\Office\WINWORD.EXE',
                       process_identity_status='creation_time_checked', path=r'\\domain\share\report.docx',
                       evidence='completed_native_read', interaction='unconfirmed', native_open_id=12)
        def admit(rows):
            queue = CandidateQueue(self.agent)
            burst = AccessBursts(queue.add,clock=lambda:0.)
            for stamp, changes in rows:
                burst.add({**details, **changes}, stamp)
            burst.tick(force=True)
            queue.flush()
        admit([(100.8,{}),(100.2,{'native_open_id':13})])
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush()['sent'],1)
        first = self.batches[0][0]
        self.assertEqual((first['occurred'],first['details']['access_observations'],first['details']['last_access_observed']),
                         (100.2,2,100.8))
        self.agent = Agent(self.config)
        admit([(100.4,{'native_open_id':0,'thread_id':99,'read_bytes':900})])
        with self.agent.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0],0)
        admit([(100.4,{'interaction':'recent_input_foreground'}),(100.4,{'process_session_id':2}),
               (100.4,{'evidence':'completed_native_open'}),(101.1,{})])
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush()['sent'],4)

    def test_legacy_shortcut_backlog_drops_only_ordinary_verified_shell_access(self):
        from os import environ
        base=dict(source='windows_etw_file_io',process=environ['SystemRoot']+r'\explorer.exe',
                  path=r'C:\OneDrive\Desktop\Gemini.LNK',process_identity_status='creation_time_checked',
                  evidence='completed_native_read',process_id=47,native_open_id=3)
        for eid,kind,severity,fields in (
                ('shortcut','file.opened','info',{}),('warning','file.opened','warning',{}),
                ('delete','file.deleted','info',{}),('target','file.opened','info',{'path':r'\\nas\share\report.pdf'}),
                ('security','file.opened','info',{'source':'windows_security'})):
            self.agent.queue(kind,{**base,**fields},severity,event_id=eid)
        with patch.object(self.agent,'call',self.accept):
            self.agent.flush()
        self.assertEqual({e['event_id'] for batch in self.batches for e in batch},{'warning','delete','target','security'})

    def test_cross_second_access_replays_and_partially_overlapping_bursts(self):
        from guarddesk.document_queue import CandidateQueue
        from guarddesk.file_access import AccessBursts
        details = dict(source='windows_etw_file_io', path=r'\\nas\share\document.pdf',
                       process_id=50, process_created=20, process_session_id=1, process='reader.exe',
                       process_identity_status='creation_time_checked', interaction='unconfirmed',
                       evidence='completed_native_read', native_open_id=5)
        def collect(*times):
            queue = CandidateQueue(self.agent)
            burst = AccessBursts(queue.add, retain_seconds=True)
            for number, stamp in enumerate(times):
                burst.add(dict(details, native_open_id=number + 1), stamp)
            burst.tick(force=True)
            queue.flush()
        collect(60.85, 61.05, 61.12)
        collect(61.18)
        with patch.object(self.agent, 'call', self.accept):
            self.assertEqual(self.agent.flush()['sent'], 1)
        self.agent = Agent(self.config)
        collect(60.91)
        collect(61.99, 62.12, 62.24)
        with patch.object(self.agent, 'call', self.accept):
            self.assertEqual(self.agent.flush()['sent'], 1)
        observed = [(e['occurred'], e['details'].get('access_observations')) for batch in self.batches for e in batch]
        self.assertEqual(observed, [(60.85, 3), (62.12, 2)])

    def test_upgrade_consults_later_ack_before_sending_earlier_copy(self):
        base = dict(source='windows_etw_file_io', path='quote.pdf', process='reader.exe', process_id=11,
                    process_created=22, process_session_id=3, process_identity_status='creation_time_checked',
                    interaction='not_assessed', evidence='completed_native_read', native_open_id=1)
        for n in (1,2):
            self.agent.queue('file.opened', dict(base, native_open_id=n), occurred=80.+n/10, event_id=str(n))
        exact = event_upload.evidence_key('file.opened','info',80.2,dict(base,native_open_id=2))
        with self.agent.db() as db:
            import time
            db.execute('INSERT INTO upload_receipts VALUES (?,?,?)',(canonical(['device-a',exact]),'2',time.time()))
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush(), {'sent':0,'pending':False})
        self.assertFalse(self.batches)

    def test_multiple_pending_receipts_send_the_reserved_wire_payload_once(self):
        base=dict(source='windows_etw_file_io', path='report.pdf', native_open_id=1,process_id=10,
                  evidence='completed_native_read')
        with self.agent.db() as db:
            for eid,n in [('alias',2),('original',1)]:
                details=dict(base,native_open_id=n)
                self.agent.queue('file.opened',details,occurred=42,event_id=eid,db=db)
                key=canonical(['device-a',event_upload.evidence_key('file.opened','info',42,details)])
                db.execute('INSERT INTO upload_receipts VALUES (?,?,NULL)',(key,'original'))
            db.execute("UPDATE outbox SET created=0 WHERE event_id='alias'")
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush(),{'sent':1,'pending':False})
        self.assertEqual([e['details']['native_open_id'] for e in self.batches[0]],[1])

    def test_legacy_same_second_batch_reuses_reserved_wire_id_on_retry(self):
        base=dict(source='windows_etw_file_io',process_identity_status='creation_time_checked',
                  process_id=17,process_created=21,process_session_id=1,process=r'C:\PDF\editor.exe',
                  path=r'\\nas\share\quote.pdf',evidence='completed_native_read',interaction='not_assessed',native_open_id=1)
        self.agent.queue('file.opened',base,occurred=40.2,event_id='first')
        self.agent.queue('file.opened',{**base,'native_open_id':2},occurred=40.5,event_id='second')
        exact=event_upload.evidence_key('file.opened','info',40.2,base)
        with self.agent.db() as db:
            db.execute('INSERT INTO upload_receipts VALUES (?,?,NULL)',(canonical(['device-a',exact]),'old-wire'))
        def lose_ack(path,body):
            self.accept(path,body)
            raise ConnectionError('ACK lost')
        with patch.object(self.agent,'call',lose_ack), self.assertRaises(ConnectionError):
            self.agent.flush()
        self.agent=Agent(self.config)
        with patch.object(self.agent,'call',self.accept):
            self.agent.flush()
            self.agent.queue('file.opened',{**base,'native_open_id':0},occurred=40.6,event_id='late')
            self.assertEqual(self.agent.flush()['sent'],0)
        self.assertEqual([[e['event_id'] for e in batch] for batch in self.batches],[['old-wire'],['old-wire']])
        with self.agent.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM upload_receipts WHERE acknowledged IS NULL').fetchone()[0],0)

    def test_security_warning_replay_keeps_record_time_and_distinct_records(self):
        from guarddesk.windows_events import SecurityCollector
        from guarddesk.policy import DEFAULT_POLICY
        collector=SecurityCollector(self.agent,object())
        policy={**DEFAULT_POLICY,'file_audit':{**DEFAULT_POLICY['file_audit'],'enabled':True}}
        with self.agent.db() as db:
            for record,kind in [(1,1102),(1,1102),(2,4660),(2,4660),(3,1102)]:
                collector.ingest(db,dict(event_id=kind,record_id=record,occurred=30.5,data={}),policy)
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush()['sent'],3)
        self.assertEqual({e['occurred'] for e in self.batches[0]},{30.5})
        self.assertEqual({e['details']['record_id'] for e in self.batches[0]},{1,2,3})

    def test_security_records_on_two_devices_do_not_block_each_others_batches(self):
        from guarddesk.policy import DEFAULT_POLICY
        from guarddesk.windows_events import SecurityCollector
        from guarddesk.store import Store
        center = Store(self.config.parent/'windows-center.sqlite3')
        for device in ('device-a','device-b'):
            config = self.config.with_name(device+'.json')
            private_write(config, {'watch': str(config.parent), 'device_id': device})
            agent = Agent(config)
            collector = SecurityCollector(agent,object())
            row = dict(event_id=4688, record_id=99, occurred=224.25, data={'NewProcessName':r'C:\Apps\reader.exe'})
            with agent.db() as db:
                for _ in range(2):
                    collector.ingest(db,row,{**DEFAULT_POLICY,'application_audit':True})
            def post(path,body):
                with center.connect() as db:
                    for e in body['events']:
                        Store.event(db,device,e['kind'],e['severity'],e['details'],e['event_id'],e['occurred'])
                return self.accept(path,body)
            with patch.object(agent,'call',post):
                self.assertEqual(agent.flush(), {'sent':1,'pending':False})
        with center.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM events WHERE kind='application.started'").fetchone()[0],2)

    def test_security_shortcuts_filtered_at_source_and_before_backlog_send(self):
        from os import environ
        from guarddesk.policy import DEFAULT_POLICY
        from guarddesk.windows_events import SecurityCollector
        from test_endpoint_controls import event
        collector = SecurityCollector(self.agent,object())
        shell = environ['SystemRoot']+r'\explorer.exe'
        with self.agent.db() as db:
            for rid, code, mask, image, ext in [(1,4656,'0x120089',shell,'lnk'),(2,4663,'0x1',shell,'LNK'),
                    (3,4663,'0x10001',shell,'lnk'),(4,4663,'0x1',r'C:\Other\explorer.exe','lnk'),
                    (5,4663,'0x1',shell,'pdf')]:
                row = event(rid,code,r'C:\Users\reader\Desktop\report.'+ext,mask)
                row['data']['ProcessName'] = image
                collector.ingest(db,row,DEFAULT_POLICY)
        self.assertEqual(self.agent.queue_status()['pending'],4)
        old = dict(source='windows_security',process=shell,path=r'C:\Docs\doc.LNK',access_mask='0x1',
                   record_id=6,windows_event_id=4663)
        self.agent.queue('file.opened',old,occurred=100,event_id='old')
        self.agent.queue('file.opened',old,'warning',occurred=100,event_id='warning')
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush()['sent'],5)
        self.assertNotIn('old',{e['event_id'] for b in self.batches for e in b})

    def test_replayed_native_reads_writes_and_copies_stay_distinct_by_object(self):
        from guarddesk.document_io import CopyCorrelator
        from guarddesk.document_queue import CandidateQueue
        q=CandidateQueue(self.agent)
        def copy():
            trace=CopyCorrelator(lambda d,t:q.add(d,t))
            sample=dict(pid=85,tid=6,offset=0,bytes=64,status=0,occurred=21.5)
            trace.feed(dict(sample,op='read',open_id=1,path='source.docx'))
            trace.feed(dict(sample,op='write',open_id=2,path='dest.docx'))
        def write(target):
            evidence=dict(source='windows_etw_file_io',path=target,process='editor.exe',process_identity_status='creation_time_checked',
                          process_id=85,native_open_id=2,aggregation='completed_write_burst',written_bytes=64,
                          first_write_observed=21.4,last_write_observed=21.5)
            q.add(evidence,21.5,'file.written')
        for _ in range(300):
            copy();write('dest.docx')
        write('different.docx')
        self.assertEqual((len(q.buffer),q.overflow),(3,0))
        q.flush()
        self.assertEqual(self.agent.queue_status()['pending'],3)
        with patch.object(self.agent,'call',self.accept):
            self.assertEqual(self.agent.flush()['sent'],3)
        self.assertEqual([e['kind'] for e in self.batches[0]].count('file.copy_candidate'),1)

    def test_native_loss_counts_survive_restart_between_reports(self):
        from guarddesk.document_queue import CandidateQueue
        q=CandidateQueue(self.agent)
        with patch('time.time') as stamp, patch('time.monotonic') as clock, patch.object(self.agent,'call',self.accept):
            stamp.return_value=100;clock.return_value=10
            q.trace_gap(3);q.flush();self.agent.flush()
            stamp.return_value=115;clock.return_value=25
            q.trace_gap(4);q.flush()
            self.assertEqual(self.agent.flush()['sent'],0)
            q=CandidateQueue(self.agent)
            q.initialize()
            stamp.return_value=130;clock.return_value=40
            q.trace_gap(5);q.flush()
            stamp.return_value=161;clock.return_value=71
            q.flush();self.agent.flush()
        self.assertEqual([b[0]['details']['native_loss_counter_delta'] for b in self.batches],[3,9])

    def test_overlapping_senders_only_one_posts_and_collection_continues(self):
        other = Agent(self.config)
        self.write('first')
        def during_request(path, body):
            self.assertEqual(other.flush(require_empty=False), {'sent':0,'pending':True})
            other.queue('file.created',{'path':'new'},event_id='second')
            return self.accept(path,body)
        with patch.object(self.agent,'call',during_request), patch.object(other,'call',side_effect=AssertionError):
            self.assertEqual(self.agent.flush(max_batches=1,require_empty=False), {'sent':1,'pending':True})
        with patch.object(other,'call',self.accept):
            other.flush()
        self.assertEqual([b[0]['event_id'] for b in self.batches],['first','second'])

    def test_upgrade_sends_warning_from_old_outbox_first_without_changing_id(self):
        with self.agent.db() as db:
            db.execute('DROP TRIGGER upload_release_reservation')
            db.execute('DROP TABLE upload_receipts')
            db.execute('DROP INDEX outbox_urgent_created')
            for n in range(120):
                self.agent.queue('file.created',{'n':n},db=db)
            self.agent.queue('export.blocked',{},'warning',event_id='old-warning',db=db)
        reopened = Agent(self.config)
        with reopened.db() as db:
            plan = db.execute(f'EXPLAIN QUERY PLAN SELECT 1 FROM outbox WHERE {event_upload.URGENT} LIMIT 1')
            self.assertIn('outbox_urgent_created',str(plan.fetchall()))
        with patch.object(reopened,'call',self.accept):
            reopened.flush()
        self.assertEqual(self.batches[0][0]['event_id'],'old-warning')
        self.assertEqual(sum(map(len,self.batches)),121)

    def test_receipt_cap_never_evicts_an_unconfirmed_observation(self):
        with patch.object(event_upload,'MAX_RECEIPTS',3), patch.object(self.agent,'call',self.accept):
            with self.agent.db() as db:
                db.execute("INSERT INTO upload_receipts VALUES ('reserved','original',NULL)")
            for n in range(5):
                self.agent.queue('file.created',{'n':n})
            self.agent.flush()
        with self.agent.db() as db:
            self.assertEqual(db.execute('SELECT count(acknowledged),count(*) FROM upload_receipts').fetchone(),(3,4))

    def test_copy_in_later_batch_and_upload_phases(self):
        self.write('write')
        with self.agent.db() as db:
            for n in range(101):
                self.agent.queue('file.created', {'n':n},db=db)
        self.write('copy')
        for eid, phase in [('r','response'),('r-copy','response'),('s','started'),('hop1','redirected'),('hop2','redirected')]:
            self.agent.queue('web.upload_'+phase,{'source':'browser_webrequest','upload_id':'flow','phase':phase},
                             occurred=20,event_id=eid)
        with patch.object(self.agent,'call',self.accept):
            self.agent.flush()
        ids = [e['event_id'] for batch in self.batches for e in batch]
        self.assertEqual(len(ids),106)
        self.assertTrue({'write','r','s','hop1','hop2'}.issubset(ids))
        self.assertFalse({'copy','r-copy'}.intersection(ids))

    def test_routine_and_priority_and_paced_backlog_use_real_queue(self):
        with patch('time.monotonic') as clock, patch('random.uniform', side_effect=lambda a,b:b), patch.object(self.agent,'call',self.accept):
            clock.return_value=0
            self.agent.queue('application.started',{})
            self.agent.upload_if_due()
            clock.return_value=115
            self.agent.upload_if_due()
            self.assertFalse(self.batches)
            clock.return_value=120
            self.agent.upload_if_due()
            self.assertEqual(len(self.batches),1)
            with self.agent.db() as db:
                for n in range(251):
                    self.agent.queue('file.created',{'n':n},db=db)
            clock.return_value=125
            self.agent.upload_if_due()
            self.assertEqual(len(self.batches),1)
            clock.return_value=130
            self.agent.queue('agent.audit_gap',{},'warning',event_id='urgent')
            self.agent.upload_if_due()
            self.assertEqual(self.batches[1][0]['event_id'],'urgent')
            self.assertEqual(len(self.batches[1]),100)
            clock.return_value=135
            self.agent.upload_if_due()
            self.assertEqual(len(self.batches),2)
            for now in (140,150):
                clock.return_value=now
                self.agent.upload_if_due()
            self.assertEqual([len(b) for b in self.batches],[1,100,100,52])
            self.assertEqual(self.agent.queue_status()['pending'],0)

    def test_200_simultaneous_starts_scatter_normal_deadlines(self):
        rng = random.Random(73)
        with patch('time.monotonic',return_value=0), patch('random.uniform',rng.uniform):
            deadlines = [event_upload.UploadSchedule().next_batch for _ in range(200)]
        self.assertTrue(all(60<=d<=120 for d in deadlines))
        self.assertEqual(len({int((d-60)//5) for d in deadlines}),12)
