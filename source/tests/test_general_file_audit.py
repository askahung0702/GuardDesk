import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from unittest.mock import Mock
from contextlib import nullcontext
from guarddesk.document_scope import paths,permits
from guarddesk.document_io import ReadObserver,CopyCorrelator
from guarddesk.document_worker import DocumentWorker
from guarddesk.policy import DEFAULT_POLICY
from guarddesk.document_settings import packet
from test_document_native import queue_fixture


class Trace:
    def __init__(self):self.active=False;self.events=[];self.stats={'consumer_result':0,'dropped':0}
    def start_policy(self,policy,watch,runtime=None):self.policy=copy.deepcopy(policy);self.watch=watch;self.active=True
    def stop(self):self.active=False
    def poll(self):events=self.events;self.events=[];return events


class GeneralFileAuditTest(unittest.TestCase):
    def test_successful_open_fallback_and_read_share_one_observation(self):
        records=[];clock=[0];observer=ReadObserver(lambda d,t:records.append(d),clock=lambda:clock[0])
        event={'path':r'C:\Owned\mapped.txt','pid':123,'op':'open','bytes':0,'status':0,'open_id':1}
        observer.feed(event);observer.tick();self.assertFalse(records)
        clock[0]=1;observer.tick()
        self.assertFalse(records)
        clock[0]=1.4
        observer.feed({**event,'op':'read','bytes':64})
        observer.feed({**event,'op':'close'})
        self.assertEqual([d['evidence'] for d in records],['completed_native_read'])
        observer.feed({**event,'open_id':2})
        clock[0]=3;observer.tick()
        self.assertEqual(len(records),1)
        observer.feed({**event,'open_id':2,'op':'close'})
        self.assertEqual(records[1]['evidence'],'completed_native_open')
        self.assertFalse(records[1]['read_confirmed']);self.assertNotIn('read_bytes',records[1])
        observer.feed({**event,'status':5,'open_id':3});observer.feed({**event,'pid':0,'open_id':3})
        observer.gap();clock[0]=5;observer.tick();self.assertEqual(len(records),2)

    def test_pending_opens_are_bounded_and_gaps_do_not_invent_copy(self):
        records=[];observer=ReadObserver(lambda d,t:records.append(d),clock=lambda:0)
        event={'path':r'C:\Owned\mapped.txt','pid':123,'op':'open','bytes':0,'status':0}
        for i in range(5000):observer.feed({**event,'open_id':i})
        self.assertEqual(len(observer.pending),4096);self.assertEqual(observer.pending_overflow,904)
        copies=[];copy=CopyCorrelator(lambda d,t:copies.append(d))
        copy.feed(event);copy.feed({**event,'op':'write','bytes':12,'offset':0,'path':r'C:\Owned\copy.txt'})
        self.assertFalse(copies)

    def test_process_identity_checks_birth_time_and_bounds_queries(self):
        from guarddesk.document_process import ProcessResolver
        resolver=ProcessResolver();image={'born':10,'queried':30,'image':r'C:\Windows\notepad.exe'}
        with patch.object(resolver,'query',return_value=image) as query,patch('guarddesk.document_process.time.time',return_value=30),patch('guarddesk.document_process.time.monotonic',return_value=100):
            self.assertEqual(resolver.resolve({'pid':123,'occurred':20})['process'],image['image'])
            self.assertEqual(resolver.resolve({'pid':123,'occurred':21})['process'],image['image']);self.assertEqual(query.call_count,1)
            self.assertNotIn('process',resolver.resolve({'pid':123,'occurred':9}))
            self.assertNotIn('process',resolver.resolve({'pid':123,'occurred':31}))
            for i in range(100):resolver.resolve({'pid':i+1000,'occurred':20})
            self.assertEqual(query.call_count,64)

    def test_extended_worker_starts_general_companion_once_with_empty_named_rules(self):
        from guarddesk.application_control import ExtendedWorker
        with tempfile.TemporaryDirectory() as d:
            agent=SimpleNamespace(config_path=Path(d)/'config.json',custom_packet=None)
            worker=ExtendedWorker(agent);worker.policy=copy.deepcopy(DEFAULT_POLICY)
            child=SimpleNamespace(policy=None)
            factory=Mock();factory.return_value.start.return_value=child
            with patch('guarddesk.document_worker.DocumentWorker',factory):
                worker.configure_documents();worker.configure_documents()
            factory.assert_called_once();self.assertIs(child.policy,worker.policy)

    def test_google_drive_guid_volume_and_unknown_fixed_drive_do_not_stop_other_volumes(self):
        import ctypes
        from guarddesk.document_io import NativeTrace
        from guarddesk.document_scope import local_device
        guid=r'\Device\Volume{042dcf0d-1a8b-3c45-87b7-1a3469d2a54b}'
        self.assertTrue(local_device(guid));self.assertFalse(local_device(r'\Device\Mup\server\share'))
        targets={'C:':r'\Device\HarddiskVolume3','D:':guid,'E:':r'\Device\OtherVirtualDisk'}
        def query(drive,buffer,size):buffer.value=targets[drive];return len(buffer.value)+1
        kernel=SimpleNamespace(QueryDosDeviceW=Mock(side_effect=query),GetDriveTypeW=Mock(return_value=3))
        trace=object.__new__(NativeTrace);trace.active=False;trace.api=SimpleNamespace(gd_trace_start_filtered=Mock(return_value=0))
        with patch.object(ctypes,'WinDLL',return_value=kernel),patch('guarddesk.process_audit.security_privilege',return_value=nullcontext()):
            trace._start_paths(['C:\\','D:\\','E:\\'],skip_unsupported=True)
        self.assertTrue(trace.active);self.assertEqual(trace.unsupported_volumes,1)
        self.assertEqual(trace.api.gd_trace_start_filtered.call_args.args[1],2)
        self.assertIn((guid,'D:'),trace.mappings)

    def test_general_scope_and_shared_exclusions_require_no_named_documents(self):
        policy={'enabled':True,'scope':'all_local','exclude_paths':[r'C:\Users\{user}\AppData']}
        self.assertEqual(paths(policy,'unused',drives=['C:\\','D:\\']),['C:\\','D:\\'])
        self.assertFalse(permits(r'C:\Users\alice\AppData\x.txt',policy,r'C:\Owned'))
        self.assertTrue(permits(r'C:\Users\alice\Documents\x.txt',policy,r'C:\Owned'))
        policy['scope']='managed'
        self.assertFalse(permits(r'D:\Other\x.txt',policy,r'C:\Owned'))
        self.assertTrue(permits(r'C:\Owned\x.txt',policy,r'C:\Owned'))
        policy['enabled']=False;self.assertEqual(paths(policy,r'C:\Owned'),[])

    def test_default_policy_starts_network_reader_without_mapped_letters(self):
        import ctypes
        from guarddesk.document_io import NativeTrace
        trace=object.__new__(NativeTrace);trace.active=False;trace.api=Mock()
        trace.api.gd_trace_start_smb_filtered.return_value=0
        general=copy.deepcopy(DEFAULT_POLICY['file_audit'])
        with patch('guarddesk.document_scope.fixed_drives',return_value=[]),patch('guarddesk.document_scope.early_exclusions',return_value=[]),patch.object(ctypes,'WinDLL',return_value=Mock()),patch('guarddesk.process_audit.security_privilege',return_value=nullcontext()):
            trace.start_policy(general,'unused')
            self.assertTrue(trace.active)
            self.assertEqual(trace.api.gd_trace_start_smb_filtered.call_args.args[1],0)
            trace.active=False
            trace.start_policy({**general,'enabled':False},'unused')
        trace.api.gd_trace_start_smb_filtered.assert_called_once()
        trace.api.gd_trace_start_filtered.assert_not_called()
        self.assertFalse(trace.active)

    def test_local_and_network_opens_share_policy_queue_and_no_remote_attribute_query(self):
        with tempfile.TemporaryDirectory() as d:
            worker=self.worker(Path(d))
            audit=worker.policy['file_audit'];audit['scope']='all_local'
            audit['exclude_paths']=[r'\\domain\dfs\private']
            document=r'\\domain\dfs\OF\測試.docx'
            nas=r'\\nas\share\empty.pdf'
            local=r'C:\Owned\local.docx'
            with patch('guarddesk.document_io.NativeTrace',Trace),patch('guarddesk.file_access.attributes',side_effect=AssertionError('unexpected attribute lookup')):
                worker.cycle()
                base=dict(pid=123,tid=1,bytes=12,offset=0,status=0,open_id=1,op='read')
                worker.trace.events=[
                    {**base,'path':local},{**base,'path':document},{**base,'path':document},
                    {**base,'path':nas,'op':'open','non_directory_confirmed':True},
                    {**base,'path':nas,'op':'close'},
                    {**base,'path':r'\\nas\share\unconfirmed','op':'open'},
                    {**base,'path':r'\\nas\share\unconfirmed','op':'close'},
                    {**base,'path':r'\\domain\dfs\denied.docx','status':5},
                    {**base,'path':r'\\other\data\failed.pdf','status':0xc0000022},
                    {**base,'path':r'\\domain\dfs\private\x.docx'},
                    {**base,'path':r'\\domain\dfs\private\..\x.docx'},
                    {**base,'path':r'\\nas\IPC$\pipe\x'},
                    {**base,'path':r'\\?\GLOBALROOT\Device\x'},
                    {**base,'path':r'\\nas\share'},
                    {**base,'path':r'\\nas\share\write.docx','op':'write'},
                ]
                worker.cycle()
                with worker.agent.db() as db:rows=[json.loads(r[0]) for r in db.execute('SELECT payload FROM outbox')]
                self.assertEqual([(r['kind'],r['details']['path']) for r in rows],[('file.opened',p) for p in (local,document,nas)])
                self.assertEqual(rows[-1]['details']['evidence'],'completed_native_open')
                self.assertTrue(worker.status()['read']['network_share_opens'])
                self.assertFalse(permits(document,audit,'unused'))
                self.assertFalse(permits(document,{**audit,'scope':'managed'},r'C:\Owned',network_reads=True))

    def test_read_buffers_deduplicate_but_immediate_new_open_is_retained(self):
        events=[];clock=[0];observer=ReadObserver(lambda d,t:events.append(d),clock=lambda:clock[0])
        event={'path':r'C:\Owned\x.txt','pid':123,'op':'read','bytes':12,'status':0,'open_id':1}
        for i in range(20):observer.feed(event)
        observer.feed({**event,'open_id':2})
        self.assertEqual(len(events),2)
        observer.feed({**event,'status':5,'open_id':3});observer.feed({**event,'pid':0});observer.feed({**event,'bytes':0})
        self.assertEqual(len(events),2)
        clock[0]=60;observer.feed(event);self.assertEqual(len(events),2)
        self.assertFalse(events[0]['human_read_confirmed']);self.assertIsNone(events[0]['user'])
        for i in range(5000):observer.feed({**event,'open_id':i+10})
        self.assertLessEqual(len(observer.seen),4096)

    def worker(self,root,rules=None):
        agent=SimpleNamespace(root=root,config_path=root/'config.json',audit_runtime=root/'internal',config={'audit_watch':r'C:\Owned'},custom_packet={'documents':packet(rules or []),'body':{},'busy':False})
        queue_fixture(agent,root)
        worker=DocumentWorker(agent,root);worker.policy=copy.deepcopy(DEFAULT_POLICY);worker.policy['file_audit']['scope']='managed';worker.trusted=True
        # These fixtures isolate scope/type/queue behavior. Session correlation
        # and the real local-pipe boundary have separate interaction tests.
        worker.context=Mock();worker.context.channels={};worker.context.status.return_value={'fresh_samples':1}
        worker.access_filter.context=None
        return worker

    def test_empty_named_rule_collects_reads_and_preserves_base_exclusions(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);worker=self.worker(root)
            worker.policy['file_audit']['exclude_paths']=[r'C:\Owned\excluded']
            with patch('guarddesk.document_io.NativeTrace',Trace),patch('guarddesk.document_sacl.Manager',side_effect=AssertionError('General policy must not create SACL')):
                worker.cycle();self.assertTrue(worker.trace.active)
                base={'pid':123,'tid':10,'op':'read','bytes':1024,'offset':0,'status':0,'open_id':1}
                worker.trace.events=[{**base,'path':r'C:\Owned\x.txt'},{**base,'path':r'C:\Owned\excluded\secret.txt'},{**base,'path':r'D:\Outside\x.txt'}]
                worker.cycle()
                with worker.agent.db() as db:rows=[json.loads(r[0]) for r in db.execute('SELECT payload FROM outbox')]
                self.assertEqual([r['kind'] for r in rows],['file.opened'])
                self.assertEqual(worker.status()['read']['status'],'collecting_native_reads')
                self.assertFalse((root/'document-sacl.sqlite3').exists())
                trace=worker.trace;worker.policy['file_audit']['enabled']=False;worker.cycle()
                self.assertFalse(trace.active);self.assertEqual(worker.status()['read']['status'],'disabled')

    def test_worker_queues_completed_open_without_fabricating_read_or_copy(self):
        with tempfile.TemporaryDirectory() as d:
            worker=self.worker(Path(d));clock=[0]
            with patch('guarddesk.document_io.NativeTrace',Trace):
                worker.cycle();worker.reader.clock=lambda:clock[0]
                worker.trace.events=[{'path':r'C:\Owned\mapped.txt','pid':123,'tid':10,'op':'open','bytes':0,'status':0,'open_id':1,'non_directory_confirmed':True}]
                closes=[dict(item,op='close') for item in worker.trace.events]
                worker.cycle();clock[0]=2;worker.cycle()
                worker.trace.events=closes;worker.cycle()
                with worker.agent.db() as db:rows=[json.loads(r[0]) for r in db.execute('SELECT payload FROM outbox')]
                self.assertEqual([r['kind'] for r in rows],['file.opened'])
                self.assertEqual(rows[0]['details']['evidence'],'completed_native_open')
                self.assertFalse(rows[0]['details']['read_confirmed']);self.assertNotIn('read_bytes',rows[0]['details'])
                self.assertEqual(worker.status()['read']['open_observations'],1)

    def test_long_open_preserves_observed_input_and_gap_drops_unfinished_open(self):
        from guarddesk.file_access import Filter
        context=Mock()
        context.classify.return_value=(None,{'interaction':'recent_input_foreground','_interaction_key':(1,90,1234)})
        filtered=Filter(context)
        clock=[0];rows=[]
        resolver=Mock();resolver.resolve.return_value=dict(process_identity_status='creation_time_checked',
            process_session_id=1,process=r'C:\Apps\Editor.exe',process_created=90)
        def emit(details,occurred):
            self.assertIsNone(filtered.check(details,[],occurred))
            rows.append((details,occurred))
        reader=ReadObserver(emit,clock=lambda:clock[0],resolver=resolver,
                            capture_context=lambda d,t:filtered.capture_open_context(d,[],t))
        base=dict(path=r'C:\Owned\empty.txt',pid=123,status=0,op='open',
                  occurred=100,open_id=1,non_directory_confirmed=True)
        reader.feed(base);clock[0]=1.5;reader.tick()
        context.classify.return_value=('context_unavailable',None)
        clock[0]=30;reader.feed(dict(base,op='close'))
        self.assertEqual(len(rows),1)
        self.assertEqual((rows[0][0]['interaction'],rows[0][0]['evidence'],rows[0][1]),
                         ('recent_input_foreground','completed_native_open',100))
        reader.feed(dict(base,open_id=2));clock[0]=32;reader.tick();reader.gap()
        reader.feed(dict(base,open_id=2,op='close'));self.assertEqual(len(rows),1)

    def test_dfs_pdf_shell_opens_are_counted_before_upload_in_both_modes(self):
        import os
        from guarddesk.file_access import ALL_ACCESSES
        shell=os.path.join(os.environ['SystemRoot'],'explorer.exe')
        programs={12301:shell,12302:r'C:\Apps\PDFXEdit.exe',12303:r'C:\Tools\explorer.exe'}
        for full_access in (False,True):
            with self.subTest(full_access=full_access),tempfile.TemporaryDirectory() as temporary:
                worker=self.worker(Path(temporary))
                clock=[0.]
                worker.access_bursts.clock=lambda:clock[0]
                audit=worker.policy['file_audit'];audit['scope']='all_local'
                if full_access:audit['exclude_paths'].append(ALL_ACCESSES)
                worker.access_filter.context=worker.context
                def classify(details,occurred,seconds):
                    if details['process_id']==12303:
                        return None,{'interaction':'recent_input_foreground','_interaction_key':(1,90,1234)}
                    return 'context_unavailable',None
                worker.context.classify.side_effect=classify
                def identity(event):
                    return dict(process_identity_status='creation_time_checked',process_created=90,
                                process_session_id=1,process=programs[event['pid']])
                base=dict(path=r'\\domain\dfs\OF\sample.pdf',op='open',status=0,bytes=0,
                          occurred=100.,tid=11,non_directory_confirmed=True)
                with patch('guarddesk.document_io.NativeTrace',Trace),patch('guarddesk.document_process.ProcessResolver.resolve',side_effect=identity):
                    worker.cycle()
                    for n in range(4):
                        item=dict(base,pid=12301,open_id=n+1)
                        worker.trace.events.extend([item,dict(item,op='close')])
                    editor=dict(base,pid=12302,open_id=5)
                    worker.trace.events.extend([editor,dict(editor,op='read',bytes=512),dict(editor,op='close')])
                    worker.cycle()
                    def rows():
                        with worker.agent.db() as db:
                            return [json.loads(row[0])['details'] for row in db.execute('SELECT payload FROM outbox ORDER BY rowid')]
                    clock[0]+=1;worker.cycle()
                    first=rows();self.assertEqual(len(first),1)
                    self.assertEqual((first[0]['process'],first[0]['evidence']),(programs[12302],'completed_native_read'))
                    if not full_access:self.assertEqual(first[0]['interaction'],'unconfirmed')
                    self.assertEqual(worker.status()['read']['filtered_access'],{'shell_open_without_read':4})
                    preview=dict(base,pid=12301,open_id=6)
                    other=dict(base,pid=12303,open_id=7)
                    worker.trace.events=[preview,dict(preview,op='read',bytes=256),dict(preview,op='close'),other,dict(other,op='close')]
                    worker.cycle()
                    clock[0]+=1;worker.cycle()
                    result=rows()
                    self.assertCountEqual([d['process'] for d in result],[programs[12302],shell,programs[12303]])
                    self.assertEqual(next(d for d in result if d['process']==shell)['read_bytes'],256)
                    self.assertTrue(all('_interaction_key' not in d for d in result))

    def test_unconfirmed_repeats_across_polls_and_metadata_reach_real_outbox_once(self):
        from guarddesk.file_access import ALL_ACCESSES
        with tempfile.TemporaryDirectory() as temporary:
            worker=self.worker(Path(temporary))
            worker.policy['file_audit']['scope']='all_local'
            worker.policy['file_audit']['exclude_paths'].append(ALL_ACCESSES)
            clock=[0.]
            worker.access_bursts.clock=lambda:clock[0]
            path=r'\\domain\share\report.docx'
            def identity(event):
                return dict(process_identity_status='creation_time_checked',process_session_id=1,
                            process_created=45,process=r'C:\Office\WINWORD.EXE')
            def read(number,target,stamp):
                return dict(path=target,pid=12301,op='read',status=0,bytes=90,open_id=number,occurred=stamp)
            metadata=r'C:\Users\LAB01\OneDrive - Company\Folder:${3D0CE612-FDEE-43f7-8ACA-957BEC0CCBA0}.Metadata'
            with patch('guarddesk.document_io.NativeTrace',Trace),patch('guarddesk.document_process.ProcessResolver.resolve',side_effect=identity):
                worker.cycle()
                worker.trace.events=[read(1,path,100.),read(10,metadata,100.)]
                worker.cycle();clock[0]=.4
                worker.trace.events=[read(2,path,100.15),read(3,path,100.3),read(11,metadata,100.3)]
                worker.cycle();clock[0]=1.
                worker.trace.events=[read(4,path,101.)];worker.cycle()
                clock[0]=2.;worker.cycle()
                self.assertEqual(worker.status()['read']['filtered_access']['shell_metadata_stream'],2)
            with worker.agent.db() as db:
                queued=db.execute('SELECT payload,created FROM outbox ORDER BY rowid').fetchall()
            self.assertEqual([r[1] for r in queued],[100.,101.])
            rows=[json.loads(r[0]) for r in queued]
            self.assertTrue(all(r['details']['path']==path and r['kind']=='file.opened' for r in rows))
            self.assertEqual(rows[0]['details']['access_observations'],3)
            self.assertEqual(rows[0]['details']['last_access_observed'],100.3)
            self.assertNotIn('access_observations',rows[1]['details'])

    def test_bursts_preserve_process_session_path_evidence_and_input_boundaries(self):
        from guarddesk.file_access import AccessBursts
        rows=[]
        burst=AccessBursts(lambda d,t,kind: rows.append((dict(d),t)),clock=lambda:0.)
        base=dict(source='windows_etw_file_io',process_id=10,process_created=1,process_session_id=2,process='writer.exe',
                  process_identity_status='creation_time_checked',path='report.docx',native_open_id=1,
                  evidence='completed_native_open',interaction='not_assessed')
        burst.add(base,100.)
        for i,change in enumerate([{},dict(process_created=2),dict(process_session_id=3),dict(path='Report.docx'),
                                   dict(evidence='completed_native_read'),dict(interaction='recent_input_foreground'),
                                   dict(process_identity_status='unavailable_or_process_replaced')]):
            burst.add(dict(base,**change,native_open_id=i+2),100.1+i/10)
        burst.tick(force=True)
        self.assertEqual(len(rows),7)
        summaries=[d for d,_ in rows if 'access_observations' in d]
        self.assertEqual([(d['access_observations'],d['evidence']) for d in summaries],[(2,'completed_native_open')])
        self.assertEqual(len(burst.pending),0)

    def test_explorer_desktop_shortcuts_do_not_enter_outbox_but_targets_do(self):
        from os import environ
        from guarddesk.file_access import ALL_ACCESSES
        shell = environ['SystemRoot'] + r'\explorer.exe'
        desktop = r'C:\Users\AU\OneDrive - Company\桌面'
        target = r'\\domain\share\report.pdf'
        for rules in ([], [ALL_ACCESSES]):
            with self.subTest(rules=rules), tempfile.TemporaryDirectory() as tmp:
                worker = self.worker(Path(tmp))
                worker.policy['file_audit'].update(scope='all_local', exclude_paths=rules)
                clock = [0.]
                worker.access_bursts.clock = lambda: clock[0]
                def identity(event):
                    return dict(process_identity_status='creation_time_checked', process_created=45,
                                process_session_id=1, process=shell if event['pid']==101 else r'C:\Tools\explorer.exe')
                def read(path, stamp, n, pid=101):
                    return dict(path=path, occurred=stamp, open_id=n, op='read', pid=pid, status=0, bytes=64)
                with patch('guarddesk.document_io.NativeTrace', Trace), patch('guarddesk.document_process.ProcessResolver.resolve', side_effect=identity):
                    worker.cycle()
                    for second in (100,101):
                        worker.trace.events = [read(desktop+'\\'+name, second+i/100, second*10+i)
                                               for i,name in enumerate(['Gemini.lnk','LINE WORKS.LNK']*2)]
                        worker.cycle()
                        clock[0] += 1
                    worker.trace.events = [read(target,102,11),read(desktop+r'\document.lnk.pdf',102,12),
                                           read(desktop+r'\Gemini.lnk',102,13,pid=202)]
                    worker.cycle()
                    clock[0] += 1
                    worker.cycle()
                with worker.agent.db() as db:
                    rows = [json.loads(row[0])['details'] for row in db.execute('SELECT payload FROM outbox')]
                self.assertCountEqual([(d['path'],d['process']) for d in rows],
                                      [(target,shell),(desktop+r'\document.lnk.pdf',shell),(desktop+r'\Gemini.lnk',r'C:\Tools\explorer.exe')])
                self.assertEqual(worker.status()['read']['filtered_access']['shell_shortcut'],8)

    def test_profiles_root_checked_locally_and_only_named_metadata_stream_filtered(self):
        from guarddesk.file_access import Filter,excluded_event
        from os import environ
        root=environ.get('SystemDrive','C:')+r'\Users'
        stream=':${3D0CE612-FDEE-43F7-8ACA-957BEC0CCBA0}.Metadata'
        def skip(path,kind='file.opened'):
            return excluded_event(kind,'info',{'path':path},[])
        self.assertTrue(skip(root+r'\sample'+stream+':$DATA'))
        for target in (root+r'\sample.Metadata',root+r'\sample:note.Metadata',root+r'\sample'+stream+'.docx'):
            self.assertFalse(skip(target))
        self.assertFalse(skip(root+r'\sample'+stream,'file.written'))
        with patch('guarddesk.file_access.attributes',return_value=0x10) as attributes:
            self.assertEqual(Filter().check(dict(path=root,evidence='completed_native_read'),[]),'directory')
            self.assertIsNone(Filter().check(dict(path=r'\\server\share\report.docx',evidence='completed_native_read'),[]))
            attributes.assert_called_once_with(root)

    def test_changing_exclusions_restarts_native_filter_and_paused_policy_stops_trace(self):
        with tempfile.TemporaryDirectory() as d:
            worker=self.worker(Path(d))
            with patch('guarddesk.document_io.NativeTrace',Trace):
                worker.cycle();old=worker.trace
                worker.policy['file_audit']['exclude_paths']=[r'C:\Owned\newly-excluded'];worker.cycle()
                self.assertFalse(old.active);self.assertEqual(worker.trace.policy['exclude_paths'],[r'C:\Owned\newly-excluded'])
                with patch('guarddesk.custom_settings.compatibility_modules',return_value=['security_file_events']):worker.cycle()
                self.assertIsNone(worker.trace);self.assertEqual(worker.status()['read']['status'],'compatibility_paused')

    def test_worker_filters_background_and_directories_but_keeps_interactive_empty_file(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            worker=self.worker(Path(d));clock=[0]
            def identity(event):
                return {'process_identity_status':'creation_time_checked','process_session_id':0 if event['pid']==9000 else 1,'process':r'C:\Apps\editor.exe'}
            with patch('guarddesk.document_io.NativeTrace',Trace),patch('guarddesk.document_process.ProcessResolver.resolve',side_effect=identity),patch('guarddesk.file_access.attributes',return_value=0x10):
                worker.cycle();worker.reader.clock=lambda:clock[0]
                base={'tid':10,'op':'open','bytes':0,'status':0}
                worker.trace.events=[{**base,'pid':9000,'open_id':1,'path':r'C:\Owned\service.txt'},
                    {**base,'pid':9001,'open_id':2,'path':r'C:\Owned\DOCUME~1'},
                    {**base,'pid':os.getpid(),'open_id':3,'path':r'C:\Owned\self.txt'},
                    {**base,'pid':9001,'open_id':4,'path':r'C:\Owned\empty.txt','non_directory_confirmed':True}]
                closes=[dict(item,op='close') for item in worker.trace.events]
                worker.cycle();clock[0]=2;worker.cycle()
                worker.trace.events=closes;worker.cycle()
                with worker.agent.db() as db:rows=[json.loads(r[0]) for r in db.execute('SELECT payload FROM outbox')]
                self.assertEqual([r['details']['path'] for r in rows],[r'C:\Owned\empty.txt'])
                self.assertFalse(rows[0]['details']['read_confirmed'])
                self.assertEqual(worker.status()['read']['filtered_access'],{'noninteractive_service':1,'directory':1,'collector_self':1})

    def test_native_gap_discards_mixed_batch_and_persists_gap_instead_of_false_copy(self):
        with tempfile.TemporaryDirectory() as d:
            worker=self.worker(Path(d))
            with patch('guarddesk.document_io.NativeTrace',Trace):
                worker.cycle()
                event={'path':r'C:\Owned\source.txt','pid':123,'op':'read','bytes':32,'offset':0,'status':0,'open_id':1}
                worker.trace.events=[event,{**event,'op':'write','path':r'C:\Owned\target.txt'}]
                worker.trace.stats['dropped']=1;worker.cycle()
                with worker.agent.db() as db:rows=[json.loads(r[0]) for r in db.execute('SELECT payload FROM outbox')]
                self.assertEqual([r['kind'] for r in rows],['agent.audit_gap'])


if __name__=='__main__':unittest.main()
