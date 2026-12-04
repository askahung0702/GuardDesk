"""Exercise the document list and CSV against temporary SQLite stores, without HTTP."""
import csv
import io
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlencode

from guarddesk import audit_reports, audit_search, audit_search_index, audit_sort, event_storage
from guarddesk.server import APIError, Handler
from guarddesk.store import Store


class DocumentAccessViewTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store(Path(directory.name) / 'audit.sqlite3')
        self.handler = object.__new__(Handler)
        self.handler.session = Mock(return_value={'username':'fixture', 'role':'admin', 'token':'fixture'})
        self.handler.server = SimpleNamespace(search_index=SimpleNamespace(request=Mock(), error=''),
                                             event_search_slots=threading.Semaphore(1),
                                             event_search_registry=audit_search.Registry())

    def query(self, csv_export=False, **filters):
        route = '/api/events.csv' if csv_export else '/api/events'
        self.handler.path = route + '?' + urlencode({'category':'documents', 'device':'LAB01', **filters})
        with self.store.connect() as db:
            value = self.handler.route(db, 'GET', route, {})[0]
        if csv_export:
            return list(csv.DictReader(io.StringIO(value.decode('utf-8-sig'))))
        return value

    def record(self, db, name, kind, **details):
        Store.event(db, 'LAB01', kind, 'info', details, event_id=name, occurred=100)

    def index_paths(self):
        while audit_sort.index_batch(self.store):
            pass

    def test_mixed_history_new_reads_search_pages_and_csv(self):
        editor = r'C:\Windows\SysWOW64\Viewer.exe'
        document = r'\\domain\dfs\Documents\一般文件0923.pdf'
        with self.store.connect() as db:
            self.record(db, 'exe', 'file.opened', process=editor, path=r'C:\Users\LAB01\SampleTools\SampleTool.exe')
            self.record(db, 'pdf', 'file.opened', process=editor, path=document)
            self.record(db, 'request', 'file.open_requested', source_path=r'\\domain\dfs\Setup.EXE')
            self.record(db, 'copy', 'file.copy_candidate', source_path=r'C:\Docs\Setup.exe')
            self.record(db, 'start', 'application.started', path=r'C:\Docs\Setup.exe')
        with self.store.connect() as db:
            event_storage.enable(db, self.store.path)
        with self.store.connect() as db:
            self.record(db, 'exe-pid', 'file.opened', process_id=5436, path=r'C:\Downloads\GuardDesk-MIS-Remote-0.4.124.ExE')
            self.record(db, 'docx', 'file.opened', source_path=r'C:\tools.exe\report.EXE.docx', process_id=34188)
            self.record(db, 'upload', 'web.upload_started', source_path=r'C:\Docs\Setup.exe')
            self.record(db, 'unknown', 'file.opened', url='https://host/file.exe', process=editor)
            self.record(db, 'no-extension', 'file.opened', path=r'C:\Public\README', process=editor)

        visible = ['no-extension','unknown','upload','docx','copy','pdf']
        for indexed in (False, True):
            if indexed:
                self.index_paths()
                while audit_search_index.index_batch(self.store):
                    pass
            with self.subTest(indexed=indexed):
                page = self.query(limit=2, cursor_mode=1)
                collected = [e['event_id'] for e in page['items']]
                while page['has_more']:
                    page = self.query(limit=2, cursor_mode=1, cursor=page['next_cursor'])
                    collected.extend(e['event_id'] for e in page['items'])
                self.assertEqual(collected, visible)
                self.assertEqual(self.query()['total'], len(visible))
                rows = self.query(kind='file.opened', direction='asc', sort='occurred', start=90, end=110)['items']
                self.assertEqual([r['event_id'] for r in rows], ['pdf','docx','unknown','no-extension'])
                csv_rows = self.query(csv_export=True, kind='file.opened', q='Viewer.exe')
                self.assertEqual([r['source_path'] for r in csv_rows], [r'C:\Public\README','',document])
                self.assertEqual(self.query(q='SampleTool')['total'], 0)
                self.assertEqual(self.query(category='', q='SampleTool')['total'], 1)
                apps = self.query(category='applications')
                self.assertEqual(apps['total'], 4)
                self.assertEqual([(r['event_id'], r['kind']) for r in apps['items']], [
                    ('exe-pid', 'file.opened'), ('start', 'application.started'),
                    ('request', 'file.open_requested'), ('exe', 'file.opened')])
                self.assertEqual(self.query(category='applications', kind='application.started')['total'], 1)
                self.assertEqual(self.query(category='applications', kind='file.copy_candidate')['total'], 0)
                self.assertEqual(self.query(category='applications', q='SampleTool')['total'], 1)
                csv_apps = self.query(csv_export=True, category='applications', kind='file.opened')
                self.assertEqual([row['source_path'].split('\\')[-1] for row in csv_apps],
                                 ['GuardDesk-MIS-Remote-0.4.124.ExE', 'SampleTool.exe'])
                first = self.query(category='applications', cursor_mode=1, limit=2)
                second = self.query(category='applications', cursor_mode=1, limit=2, cursor=first['next_cursor'])
                self.assertEqual(first['items'] + second['items'], apps['items'])
                self.assertFalse(second['has_more'])
        sorted_docs = self.query(sort='path', direction='asc')['items']
        self.assertCountEqual([r['event_id'] for r in sorted_docs], visible)
        filters = dict(category='applications', sort='path', direction='asc', start=90, end=110)
        sorted_apps = self.query(**filters)['items']
        self.assertCountEqual([r['event_id'] for r in sorted_apps], ['exe', 'exe-pid', 'start', 'request'])
        self.assertEqual([r['id'] for r in sorted_apps], [int(r['id']) for r in self.query(csv_export=True, **filters)])
        self.assertEqual(self.query(category='applications', device='different-device')['total'], 0)
        while audit_reports.index_batch(self.store):
            pass
        report = self.query(category='', file_action='opened')
        self.assertEqual(report['total'], 6)
        self.assertIn('exe', [r['event_id'] for r in report['items']])
        self.assertTrue(self.store.verify()['valid'])

    def test_windows_program_images_are_classified_by_final_suffix(self):
        with self.store.connect() as db:
            for suffix in ('EXE', 'com', 'scr', 'DLL', 'sys', 'OcX', 'cpl'):
                self.record(db, suffix, 'file.opened', path='C:\\bin\\sample.' + suffix)
            self.record(db, 'compound', 'file.opened', path=r'C:\bin.exe\sample.exe.pdf')
            self.record(db, 'unc', 'file.open_requested', path=r'\\nas\share\出勤表.xlsx')
        for indexed in (False, True):
            if indexed:
                self.index_paths()
            with self.subTest(indexed=indexed):
                self.assertEqual([r['event_id'] for r in self.query()['items']], ['unc', 'compound'])
                self.assertEqual([r['event_id'] for r in self.query(category='applications')['items']], ['EXE'])

    def test_historical_property_streams_excluded_from_documents_and_csv(self):
        stream=r'C:\Users\LAB01\OneDrive - Company\Folder:${3D0CE612-FDEE-43f7-8ACA-957BEC0CCBA0}.Metadata'
        with self.store.connect() as db:
            self.record(db,'property','file.opened',path=stream)
            self.record(db,'legacy','file.open_requested',source_path=stream+':$DATA')
            self.record(db,'ordinary','file.opened',path=r'C:\Work\business.Metadata')
            self.record(db,'write','file.written',path=stream)
            Store.event(db,'LAB01','file.opened','warning',{'path':stream},event_id='warning',occurred=100)
        for indexed in (False,True):
            if indexed:self.index_paths()
            self.assertEqual([r['event_id'] for r in self.query()['items']],['warning','write','ordinary'])
            self.assertEqual(len(self.query(csv_export=True)),3)
            self.assertEqual(self.query(category='')['total'],5)

    def test_historical_shortcuts_leave_document_list_and_csv_without_hiding_alerts(self):
        shortcut = r'C:\Users\AU\OneDrive - Company\桌面\Gemini.LnK'
        with self.store.connect() as db:
            self.record(db,'shortcut','file.opened',path=shortcut)
            self.record(db,'legacy','file.open_requested',source_path=shortcut)
            self.record(db,'actual','file.opened',path=r'\\dfs\share\Gemini.lnk.pdf')
            self.record(db,'write','file.written',path=shortcut)
            Store.event(db,'LAB01','file.opened','warning',{'path':shortcut},event_id='warn',occurred=100)
        for indexed in (False,True):
            if indexed:self.index_paths()
            self.assertCountEqual([r['event_id'] for r in self.query()['items']],['actual','write','warn'])
            self.assertEqual(len(self.query(csv_export=True)),3)
            self.assertEqual(self.query(category='')['total'],5)

    def test_large_unindexed_range_waits_without_decoding_history(self):
        with self.store.connect() as db:
            event_storage.enable(db, self.store.path)
        with self.store.connect() as db:
            for number in range(80):
                self.record(db, 'exe-'+str(number), 'file.opened', path=r'C:\Tools\APP.EXE')
            self.record(db, 'kept', 'file.opened', path=r'\\nas\share\report.pdf')
        with patch.object(event_storage.Reader, 'value', side_effect=AssertionError('decoded unindexed history')):
            self.assertTrue(self.query()['search_pending'])
            self.assertTrue(self.query(category='applications')['search_pending'])
            self.assertEqual(self.query(category='applications', kind='application.started')['total'], 0)
            with self.assertRaises(APIError) as exc:
                self.query(csv_export=True)
            self.assertEqual(exc.exception.status, 409)
        self.index_paths()
        with self.store.connect() as db:
            kept_id = db.execute("SELECT id FROM event_headers WHERE event_id='kept'").fetchone()[0]
        original = event_storage.Reader.value
        def only_visible(reader, identifier, field):
            self.assertEqual(identifier, kept_id, 'indexed executable payload was decoded')
            return original(reader, identifier, field)
        with patch.object(event_storage.Reader, 'value', only_visible):
            self.assertEqual([r['event_id'] for r in self.query()['items']], ['kept'])
            self.assertEqual(len(self.query(csv_export=True)), 1)
