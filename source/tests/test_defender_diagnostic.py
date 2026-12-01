"""Exercise the broker's fixed Defender channel using synthetic Windows event XML."""
import json
import io
import re
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from guarddesk import defender_diagnostic as diagnostics
from guarddesk.windows_events import parse_event


TARGET = r'C:\Program Files\GuardDeskPilot\USBControl\GuardDesk.exe'
BASE = 1780000000
FIRST = '{05bfbcb7-fa41-4f76-96db-c45a2cf87b7c}'
SECOND = '{93725e3d-773a-49c7-b847-38de007794e7}'


def xml_record(rid, event_id, fields, when=None):
    root = ET.Element('Event', xmlns='http://schemas.microsoft.com/win/2004/08/events/event')
    system = ET.SubElement(root, 'System')
    ET.SubElement(system, 'Provider', Name=diagnostics.PROVIDER)
    ET.SubElement(system, 'Channel').text = diagnostics.CHANNEL
    ET.SubElement(system, 'EventRecordID').text = str(rid)
    ET.SubElement(system, 'EventID').text = str(event_id)
    stamp = datetime.fromtimestamp(BASE + rid if when is None else when, timezone.utc)
    ET.SubElement(system, 'TimeCreated', SystemTime=stamp.isoformat())
    data = ET.SubElement(root, 'EventData')
    for name, value in fields.items():
        ET.SubElement(data, 'Data', Name=name).text = value
    return parse_event(ET.tostring(root))


def quarantine(rid, path=TARGET, **fields):
    data = {'Path': 'file:_' + path, 'Threat ID': '2147483650', 'Detection ID': FIRST,
            'Action ID': '2', 'Error Code': '0x00000000'}
    return xml_record(rid, 1117, {**data, **fields})


def restore(rid, **fields):
    return xml_record(rid, 1009, {'Resources': 'file: ' + TARGET, 'Threat ID': '2147483650', **fields})


def view(status='ok', quarantined=0, restored=0, seen=None):
    return {'read_status': status, 'quarantined_at': quarantined, 'restored_at': restored,
            'last_restore_seen_at': restored if seen is None else seen}


class SyntheticLog:
    def __init__(self):
        self.events = []
        self.queries = []
        self.error = False

    def read(self, query, limit):
        self.queries.append((query, limit))
        if diagnostics.PREDICATE not in query or limit > diagnostics.PAGE_SIZE + 1:
            raise AssertionError('Unexpected channel filter or unbounded query')
        if self.error:
            raise OSError('Synthetic access denied')
        events = [row for row in self.events if row['event_id'] in (1117, 1009)]
        cursor = re.search(r'EventRecordID([=>])(\d+)', query)
        if cursor:
            operator, value = cursor[1], int(cursor[2])
            if operator == '=':
                return [row for row in events if row['record_id'] == value][:limit]
            return [row for row in events if row['record_id'] > value][:limit]
        window = int(re.search(r'timediff\(@SystemTime\) <= (\d+)', query)[1])
        return [row for row in events if (BASE + 5000 - row['occurred']) * 1000 <= window][:limit]


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.log = SyntheticLog()
        self.clock = 100.0
        self.factory = self.enterContext(patch.object(diagnostics, 'EventLog', return_value=self.log))
        self.enterContext(patch('guarddesk.update_native.folder', return_value=PureWindowsPath(TARGET).parents[1]))
        self.enterContext(patch.object(diagnostics.time, 'monotonic', side_effect=lambda: self.clock))
        self.enterContext(patch.object(diagnostics.time, 'time', return_value=BASE + 5000))
        self.observer = diagnostics.DefenderDiagnostic(self.root)

    def poll(self):
        self.clock += diagnostics.POLL_SECONDS
        return self.observer.snapshot()

    def test_confirmed_actions_survive_exit_zero_restore_and_restart(self):
        self.log.events = [
            quarantine(10, Path='file:_'+TARGET+'; process: pid:7799', **{'Process Name': 'other.exe'}),
            restore(11),
        ]
        actual = self.poll()
        self.assertEqual(actual, view('ok', BASE + 10, BASE + 11))
        self.factory.assert_called_once_with(diagnostics.CHANNEL, (1117, 1009))
        saved = self.observer.path.read_text(encoding='utf-8')
        for private in (TARGET, 'other.exe', 'pid:7799'):
            self.assertNotIn(private, saved)
        self.observer = diagnostics.DefenderDiagnostic(self.root)
        self.log.error = True
        self.assertEqual(self.poll(), {**actual, 'read_status': 'unknown'})
        self.log.error = False
        self.assertEqual(self.poll(), actual)
        self.log.events.append(quarantine(13, **{'Detection ID': SECOND}))
        self.assertEqual(self.poll(), view('ok', BASE + 13, seen=BASE + 11))

    def test_only_exact_file_resource_and_successful_quarantine(self):
        excluded = [
            'process: '+TARGET, r'file:_C:\Temp\GuardDesk.exe', TARGET+'.old', TARGET+':other',
            'containerfile:'+TARGET, TARGET+';second-name.exe', TARGET+r'\data',
            TARGET.replace('USBControl', 'Updater'), TARGET.replace('USBControl', r'Other\..\USBControl')
        ]
        self.log.events = [quarantine(i+1, Path=value, **{'Process Name': TARGET}) for i, value in enumerate(excluded)]
        self.log.events.extend([quarantine(20, **{'Error Code': '0x80070005'}), quarantine(21, **{'Action ID': '3'}),
                                xml_record(22, 1116, {'Path': TARGET}), xml_record(23, 1010, {'Path': TARGET})])
        self.assertEqual(self.poll(), view())
        self.log.events.append(quarantine(24, Path='registry: HKLM\\Other;\nfile:_\\\\?\\'+TARGET.swapcase()))
        self.assertEqual(self.poll()['quarantined_at'], BASE + 24)

    def test_ambiguous_errors_or_failed_restore_cannot_clear_isolation(self):
        for key in ('Action ID', 'Error Code'):
            with self.subTest(key=key):
                self.log.events.append(quarantine(len(self.log.events)+1, **{key: ''}))
                self.assertEqual(self.poll(), view('unknown'))
        self.log.events.extend([quarantine(3), restore(4, **{'Error Code': '0x80070005'})])
        self.assertEqual(self.poll(), view('unknown', BASE + 3))

    def test_restore_correlates_file_threat_and_detection(self):
        self.log.events = [restore(1), quarantine(2), restore(3, Resources=TARGET+'.different'),
                           restore(4, **{'Threat ID': '100'}), restore(5, **{'Detection ID': SECOND})]
        self.assertEqual(self.poll()['restored_at'], 0)
        self.log.events.append(restore(6, **{'Threat ID': '', 'Detection ID': ''}))
        self.assertEqual(self.poll()['read_status'], 'unknown')
        self.log.events.append(restore(7, **{'Threat ID': '', 'Detection ID': FIRST}))
        self.assertEqual(self.poll()['restored_at'], BASE + 7)

    def test_backlog_pagination_replay_and_throttle(self):
        self.log.events = [quarantine(i, path=r'C:\Temp\unrelated') for i in range(1, diagnostics.PAGE_SIZE+1)]
        self.log.events.append(quarantine(100))
        first = self.poll()
        self.assertEqual(first['read_status'], 'unknown')
        count = len(self.log.queries)
        self.assertEqual(self.observer.snapshot(), first)
        self.assertEqual(len(self.log.queries), count)
        self.observer = diagnostics.DefenderDiagnostic(self.root)
        complete = self.poll()
        self.assertEqual(complete['quarantined_at'], BASE + 100)
        self.assertEqual(complete['read_status'], 'ok')
        self.assertEqual(self.poll(), complete)

    def test_duplicate_1117_one_detection_and_vendor_1009_without_detection_id(self):
        self.log.events = [quarantine(10), quarantine(12), restore(13)]
        self.assertEqual(self.poll(), view('ok', BASE + 12, BASE + 13))

    def test_different_detection_ids_same_threat_do_not_share_a_restore(self):
        self.log.events = [quarantine(10), quarantine(11, **{'Detection ID': SECOND}), restore(12)]
        self.assertEqual(self.poll(), view('unknown', BASE + 11, seen=BASE + 12))
        self.observer = diagnostics.DefenderDiagnostic(self.root)
        self.assertEqual(self.poll(), view('unknown', BASE + 11, seen=BASE + 12))

    def test_a_b_a_threat_recurrence_preserves_first_unresolved_a(self):
        third = '{18307e0a-3ed0-4901-b9d0-37506978c32c}'
        self.log.events = [quarantine(10), quarantine(11, **{'Detection ID': SECOND, 'Threat ID': '222'}),
                           quarantine(12, **{'Detection ID': third}), restore(13)]
        self.assertEqual(self.poll(), view('unknown', BASE + 12, seen=BASE + 13))

    def test_orphan_1009_is_observed_without_claiming_latest_quarantine_restored(self):
        self.log.events = [restore(20)]
        self.assertEqual(self.poll(), view(seen=BASE + 20))

    def test_overflow_in_pending_detection_ids_disables_ambiguous_fallback(self):
        self.log.events = [quarantine(i, **{'Detection ID': f'12345678-1234-4234-8234-{i:012d}'})
                           for i in range(1, diagnostics.MAX_PENDING + 2)]
        self.log.events.append(restore(40))
        self.assertEqual(self.poll(), view('unknown', BASE + diagnostics.MAX_PENDING + 1, seen=BASE + 40))

    def test_log_reset_reused_record_id_and_rotated_restore(self):
        self.log.events = [quarantine(30)]
        self.poll()
        self.log.events = [xml_record(30, 1117, {'Path': 'file:C:\\Temp\\x'}, BASE + 40)]
        self.assertEqual(self.poll(), view('unknown', BASE + 30))
        self.log.events.append(restore(50))
        self.assertEqual(self.poll(), view('unknown', BASE + 30, seen=BASE + 50))
        self.log.events.append(restore(51, **{'Detection ID': FIRST}))
        self.assertEqual(self.poll(), view('ok', BASE + 30, BASE + 51))

    def test_gap_without_a_known_target_does_not_leave_reader_permanently_unknown(self):
        self.log.events = [quarantine(10, path=r'C:\Other.exe')]
        self.assertEqual(self.poll(), view())
        self.log.events = []
        self.assertEqual(self.poll(), view('unknown'))
        self.assertEqual(self.poll(), view())

    def test_checkpoint_write_failure_retries_without_acknowledging_cursor(self):
        self.log.events = [quarantine(9)]
        with patch('guarddesk.update_client.save', side_effect=OSError('disk full')):
            self.assertEqual(self.poll(), view('unknown', BASE + 9))
        self.assertFalse(self.observer.path.exists())
        self.assertEqual(self.poll()['read_status'], 'ok')
        self.assertEqual(json.loads(self.observer.path.read_bytes())['cursor'], 9)

    def test_corrupt_checkpoint_does_not_establish_health(self):
        self.observer.path.write_text('{}', encoding='utf-8')
        self.assertEqual(self.poll(), view('unknown'))
        self.assertEqual(self.observer.path.read_text(encoding='utf-8'), '{}')


class InstallFailureObservationsTest(unittest.TestCase):
    def setUp(self):
        self.log = self.enterContext(patch.object(diagnostics, 'EventLog')).return_value
        self.enterContext(patch('guarddesk.update_native.folder', return_value=PureWindowsPath(TARGET).parents[1]))
        self.enterContext(patch.object(diagnostics.time, 'time', return_value=BASE+60))
        self.updater = TARGET.replace('USBControl', 'Updater')

    def test_separate_detection_from_successful_quarantine_by_installed_path(self):
        self.log.read.return_value = [
            quarantine(14, self.updater, **{'Error Code':'0x80070005'}),
            quarantine(13, TARGET, **{'Action ID':'3'}),
            xml_record(12, 1116, {'Path':'file:_'+TARGET, 'Process Name':self.updater, 'Process SHA256':'a'*64}),
            quarantine(11, self.updater, **{'File SHA-256':'B'*64}),
            quarantine(10, TARGET+'.old'), quarantine(9, self.updater)]
        result = diagnostics.install_failure_observations(BASE+10, ended=BASE+13)
        self.assertEqual(result['read_status'], 'ok')
        self.assertEqual([(e['role'],e['action'],e['record_id']) for e in result['events']],
                         [('updater','quarantined',11), ('native_worker','detected',12)])
        self.assertEqual(result['events'][0]['event_file_sha256'], 'b'*64)
        self.assertNotIn('event_file_sha256', result['events'][1])
        args, kwargs = self.log.read.call_args
        self.assertIn('@SystemTime>=', args[0])
        self.assertIn('@SystemTime<=', args[0])
        self.assertEqual(kwargs, {'limit':65, 'reverse':True})
        self.assertNotIn('GuardDesk.exe', json.dumps(result))

    def test_multi_resource_or_generic_hash_does_not_identify_quarantined_bytes(self):
        for path, fields in [
                ('file:_'+self.updater+'; regkey:_private-setting', {'File SHA256':'a'*64}),
                ('file:_'+self.updater+'; file:_'+TARGET, {'File SHA256':'a'*64}),
                ('file:_'+self.updater, {'SHA256':'a'*64}),
                ('file:_'+self.updater, {'File SHA256':'not-a-hash'})]:
            with self.subTest(path=path, fields=fields):
                self.log.read.return_value = [quarantine(10, Path=path, **fields)]
                result = diagnostics.install_failure_observations(BASE)
                self.assertGreater(len(result['events']), 0)
                for event in result['events']:
                    self.assertEqual(event['event_id'], 1117)
                    self.assertNotIn('event_file_sha256', event)
                self.assertNotIn('private-setting', json.dumps(result))

    def test_permission_clock_and_scan_limits_do_not_create_false_absence(self):
        self.assertEqual(diagnostics.install_failure_observations(BASE+61), {'read_status':'unavailable','events':[]})
        self.log.read.assert_not_called()
        self.log.read.side_effect = OSError('denied at a private path')
        self.assertEqual(diagnostics.install_failure_observations(BASE), {'read_status':'unavailable','events':[]})
        self.log.read.side_effect = None
        self.log.read.return_value = [quarantine(10, self.updater)]*65
        result = diagnostics.install_failure_observations(BASE)
        self.assertEqual(result['read_status'], 'partial')
        self.assertEqual(len(result['events']), 1)

    def test_installer_saves_local_evidence_without_replacing_the_actual_failure(self):
        from guarddesk import endpoint_setup
        from guarddesk.usb_install import InstallError, diagnostic

        with tempfile.TemporaryDirectory() as temporary:
            package = Path(temporary)
            root = package/'private-client'
            root.mkdir()
            ca = package/'ca.pem'
            ca.write_bytes(b'fixture')
            connection = package/'connection.json'
            connection.write_text('{}')
            (package/'update-trust.json').write_text('{}')
            config = root/'runtime/agent/config.json'
            (root/'endpoint-install.json').write_text(json.dumps({'product':'GuardDeskEndpoint','phase':'created','config':str(config)}))
            self.enterContext(patch('guarddesk.windows_privilege.is_admin', return_value=False))
            self.enterContext(patch('guarddesk.installer_trust.trusted_bootstrap'))
            self.enterContext(patch('guarddesk.installer_trust.require_enrollment_authority'))
            self.enterContext(patch('guarddesk.update_packages.trust_file', return_value='fixture-pin'))
            self.enterContext(patch.object(endpoint_setup, 'read_connection', return_value=('https://fixture.test',ca)))
            self.enterContext(patch.object(endpoint_setup, 'stage_application', return_value=package))
            self.enterContext(patch.object(endpoint_setup, 'enroll', side_effect=lambda path,*a,**kw:path.write_text('{}')))
            failure = InstallError(diagnostic(1, 'GUARDDESK_STAGE=register_tasks\noriginal failure'))
            self.enterContext(patch('guarddesk.usb_install.install', side_effect=failure))
            self.log.read.return_value = [quarantine(60, self.updater)]
            console = io.StringIO()
            with redirect_stdout(console), self.assertRaises(InstallError):
                endpoint_setup._install(connection, root, token_provider=lambda:'fixture')
            saved = json.loads((config.parent/'installation-diagnostic.json').read_text())
            self.assertEqual(saved['stage'], 'register_tasks')
            self.assertIn('original failure', saved['detail'])
            self.assertEqual(saved['defender_during_install']['events'][0]['role'], 'updater')
            self.assertIn('隔離更新器', console.getvalue())


if __name__ == '__main__':
    unittest.main()
