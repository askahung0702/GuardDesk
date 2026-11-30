"""Exercise authenticated routes and persisted incident state without a listener."""
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import patch

from guarddesk.management import ManagementError
from guarddesk.server import APIError, Handler
from guarddesk.store import Store, digest


REPORT = '/api/agent/updates/defender-diagnostic'
BEAT = '/api/agent/heartbeat'


class DefenderIncidentTest(unittest.TestCase):
    did = 'a' * 24

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name) / 'synthetic.db')
        self.handler = Handler.__new__(Handler)
        self.handler.headers = {'Cookie': 'gd_session=fixture', 'Authorization': 'Bearer fixture-agent'}
        self.handler.server = SimpleNamespace(store=self.store)
        self.handler.client_address = ('test', 0)
        with self.store.connect() as db:
            db.execute("INSERT INTO users VALUES ('admin','unused','admin')")
            db.execute("INSERT INTO sessions VALUES (?,'admin','csrf',9999999999)", (digest('fixture'),))
            db.execute("INSERT INTO devices(id,name,department,token,last_seen,enrolled_at) VALUES (?,'PC','IT',?,900,800)",
                       (self.did, digest('fixture-agent')))

    def request(self, now, path, body=None):
        self.handler.path = path
        with patch('time.time', return_value=now), self.store.connect() as db:
            return self.handler.route(db, 'GET' if body is None else 'POST', path.split('?')[0], body or {})[0]

    def report(self, now, *, quarantine=950, restored=0, seen=None, service='stopped', checked='ok', observed=None, **extra):
        return self.request(now, REPORT, dict(role='native', version='0.4.126', read_status=checked,
                            service_state=service, observed_at=now if observed is None else observed,
                            quarantined_at=quarantine, restored_at=restored,
                            last_restore_seen_at=restored if seen is None else seen, **extra))

    def detail(self, now):
        return self.request(now, '/api/device-detail?device_id='+self.did)['device']

    def test_quarantine_and_restore_need_the_main_heartbeat_and_running_service(self):
        self.assertIsNone(self.detail(1000)['defender_incident'])
        self.report(1000)
        self.request(1001, BEAT, {'inventory': {}})
        self.assertEqual(self.detail(1002)['availability'], 'quarantined')
        for path in ('/api/state?compact=1&stats=0', '/api/fleet?health=quarantined'):
            result = self.request(1002, path)
            device = (result['devices'] if 'devices' in result else result['items'])[0]
            self.assertEqual(device['defender_incident']['quarantined_at'], 950)
            self.assertNotIn('defender_health', device)
        self.report(1010, restored=1008, service='running')
        self.request(1011, BEAT, {'native_idle_revision': 0})
        self.report(1012, quarantine=0, service='unknown', checked='unknown')
        self.request(1013, BEAT, {'inventory': {}})
        self.assertEqual(self.detail(1014)['availability'], 'restored_pending')
        self.assertEqual(self.request(1014, '/api/fleet?health=restored_pending')['total'], 1)
        self.report(1015, restored=1008, service='running')
        device = self.detail(1016)
        self.assertEqual(device['availability'], 'online')
        self.assertEqual(device['defender_incident']['recovered_at'], 1015)
        self.assertEqual(device['defender_incident']['restored_at'], 1008)
        self.assertEqual(self.detail(1200)['availability'], 'offline')
        self.assertEqual(self.detail(1200)['defender_incident']['state'], 'recovered')

    def test_ordinary_heartbeat_can_finish_after_service_but_stale_samples_cannot(self):
        self.report(1000, restored=975, service='running')
        self.request(1090, BEAT, {'inventory': {}})
        self.report(1091, restored=975, service='running', observed=1000)
        self.assertEqual(self.detail(1091)['defender_incident']['service_state'], 'unknown')
        self.report(1200, restored=975, service='running')
        self.assertEqual(self.detail(1200)['availability'], 'restored_pending')
        self.request(1201, BEAT, {'inventory': {}, 'idle_heartbeat': True})
        self.assertEqual(self.detail(1201)['defender_incident']['recovered_at'], 1201)
        self.report(1210, quarantine=1209)
        self.report(1212, restored=975, observed=1205, service='running')
        self.report(1213, quarantine=0, service='unknown', checked='unknown')
        state = self.detail(1214)['defender_incident']
        self.assertEqual((state['state'], state['quarantined_at'], state['restored_at'], state['recovered_at']),
                         ('quarantined', 1209, 0, 0))

    def test_missing_log_late_positive_report_and_old_endpoint_identity(self):
        self.report(1000, quarantine=700, service='running')
        self.assertIsNone(self.detail(1000)['defender_incident'])
        self.report(1010, quarantine=0, service='unknown', checked='unknown')
        self.assertEqual(self.detail(1010)['defender_incident']['state'], 'unknown')
        self.report(1015, observed=1005)
        self.assertEqual(self.detail(1016)['defender_incident']['state'], 'quarantined')
        self.report(1020, quarantine=0, service='running')
        self.request(1021, BEAT, {'inventory': {}})
        self.assertEqual(self.detail(1021)['availability'], 'quarantined')

    def test_existing_database_upgrades_and_keeps_diagnostic_across_reopen(self):
        with self.store.connect() as db:
            db.execute('ALTER TABLE devices DROP COLUMN defender_health')
        self.store = Store(self.store.path)
        self.handler.server.store = self.store
        self.assertIsNone(self.detail(1000)['defender_incident'])
        self.report(1000)
        self.store = Store(self.store.path)
        self.handler.server.store = self.store
        self.assertEqual(self.detail(1001)['defender_incident']['quarantined_at'], 950)

    def test_schema_validation_and_authentication(self):
        for args in ({'observed': False}, {'observed': float('nan')}, {'service': 'started'},
                     {'quarantine': 0, 'restored': 975}, {'restored': 949}, {'observed': 2000},
                     {'quarantine': 1002}, {'restored': 975, 'seen': 970}, {'seen': 1001},
                     {'checked': 'yes'}, {'raw_event': 'not allowed'}):
            with self.subTest(args=args), self.assertRaises(ManagementError):
                self.report(1000, **args)
        self.report(1001)
        with self.store.connect() as db:
            db.execute('UPDATE devices SET heartbeat_only=1 WHERE id=?', (self.did,))
        with self.assertRaises(ManagementError):
            self.report(1002, restored=1001)
        self.assertEqual(self.detail(1003)['availability'], 'quarantined')
        with self.store.connect() as db:
            db.execute('UPDATE devices SET revoked=1 WHERE id=?', (self.did,))
        with self.assertRaises(APIError):
            self.report(1004)
        self.assertEqual(self.detail(1004)['availability'], 'revoked')

    def test_unmatched_restore_is_displayable_but_never_clears_an_incident(self):
        self.report(1000, quarantine=0, seen=975, service='stopped')
        state = self.detail(1000)['defender_incident']
        self.assertEqual((state['state'], state['last_restore_seen_at'], state['restored_at']), ('restored_pending', 975, 0))
        self.request(1001, BEAT, {'inventory': {}})
        self.assertEqual(self.detail(1001)['availability'], 'restored_pending')
        self.report(1002, quarantine=0, seen=975, service='running')
        self.assertEqual(self.detail(1002)['defender_incident']['recovered_at'], 1002)
        self.report(1010, quarantine=1005, seen=1008, service='running', checked='unknown')
        self.request(1011, BEAT, {'inventory': {}})
        state = self.detail(1011)['defender_incident']
        self.assertEqual((state['state'], state['last_restore_seen_at'], state['recovered_at']),
                         ('quarantined', 1008, 0))

    def test_windows_events_through_broker_to_dashboard_and_restart(self):
        from guarddesk import defender_diagnostic, update_defender
        from test_defender_diagnostic import BASE, TARGET, SyntheticLog, quarantine, restore
        root = Path(self.store.path).parent
        local = sqlite3.connect(':memory:')
        self.addCleanup(local.close)
        local.execute('CREATE TABLE state(key TEXT PRIMARY KEY,value TEXT)')
        log = SyntheticLog()
        log.events.append(quarantine(10))
        now = BASE + 5000
        def send(path, body, timeout):
            return self.request(now, path, body)
        broker = update_defender.BrokerDefenderReport(SimpleNamespace(db=lambda: nullcontext(local), call=send))
        broker.reader = defender_diagnostic.DefenderDiagnostic(root)
        with patch.object(defender_diagnostic, 'EventLog', return_value=log), \
                patch('guarddesk.update_native.folder', return_value=PureWindowsPath(TARGET).parents[1]), \
                patch('time.time', side_effect=lambda: now), patch('time.monotonic', side_effect=lambda: now), \
                patch.object(update_defender, 'service_state', side_effect=['stopped','stopped','running']):
            broker.report_if_due()
            self.assertEqual(self.detail(now)['availability'], 'quarantined')
            now += 31
            log.events.append(restore(11))
            broker.reader = defender_diagnostic.DefenderDiagnostic(root)
            broker.report_if_due()
            self.assertEqual(self.detail(now)['defender_incident']['restored_at'], BASE+11)
            self.request(now+1, BEAT, {'inventory': {}})
            self.assertEqual(self.detail(now+1)['availability'], 'restored_pending')
            now += 31
            broker.report_if_due()
            self.assertEqual(self.request(now, '/api/fleet')['items'][0]['defender_incident']['recovered_at'], now)

    def test_console_renderers(self):
        node = shutil.which('node')
        self.assertIsNotNone(node)
        subprocess.run([node, str(Path(__file__).with_name('test_defender_incident_ui.cjs'))], check=True, timeout=20)
