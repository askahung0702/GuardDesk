"""The installed updater observes Defender and SCM independently of the main image."""
import time
from functools import cache

from . import __version__
from .remote_service import Service, description
from .transport_errors import CenterTransportError


@cache
def _service_api():
    # Keep one set of Win32 DLL bindings; opened() still closes each SCM handle.
    return Service()


def service_state(expected):
    """Verify the fixed service identity and sample its state on the same handle."""
    try:
        service = _service_api()
        with service.opened(0x01 | 0x04, missing=True) as handle:  # QUERY_CONFIG | QUERY_STATUS
            if not handle or service.read(handle, allow_disabled=True) != expected:
                return 'unknown'
            status = service.state(handle)
            if status.state == 1:
                return 'stopped'
            if status.state == 4 and status.pid:
                return 'running'
    except (OSError, ValueError):
        pass
    return 'unknown'


class BrokerDefenderReport:
    def __init__(self, agent):
        self.agent = agent
        self.reader = None
        self.expected_service = None
        self.next_sample = 0
        self.retry_center_at = 0

    def _prepare(self):
        from .defender_diagnostic import DefenderDiagnostic
        from .update_native import broker_program, protected_tree

        program = broker_program(self.agent)
        config = self.agent.config_path
        # Check only the fixed paths used by the observer. The main image may
        # already be absent, and a diagnostic must not walk the update cache.
        for path in (program, program/'Updater', program/'Updater/GuardDesk.exe',
                     config.parent.parent.parent, config.parent.parent, config.parent, config):
            protected_tree(path, recursive=False)
        self.expected_service = description(program/'USBControl/GuardDesk.exe', config)
        self.reader = DefenderDiagnostic(config.parent)

    def report_if_due(self):
        now = time.monotonic()
        if now < self.next_sample:
            return
        self.next_sample = now + 30
        try:
            if self.reader is None:
                self._prepare()
            # Honor policy transitions even when the main worker is gone and
            # the normal updater poll cannot refresh the cached mode.
            with self.agent.db() as db:
                idle = db.execute("SELECT value FROM state WHERE key='heartbeat_only'").fetchone()
            if idle and int(idle[0]):
                return
            evidence = self.reader.snapshot()
            if now < self.retry_center_at:
                return
            state = service_state(self.expected_service)
            body = {'role': 'native', 'version': __version__, 'read_status': evidence['read_status'],
                    'quarantined_at': evidence['quarantined_at'], 'restored_at': evidence['restored_at'],
                    'last_restore_seen_at': evidence['last_restore_seen_at'],
                    'service_state': state, 'observed_at': time.time()}
            self.agent.call('/api/agent/updates/defender-diagnostic', body, timeout=3)
        except CenterTransportError as exc:
            if exc.http_status == 404:
                # Legacy centers lack this route. Keep collecting transitions
                # locally while the ordinary update poll continues.
                self.retry_center_at = now + 300
        except Exception:
            # This read-only diagnostic cannot block installation coordination
            # or the normal update loop. Re-read durable evidence next sample.
            return
