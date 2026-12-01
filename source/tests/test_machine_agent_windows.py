"""Owned random pipes only. Transport fixtures do NOT certify SYSTEM/WTS install."""
import ctypes
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import sys
import threading
import time
import unittest
import uuid
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch, Mock
from guarddesk import machine_agent_windows as windows
from guarddesk.machine_agent import Router,MAX_MESSAGE
from guarddesk.native_connector_pipe import _api,_IO
from guarddesk.native_browser_identity import _snapshot,_process_sid


@unittest.skipUnless(os.name=='nt','Windows named pipes required')
class WindowsTransportTest(unittest.TestCase):
    @contextmanager
    def listener(self):
        api=_api();api.GetCurrentProcess.restype=w.HANDLE
        process=api.GetCurrentProcess();_,_,session,image=_snapshot(api,process);sid=_process_sid(process)
        agent=SimpleNamespace(config={'server':'https://fixture.example.test','device_id':'a'*24},cached_policy=lambda:{'version':0,'body':{}})
        states={session:{'sid':sid,'logon':100,'account':'FIXTURE\\owned','active':True,'locked':False}}
        calls=[]
        router=Router(agent,lambda:states,lambda path,body:(calls.append((path,body)) or {'ok':True}))
        name=r'\\.\pipe\GuardDesk-MachineAgent-fixture-'+uuid.uuid4().hex
        # The actual Python PID/SID/session are checked by the production
        # process lease. Only immutable image location/ACL are substituted.
        # Windows venv sys.executable can be a redirector, not the process image.
        # Pin the owned test process observed by Win32; production stays fixed.
        with (patch.object(windows,'PIPE',name),patch.object(windows,'installed_image',return_value=Path(image).resolve()),
              patch.object(windows,'PIPE_SECURITY',windows.PIPE_SECURITY.replace('O:SY','O:'+sid)),
              patch('guarddesk.update_native.protected_tree')):
            # This owned transport fixture cannot create SYSTEM-owned objects.
            # Validate its real owner, then translate ONLY the constructor check.
            # Raw/client checks below still read the actual non-SYSTEM owner.
            original_owner=windows.pipe_owner
            def owned_constructor_owner(api,handle):
                owner=original_owner(api,handle)
                self.assertEqual(owner,sid)
                return 'S-1-5-18'
            with patch.object(windows,'pipe_owner',side_effect=owned_constructor_owner):
                listener=windows.Listener(router)
            try:yield listener,router,states,calls,session
            finally:listener.close()

    def raw(self,path,body,generation=None):
        api=_api()
        api.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE];api.CreateFileW.restype=w.HANDLE
        api.SetNamedPipeHandleState.argtypes=[w.HANDLE,ctypes.POINTER(w.DWORD),w.LPVOID,w.LPVOID]
        handle=api.CreateFileW(windows.PIPE,0xc0000000,0,None,3,0x40000000|0x100000|0x10000,None)
        if handle==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
        try:
            mode=w.DWORD(2)
            if not api.SetNamedPipeHandleState(handle,ctypes.byref(mode),None,None):raise ctypes.WinError(ctypes.get_last_error())
            io=_IO(api,handle,threading.Event(),MAX_MESSAGE)
            owner=windows.pipe_owner(api,handle)
            request={'path':path,'body':body}
            if generation is not None:request['generation']=generation
            io.operation('write',json.dumps(request).encode(),timeout=2)
            result=json.loads(io.operation('read',timeout=2))
            if result.get('ok'):io.operation('write',b'{}',timeout=1)
            return result,owner
        finally:api.CloseHandle(handle)

    def test_actual_pipe_owner_is_readable_and_unprivileged_server_is_rejected(self):
        with self.listener():
            reply,owner=self.raw('/local/status',{})
            self.assertTrue(reply['ok']);self.assertNotEqual(owner,'S-1-5-18')
            with self.assertRaises(PermissionError):windows.request('/local/status',{},timeout=1)

    def test_installer_status_uses_actual_pipe_session_and_sid_only_for_read(self):
        with self.listener() as (listener, router, states, calls, session):
            with patch.object(windows, 'process_lease', side_effect=PermissionError('installer image')):
                reply, _ = self.raw('/local/heartbeat-status', {})
                self.assertTrue(reply['ok'])
                self.assertFalse(reply['result']['confirmed'])
                wrong, _ = self.raw('/local/heartbeat-status', {'session': session})
                self.assertFalse(wrong['ok'])
                forbidden, _ = self.raw('/api/agent/heartbeat', {'inventory': {}}, router.generation)
                self.assertFalse(forbidden['ok'])
                states[session]['sid'] = 'S-1-5-21-999'
                wrong, _ = self.raw('/local/heartbeat-status', {})
                self.assertFalse(wrong['ok'])
                self.assertEqual(calls, [])

    def test_actual_pid_sid_session_authenticated_and_old_generation_rejected(self):
        with self.listener() as (listener,router,states,calls,session):
            reply,_=self.raw('/local/bootstrap',{})
            self.assertTrue(reply['ok']);self.assertEqual(reply['result']['session'],session)
            reply,_=self.raw('/api/agent/custom-settings',{'protocol':2},router.generation)
            self.assertTrue(reply['ok']);self.assertEqual(len(calls),1)
            reply,_=self.raw('/api/agent/custom-settings',{'protocol':2},'0'*32)
            self.assertFalse(reply['ok']);self.assertEqual(len(calls),1)
            states[session]['sid']='S-1-5-21-999'
            reply,_=self.raw('/local/bootstrap',{})
            self.assertFalse(reply['ok'])

    def test_actual_authenticated_remote_bootstrap_needs_no_user_profile(self):
        with self.listener() as (listener,router,states,calls,session):
            reply,_=self.raw('/local/remote-bootstrap',{})
            self.assertTrue(reply['ok']);self.assertEqual(reply['result']['session'],session)
            self.assertEqual(reply['result']['sid'],states[session]['sid'])
            self.assertEqual(reply['result']['device_id'],'a'*24)
            self.assertNotIn('config',reply['result']);self.assertNotIn('token',reply['result'])
            self.assertEqual(calls,[])

    def test_rejected_generation_reply_is_delivered_before_pipe_disconnect(self):
        with self.listener() as (_,router,_,calls,_):
            for _ in range(40):
                reply,_=self.raw('/api/agent/custom-settings',{'protocol':2},'0'*32)
                self.assertFalse(reply['ok'])
            self.assertEqual(calls,[])

    def test_non_installed_image_and_privileged_routes_are_rejected(self):
        with self.listener() as (listener,router,states,calls,session):
            with patch.object(windows,'installed_image',return_value=Path(sys.executable).with_name('not-this-process.exe')):
                reply,_=self.raw('/local/bootstrap',{})
                self.assertFalse(reply['ok'])
            reply,_=self.raw('/api/agent/updates/poll',{'role':'native'},router.generation)
            self.assertFalse(reply['ok']);self.assertEqual(calls,[])

    def test_concurrent_fixed_pipe_instances_cancel_cleanly_and_latency_is_bounded(self):
        with self.listener() as (listener,router,states,calls,session):
            values=[]
            for _ in range(40):
                start=time.perf_counter();reply,_=self.raw('/local/status',{});values.append(time.perf_counter()-start)
                self.assertTrue(reply['ok'])
            self.assertEqual(len(listener.handles),8)
            self.assertLess(sorted(values)[37],.25)
            self.assertEqual(calls,[])

    def test_failed_allocation_releases_connection_and_listener_reuses_slot(self):
        with self.listener() as (listener,router,_,_,_):
            affected = []
            def allocation_failure(*args):
                affected.append(threading.current_thread())
                raise MemoryError
            with patch.object(router, 'dispatch', side_effect=allocation_failure):
                with self.assertRaises(OSError):
                    self.raw('/local/status', {})
            affected[0].join(.3)
            self.assertTrue(all(t.is_alive() for t in listener.threads))
            self.assertTrue(self.raw('/local/status', {})[0]['ok'])

    def test_production_descriptor_explicit_system_owner_and_unchanged_dacl(self):
        self.assertEqual(windows.PIPE_SECURITY,'O:SYD:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;GRGW;;;IU)')
        # Execute real Windows SDDL conversion in Listener.pipe; only object
        # creation is substituted. This does NOT certify SYSTEM service startup.
        api=_api();seen=[]
        adv=ctypes.WinDLL('advapi32',use_last_error=True)
        adv.GetSecurityDescriptorOwner.argtypes=[w.LPVOID,ctypes.POINTER(w.LPVOID),ctypes.POINTER(w.BOOL)]
        adv.ConvertSidToStringSidW.argtypes=[w.LPVOID,ctypes.POINTER(w.LPWSTR)]
        def create(*args):
            descriptor=ctypes.cast(args[-1],ctypes.POINTER(windows._Security)).contents.descriptor
            owner=w.LPVOID();defaulted=w.BOOL();value=w.LPWSTR()
            self.assertTrue(adv.GetSecurityDescriptorOwner(descriptor,ctypes.byref(owner),ctypes.byref(defaulted)))
            self.assertTrue(adv.ConvertSidToStringSidW(owner,ctypes.byref(value)))
            try:seen.append(value.value)
            finally:api.LocalFree(value)
            self.assertFalse(defaulted.value)
            self.assertEqual(args[2],4|2|8) # local only, message mode
            return 123
        listener=object.__new__(windows.Listener)
        listener.api=SimpleNamespace(CreateNamedPipeW=create,LocalFree=api.LocalFree,CloseHandle=Mock())
        with patch.object(windows,'pipe_owner',return_value='S-1-5-18'):
            self.assertEqual(listener.pipe(True),123)
        self.assertEqual(seen,['S-1-5-18'])
        listener.api.CloseHandle.assert_not_called()
        # The field BA owner is rejected at creation and the new handle closed.
        with patch.object(windows,'pipe_owner',return_value='S-1-5-32-544'):
            with self.assertRaisesRegex(PermissionError,'owner mismatch at creation'):listener.pipe(True)
        listener.api.CloseHandle.assert_called_once_with(123)


class ListenerHealthTest(unittest.TestCase):
    def setUp(self):
        self.listener = object.__new__(windows.Listener)
        self.listener.stop = threading.Event()
        self.listener.threads = [Mock()]
        self.listener.threads[0].is_alive.return_value = True
        self.listener.last_check = self.listener.last_reply = 0
        self.listener.failed_probes = 0
        self.probe = self.enterContext(patch.object(windows, 'request'))
        self.probe.side_effect = windows.MachineBusy()

    def check(self, now):
        with patch.object(windows.time, 'monotonic', return_value=now):
            self.listener.check_health()

    def test_continuous_stall_needs_three_spaced_probes_even_after_sleep(self):
        self.check(3600)
        self.check(3601)
        self.check(3630)
        with self.assertRaises(windows.MachineChannelUnavailable):
            self.check(3660)
        self.assertEqual(self.probe.call_count, 3)
        self.probe.assert_called_with('/local/status', {}, timeout=1, parent=os.getpid())

    def racing_reply(self, *args, **kwargs):
        self.listener.last_reply = self.listener.last_check
        self.probe.side_effect = windows.MachineBusy()
        raise windows.MachineBusy()

    def test_busy_with_progress_and_successful_probe_reset_failure_count(self):
        self.check(30)
        # Only a delivered reply, including one racing the probe, is progress.
        self.probe.side_effect = self.racing_reply
        self.check(60)
        self.assertEqual(self.listener.failed_probes, 0)
        self.check(90)
        self.probe.side_effect = None
        self.check(120)
        self.assertEqual(self.listener.failed_probes, 0)
        self.listener.last_reply = 135
        self.check(150)
        self.assertEqual(self.probe.call_count, 4)

    def test_dead_listener_and_intentional_stop(self):
        self.listener.threads[0].is_alive.return_value = False
        with self.assertRaises(windows.MachineChannelUnavailable):
            self.check(30)
        self.listener.stop.set()
        self.check(60)
        self.probe.assert_not_called()

    def test_completed_request_and_result_are_released_before_next_accept(self):
        import weakref
        class Message(dict):
            pass
        refs = []
        def tracked(**values):
            value = Message(values)
            refs.append(weakref.ref(value))
            return value
        listener = self.listener
        listener.api = SimpleNamespace(DisconnectNamedPipe=lambda handle: None)
        listener.router = SimpleNamespace(generation='fixture', dispatch=lambda req: tracked(done=True))
        def operation(kind, *args, **kwargs):
            if kind == 'connect' and refs:
                self.assertEqual(len(refs), 2)
                self.assertTrue(all(ref() is None for ref in refs))
                listener.stop.set()
                raise InterruptedError()
            return b'{}'
        def decode(frame):
            return tracked(path='/local/status', body={})
        with (patch.object(windows, '_IO', return_value=SimpleNamespace(operation=operation)),
              patch.object(windows.json, 'loads', new=decode)):
            listener.serve(17)

    def test_explicit_rejection_and_permission_checks_do_not_trigger_recovery(self):
        self.check(30)
        self.probe.side_effect = windows.MachineRequestRejected()
        self.check(60)
        self.assertEqual(self.listener.failed_probes, 0)
        self.probe.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            self.check(90)

    def test_slot_reconnects_after_memory_failure_while_rejecting_a_message(self):
        listener = self.listener
        listener.api = Mock()
        listener.router = Mock()
        listener.router.generation = 'test'
        listener.router.dispatch.return_value = {}
        request = b'{"path":"/local/status","body":{}}'
        io = Mock()
        io.operation.side_effect = [None, b'!', MemoryError(), None, request, None, b'{}']
        listener.stop = Mock(wraps=threading.Event())
        def disconnected(handle):
            if listener.api.DisconnectNamedPipe.call_count == 2:
                listener.stop.set()
        listener.api.DisconnectNamedPipe.side_effect = disconnected
        listener.stop.wait.side_effect = lambda timeout: listener.stop.is_set()
        with patch.object(windows, '_IO', return_value=io):
            listener.serve(17)
        self.assertEqual(listener.api.DisconnectNamedPipe.call_count, 2)
        self.assertGreater(listener.last_reply, 0)
        listener.router.dispatch.assert_called_once()

    def test_memory_failure_during_peer_check_requires_successful_revert(self):
        from guarddesk.native_connector_pipe import _client_sid, _ImpersonationFailure
        adv = Mock()
        adv.OpenThreadToken.side_effect = MemoryError
        with patch('ctypes.WinDLL', return_value=adv):
            with self.assertRaises(MemoryError):
                _client_sid(Mock(), 17)
            adv.RevertToSelf.assert_called_once()
            adv.RevertToSelf.side_effect = MemoryError
            with self.assertRaises(_ImpersonationFailure):
                _client_sid(Mock(), 17)

    def test_windows_commit_limit_retries_connect_without_writing_to_an_idle_pipe(self):
        listener = self.listener
        listener.api = Mock()
        io = Mock()
        io.operation.side_effect = ctypes.WinError(1455)
        listener.stop = Mock(wraps=threading.Event())
        listener.stop.wait.side_effect = lambda seconds: listener.stop.set()
        with patch.object(windows, '_IO', return_value=io):
            listener.serve(17)
        io.operation.assert_called_once_with('connect', timeout=60)
        listener.api.DisconnectNamedPipe.assert_called_once_with(17)
        listener.stop.wait.assert_called_once_with(1)

    def test_resource_failure_at_startup_closes_owned_handles_and_requests_recovery(self):
        api = Mock()
        with (patch.object(windows, '_api', return_value=api),
              patch.object(windows, 'installed_image', return_value=Path('fixture.exe')),
              patch('guarddesk.update_native.protected_tree'),
              patch.object(windows.Listener, 'pipe', side_effect=[17, ctypes.WinError(8)])):
            with self.assertRaises(windows.MachineChannelUnavailable):
                windows.Listener(Mock())
        api.CloseHandle.assert_called_once_with(17)


if __name__=='__main__':unittest.main()
