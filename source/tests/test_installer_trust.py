"""Privilege boundary regressions. No UAC, service, endpoint or network listener."""
import ctypes
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from guarddesk import installer_trust as trust, usb_install as usb
from guarddesk import endpoint_setup, installer_channel, native_installer


class InstallerTrustTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.release = root/'policy/standard/1.0.0'
        self.release.mkdir(parents=True)
        self.pin = 'a9' * 32
        self.policy = self.release.parents[1]
        (self.policy/'publisher.sha256').write_text(self.pin)
        self.config = root/'RN/config.json'
        self.config.parent.mkdir()
        self.config.write_text('{}')
        self.fixed = self.release/'GuardDeskSetup.exe'
        self.fixed.write_bytes(b'owned test')
        self.enterContext(patch.object(trust,'release_directory',return_value=self.release))
        self.acl = self.enterContext(patch.object(trust,'protected_browser_image'))
        self.security = self.enterContext(patch('guarddesk.source_permissions.WindowsSecurity')).return_value
        self.security.descriptor.return_value = ('S-1-5-18', [])
        self.signer = self.enterContext(patch.object(trust,'signed_publisher',return_value=self.pin))

    def test_only_fixed_publisher_and_image_supply_the_uac_target(self):
        self.assertEqual(trust.trusted_bootstrap(),self.fixed)
        self.assertEqual([call.args[0] for call in self.acl.call_args_list],
                         [self.fixed, self.policy/'publisher.sha256'])
        self.signer.assert_called_once_with(self.fixed,certificate_sha256=True)

    def test_trust_diagnostics_identify_the_failed_check_without_disclosing_private_paths(self):
        from guarddesk.native_browser_identity import IdentityError, protected_browser_image

        missing = ctypes.WinError(2)
        missing.filename = 'private-path-must-not-be-printed'
        for missing_file in (self.fixed, self.policy / 'publisher.sha256'):
            with self.subTest(missing=missing_file.name):
                def descriptor(path):
                    if path == missing_file:
                        raise missing
                    return ('S-1-5-18', [])

                self.security.descriptor.side_effect = descriptor
                self.acl.side_effect = protected_browser_image
                with self.assertRaises(PermissionError) as failure:
                    trust.trusted_bootstrap()
                message = str(failure.exception)
                self.assertIn('GUARDDESK_STAGE=installer_trust', message)
                self.assertIn('找不到', message)
                self.assertIn(missing_file.name, message)
                self.assertNotIn('private-path', message)
                self.signer.assert_not_called()
        self.security.descriptor.side_effect = None
        self.acl.side_effect = None
        self.signer.side_effect = IdentityError('signature_not_trusted', native_code=0x800B0109)
        with self.assertRaisesRegex(PermissionError, 'Windows 驗章代碼 0x800B0109'):
            trust.trusted_bootstrap()
        self.signer.side_effect = None
        self.signer.return_value = '00' * 32
        with self.assertRaisesRegex(PermissionError, '核准的發行者指紋'):
            trust.trusted_bootstrap()

    def test_system_probe_start_and_rollback_reject_wrong_service_publisher(self):
        from guarddesk import update_native, updater_refresh
        program = self.config.parent
        native = object.__new__(update_native.NativeAdapter)
        native.program = program
        native.native = program/'USBControl'
        native._version = None
        broker = object.__new__(updater_refresh.WindowsAdapter)
        broker.program = program
        broker.current = program/'Updater'
        jid = 'a'*32
        stage = program/('USBControl.stage-'+jid)
        _, broker_backup, _ = broker.paths(jid)
        for root in (stage, native.native, program/('USBControl.rollback-'+jid), broker_backup, broker.current):
            (root/'_internal').mkdir(parents=True)
            (root/'GuardDesk.exe').write_bytes(b'owned main')
            (root/'_internal/GuardDeskService.exe').write_bytes(b'owned service')
        self.signer.side_effect = lambda path, **kwargs: self.pin if path.name != 'GuardDeskService.exe' else '00'*32
        self.enterContext(patch.object(update_native, 'protected_tree'))
        run = self.enterContext(patch.object(update_native, 'probe'))
        move = self.enterContext(patch('guarddesk.update_windows.rename_protected'))
        native_stop = self.enterContext(patch.object(native, 'stop'))
        broker_stop = self.enterContext(patch.object(broker, 'stop'))
        task = self.enterContext(patch.object(update_native, 'task_command'))
        for operation in (native.current, lambda: native.probe(stage), broker.version,
                          lambda: native.validate_stage(stage), lambda: native.start({}, False), broker.start,
                          lambda: native.switch({'stage':str(stage)}, Mock()),
                          lambda: native.rollback({'job':{'id':jid}}),
                          lambda: broker.rollback({'job_id':jid, 'old_files':{
                              'GuardDesk.exe':hashlib.sha256(b'owned main').hexdigest(),
                              '_internal/GuardDeskService.exe':hashlib.sha256(b'owned service').hexdigest()}})):
            with self.assertRaises(PermissionError):
                operation()
        for boundary in (run, move, native_stop, broker_stop, task):
            boundary.assert_not_called()

    def test_boundary_failure_precedes_uac_and_pipe_for_admin_and_standard_setup(self):
        for admin in (True,False):
            for failure in ('wrong_publisher','untrusted_permissions','invalid_signature','missing_policy'):
                with self.subTest(admin=admin, failure=failure):
                    pin = self.policy/'publisher.sha256'
                    pin.write_text(self.pin)
                    self.signer.side_effect = OSError('untrusted') if failure=='invalid_signature' else None
                    self.signer.return_value = 'ad'*32 if failure=='wrong_publisher' else self.pin
                    self.acl.side_effect = PermissionError() if failure=='untrusted_permissions' else None
                    if failure=='missing_policy':pin.unlink()
                    with patch('guarddesk.windows_privilege.is_admin',return_value=admin), patch.object(installer_channel,'Receiver') as receiver:
                        with self.assertRaisesRegex(PermissionError,'installer_trust'):
                            usb.install(self.config,'Install',source=self.config.parent)
                        receiver.assert_not_called()

    def test_real_uac_request_uses_managed_image_and_working_directory(self):
        seen = []
        shell = Mock()
        def record(pointer):
            info = pointer._obj
            seen.append((info.lpVerb, info.lpFile, info.lpDirectory, info.lpParameters))
            ctypes.set_last_error(1223)
            return False
        shell.ShellExecuteExW.side_effect = record
        receiver = Mock(name='owned pipe')
        receiver.name = installer_channel.PREFIX + 'a'*32
        with patch.object(installer_channel,'Receiver',return_value=receiver), patch.object(ctypes,'WinDLL',return_value=shell):
            with self.assertRaisesRegex(PermissionError,'UAC'):
                usb.install(self.config,source=self.config.parent)
        verb, image, cwd, parameters = seen[0]
        self.assertEqual((verb,Path(image),Path(cwd)),('runas',self.fixed,self.release))
        self.assertIn(str(self.config),parameters)
        self.assertNotIn(' --source',parameters)
        receiver.close.assert_called_once()

    def test_user_can_create_sibling_directory_is_rejected_before_uac(self):
        self.security.descriptor.return_value = ('S-1-5-18', [(0,0,4,'S-1-5-32-545')])
        with self.assertRaisesRegex(PermissionError,'installer_trust'):trust.trusted_bootstrap()
        self.signer.assert_not_called()

    def test_msi_setup_directory_allows_trustedinstaller_write_with_system_owner(self):
        from guarddesk.source_permissions import ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER

        # The LAB01 MSI directories are SYSTEM-owned and inherit Windows maintenance access.
        full_control = 0x1f01ff
        self.security.descriptor.return_value = (SYSTEM, [
            (0, 0, full_control, SYSTEM), (0, 0, full_control, ADMINISTRATORS),
            (0, 0, full_control, TRUSTED_INSTALLER), (0, 0, 0x1200a9, 'S-1-5-32-545'),
        ])
        self.assertEqual(trust.trusted_bootstrap(), self.fixed)
        self.signer.assert_called_once_with(self.fixed, certificate_sha256=True)

    def test_msi_setup_directory_still_requires_system_or_administrators_owner(self):
        from guarddesk.source_permissions import TRUSTED_INSTALLER

        self.security.descriptor.return_value = (TRUSTED_INSTALLER, [])
        with self.assertRaisesRegex(PermissionError, 'installer_trust'):
            trust.trusted_bootstrap()
        self.signer.assert_not_called()

    def test_reject_untrusted_helper_before_config_or_machine_operations(self):
        with patch('guarddesk.windows_privilege.is_admin',return_value=True), patch('guarddesk.single_instance.machine_instance') as lock:
            with self.assertRaisesRegex(PermissionError,'installer_trust'):
                native_installer.install(self.config,'Install',self.config.parent)
            lock.assert_not_called()

    def test_stage_must_belong_to_current_build_and_running_image(self):
        stage = self.release/('stage-'+'a'*32)/'app'
        with patch.object(trust.sys,'frozen',True,create=True),patch.object(trust.sys,'executable',str(stage/'GuardDesk.exe')):
            trust.require_staged_runtime(stage)
            for bad in (self.config.parent,self.release/'app',self.release/'stage-owned'/'app'):
                with self.assertRaises(PermissionError):trust.require_staged_runtime(bad)

    def test_reject_before_enrollment_even_when_release_is_missing(self):
        with patch('guarddesk.windows_privilege.is_admin',return_value=False),patch.object(trust,'trusted_bootstrap',side_effect=PermissionError('installer_trust')),patch.object(endpoint_setup,'enroll') as enroll:
            with self.assertRaisesRegex(PermissionError,'installer_trust'):
                endpoint_setup._install(self.config, self.config.parent)
            enroll.assert_not_called()

    def test_enrollment_cannot_nominate_a_new_update_signer_center_or_ca(self):
        ca = b'approved'
        settings = {'server':'https://example.invalid','update_key':'approved-key'}
        (self.policy/'enrollment-trust.json').write_text(json.dumps({**settings,'ca_sha256':hashlib.sha256(ca).hexdigest()}))
        trust.require_enrollment_authority(settings,ca)
        for values, data in (({**settings,'update_key':'different'},ca),({**settings,'server':'https://other.invalid'},ca),(settings,b'other')):
            with self.assertRaisesRegex(PermissionError,'installer_trust'):trust.require_enrollment_authority(values,data)

    def test_pipe_does_not_grant_the_requesting_account_an_impersonation_token(self):
        with patch.object(installer_channel,'api') as api:
            installer_channel.connect(installer_channel.PREFIX + '1'*32)
            self.assertEqual(api.return_value.CreateFileW.call_args.args[5],0x00100000)
