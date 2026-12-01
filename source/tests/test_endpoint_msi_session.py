from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from guarddesk import endpoint_msi_session as session


class EndpointMsiSessionTests(unittest.TestCase):
    def test_completion_requires_acknowledged_agent_heartbeat(self):
        result = {'scope': 'machine', 'version': session.__version__, 'status': 'installed'}
        token = lambda: self.fail('The fixture must not request an enrollment token')
        with patch.object(session, 'install', return_value=result) as install:
            with patch.object(session, 'confirm_center_online', side_effect=[
                {'center_connection': 'unconfirmed'}, {'center_connection': 'confirmed'},
            ]) as confirm:
                self.assertFalse(session.complete('connection.json', token))
                self.assertTrue(session.complete('connection.json', token))
        install.assert_called_with('connection.json', token_provider=token)
        confirm.assert_called_with(result)

    def test_existing_other_version_cannot_count_as_msi_success(self):
        result = {'scope': 'machine', 'version': '0.0.1', 'status': 'already_installed'}
        with patch.object(session, 'install', return_value=result), patch.object(session, 'confirm_center_online') as confirm:
            with self.assertRaisesRegex(ValueError, '由管理中心更新'):
                session.complete('connection.json', None)
        confirm.assert_not_called()

    def test_domain_msi_does_not_prompt_even_if_automatic_enrollment_fails(self):
        dialog = Mock()
        gui = SimpleNamespace(Tk=Mock(), messagebox=Mock(), simpledialog=dialog)
        with patch.dict('sys.modules', {'tkinter': gui}), patch.object(session, 'interactive_session', return_value=True), \
                patch.object(session, 'is_admin', return_value=False), \
                patch.object(session, 'complete', side_effect=PermissionError('not a company computer')) as complete:
            self.assertEqual(session.activate('connection.json', domain_enrollment=True), 1)
        complete.assert_called_once_with('connection.json', None, domain_enrollment=True)
        dialog.askstring.assert_not_called()

    def test_downloaded_msi_never_prompts_for_a_code(self):
        dialog = Mock()
        gui = SimpleNamespace(Tk=Mock(), messagebox=Mock(), simpledialog=dialog)
        with patch.dict('sys.modules', {'tkinter': gui}), patch.object(session, 'interactive_session', return_value=True), \
                patch.object(session, 'is_admin', return_value=False), \
                patch.object(session, 'complete', side_effect=session.GrantUnavailable()) as complete:
            self.assertEqual(session.activate('connection.json', downloaded_msi='download.msi'), 1)
        complete.assert_called_once_with('connection.json', None, downloaded_msi='download.msi')
        dialog.askstring.assert_not_called()
        self.assertIn('重新下載', gui.messagebox.showerror.call_args.args[1])
