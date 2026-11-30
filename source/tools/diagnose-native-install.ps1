# Run as the account that initiated setup. The report belongs to that user.
Write-Output 'Inspect %LOCALAPPDATA%\GuardDeskPilotClient\runtime\agent\installation-diagnostic.json in the original user session.'
Write-Output 'For installer_trust, ask MIS to verify the managed GuardDeskSetup.exe and publisher policy before retrying Setup-Endpoint.cmd.'
