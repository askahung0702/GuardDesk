param(
    [ValidateSet('Install','Uninstall','Status')][string]$Action='Install',
    [Parameter(Mandatory=$true)][string]$SourceDirectory,
    [Parameter(Mandatory=$true)][string]$SourceConfig
)
throw 'Legacy installer retired. Use the company-provisioned signed GuardDesk setup entry.'
