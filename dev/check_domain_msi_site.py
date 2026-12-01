"""Read-only site preflight for a domain-authenticated GuardDesk MSI."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys


def host_name(value):
    host = value.rstrip('.').lower()
    if len(host) > 253 or not re.fullmatch(
        r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+', host
    ):
        raise ValueError('Expected a fully qualified GuardDesk Server name')
    return host


def verify_tls(host, port, ca, address, *, resolve=socket.getaddrinfo, connect=socket.create_connection):
    """Require the registered DNS address and verify the actual HTTPS host name."""
    addresses = {ipaddress.ip_address(result[4][0]) for result in resolve(host, port, type=socket.SOCK_STREAM)}
    expected = ipaddress.ip_address(address)
    if addresses != {expected}:
        raise ValueError('GuardDesk Server DNS does not resolve to the expected site address')
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with connect((str(expected), port), timeout=8) as tcp:
        with context.wrap_socket(tcp, server_hostname=host) as tls:
            return {'verified': True, 'protocol': tls.version()}


DIRECTORY_CHECK = r"""
$ErrorActionPreference = 'Stop'
$rootDse = [ADSI]'LDAP://RootDSE'
$domainRoot = [string]$rootDse.defaultNamingContext[0]
$domain = [DirectoryServices.DirectoryEntry]::new("LDAP://$domainRoot")
$flags = [DirectoryServices.AuthenticationTypes]'Secure, Signing, Sealing'
$domain.AuthenticationType = $flags
$approved = [DirectoryServices.DirectoryEntry]::new('LDAP://' + $env:GD_APPROVED_OU)
$approved.AuthenticationType = $flags
function Search-Computer($root, [string]$filter) {
  $searcher = [DirectoryServices.DirectorySearcher]::new($root)
  try {
    $searcher.Filter = '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))' + $filter + ')'
    $searcher.SizeLimit = 2
    $searcher.ServerTimeLimit = [TimeSpan]::FromSeconds(8)
    [void]$searcher.PropertiesToLoad.Add('objectGUID')
    $rows = $searcher.FindAll()
    try { return $rows.Count -eq 1 } finally { $rows.Dispose() }
  } finally { $searcher.Dispose() }
}
try {
  $domain.RefreshCache(@('distinguishedName','ms-DS-MachineAccountQuota'))
  $approved.RefreshCache(@('distinguishedName','objectClass'))
  $dn = [string]$approved.Properties['distinguishedName'].Value
  if (-not $dn.EndsWith(',' + $domainRoot, [StringComparison]::OrdinalIgnoreCase) -or
      $approved.Properties['objectClass'] -notcontains 'organizationalUnit') {
    throw 'The approved workstation scope is not an organizational unit in the local AD domain.'
  }
  $localComputer = $env:COMPUTERNAME
  if ($localComputer -notmatch '^[A-Za-z0-9-]{1,15}$') { throw 'Unexpected local computer account name.' }
  $machine = Search-Computer $approved ('(sAMAccountName=' + $localComputer + '$)')
  $server = Search-Computer $domain ('(dNSHostName=' + $env:GD_SERVER_FQDN + ')')
  [pscustomobject]@{
    local_computer_in_approved_scope = $machine
    server_computer_in_directory = $server
    domain_join_quota = [int]$domain.Properties['ms-DS-MachineAccountQuota'].Value
  } | ConvertTo-Json -Compress
} finally { $approved.Dispose(); $domain.Dispose(); $rootDse.Dispose() }
"""


def verify_directory(host, approved_ou):
    if not approved_ou.casefold().startswith('ou=') or re.search(r'[/\x00-\x1f]', approved_ou):
        raise ValueError('Expected a company workstation organizational unit')
    from internal_signing import windows_powershell
    # Both values arrive as data. They never become PowerShell script text.
    raw = windows_powershell(DIRECTORY_CHECK, GD_APPROVED_OU=approved_ou, GD_SERVER_FQDN=host)
    return json.loads(raw.decode('utf-8-sig'))


def check(host, port, ca, address, approved_ou):
    host = host_name(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('GuardDesk Server port must be between 1 and 65535')
    directory = verify_directory(host, approved_ou)
    try:
        tls = verify_tls(host, port, ca, address)
    except (OSError, ValueError) as exc:
        tls = {'verified': False, 'error': str(exc)}
    return {
        'host': host,
        'port': port,
        **directory,
        'https': tls,
        'site_preflight_passed': (directory['local_computer_in_approved_scope']
                                  and directory['server_computer_in_directory'] and tls['verified']),
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', required=True)
    parser.add_argument('--port', default=8787, type=int)
    parser.add_argument('--address', required=True)
    parser.add_argument('--ca', type=Path, required=True)
    parser.add_argument('--approved-ou', required=True)
    args = parser.parse_args()
    try:
        report = check(args.host, args.port, args.ca, args.address, args.approved_ou)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')
    print(json.dumps(report, indent=2))
    sys.exit(0 if report['site_preflight_passed'] else 1)
