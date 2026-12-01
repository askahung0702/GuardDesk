"""Read MSI Authenticode provider state and compare the two Windows chain engines offline."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
from pathlib import Path
import re
import uuid


class FileInfo(c.Structure):
    _fields_ = [('size', w.DWORD), ('path', w.LPCWSTR), ('handle', w.HANDLE), ('subject', w.LPVOID)]


class TrustData(c.Structure):
    _fields_ = [('size', w.DWORD), ('callback', w.LPVOID), ('client', w.LPVOID), ('ui', w.DWORD),
                ('revocation', w.DWORD), ('choice', w.DWORD), ('file', c.POINTER(FileInfo)),
                ('action', w.DWORD), ('state', w.HANDLE), ('url', w.LPCWSTR), ('flags', w.DWORD),
                ('context', w.DWORD), ('settings', w.LPVOID)]


class Signer(c.Structure):
    _fields_ = [('size', w.DWORD), ('verify_as_of', w.FILETIME), ('cert_count', w.DWORD),
                ('certs', w.LPVOID), ('kind', w.DWORD), ('signer', w.LPVOID),
                ('error', w.DWORD), ('counter_count', w.DWORD), ('counters', w.LPVOID), ('chain', w.LPVOID)]


class Certificate(c.Structure):
    _fields_ = [('encoding', w.DWORD), ('der', w.LPVOID), ('length', w.DWORD),
                ('info', w.LPVOID), ('store', w.HANDLE)]


class ProviderCert(c.Structure):
    _fields_ = [('size', w.DWORD), ('cert', c.POINTER(Certificate))]


class Usage(c.Structure):
    _fields_ = [('count', w.DWORD), ('oids', c.POINTER(c.c_char_p))]


class UsageMatch(c.Structure):
    _fields_ = [('kind', w.DWORD), ('usage', Usage)]


class ChainParameters(c.Structure):
    _fields_ = [('size', w.DWORD), ('requested', UsageMatch)]


class ChainPrefix(c.Structure):
    _fields_ = [('size', w.DWORD), ('errors', w.DWORD), ('info', w.DWORD)]


class NameBlob(c.Structure):
    _fields_ = [('length', w.DWORD), ('data', c.c_char_p)]


GUID = c.c_ubyte * 16
CODE_SIGNING = b'1.3.6.1.5.5.7.3.3'
TIME_STAMPING = b'1.3.6.1.5.5.7.3.8'
UNTRUSTED_ROOT = 0x20
PARTIAL_CHAIN = 0x10000


def bind(dll, name, result, *arguments):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = arguments, result
    return fn


def chain_status(crypt, cert, when, oid, machine):
    """Include embedded intermediates, but obtain root trust from the specified engine."""
    get_chain = bind(crypt, 'CertGetCertificateChain', w.BOOL, w.HANDLE, c.POINTER(Certificate),
                     c.POINTER(w.FILETIME), w.HANDLE, c.POINTER(ChainParameters), w.DWORD, w.LPVOID,
                     c.POINTER(c.POINTER(ChainPrefix)))
    free_chain = bind(crypt, 'CertFreeCertificateChain', None, c.POINTER(ChainPrefix))
    oids = (c.c_char_p * 1)(oid)
    params = ChainParameters(c.sizeof(ChainParameters), UsageMatch(0, Usage(1, oids)))
    result = c.POINTER(ChainPrefix)()
    # Cache-only AIA/CRL, disable root auto-update and AIA downloads; check chain except root.
    flags = 0x4 | 0x100 | 0x2000 | 0x40000000 | 0x80000000
    if not get_chain(1 if machine else None, cert, when, cert.contents.store,
                     c.byref(params), flags, None, c.byref(result)):
        return {'status': 'unavailable', 'api_error': c.get_last_error()}
    try:
        errors = result.contents.errors
        return {'status': 'untrusted' if errors else 'trusted', 'errors': errors}
    finally:
        free_chain(result)


def provider_certificate(trust, signer):
    if not signer or signer.contents.size < c.sizeof(Signer) or not signer.contents.cert_count:
        return None
    get_cert = bind(trust, 'WTHelperGetProvCertFromChain', c.POINTER(ProviderCert), c.POINTER(Signer), w.DWORD)
    entry = get_cert(signer, 0)
    if entry and entry.contents.size >= c.sizeof(ProviderCert) and entry.contents.cert:
        return entry.contents.cert
    return None


def publisher_membership(crypt, store, der):
    """Read certificates matching this subject; a second, different certificate is a conflict."""
    from cryptography import x509
    cert_ptr = c.POINTER(Certificate)
    find = bind(crypt, 'CertFindCertificateInStore', cert_ptr, w.HANDLE, w.DWORD, w.DWORD,
                w.DWORD, w.LPVOID, cert_ptr)
    free = bind(crypt, 'CertFreeCertificateContext', w.BOOL, cert_ptr)
    try:
        subject = x509.load_der_x509_certificate(der).subject.public_bytes()
    except ValueError:
        return 'unavailable'
    blob = NameBlob(len(subject), subject)
    current = None
    result = 'absent'
    try:
        while True:
            # CERT_FIND_SUBJECT_NAME. The API consumes the previous context on every call.
            current = find(store, 1, 0, 0x20007, c.byref(blob), current)
            if not current:
                return result if (c.get_last_error() & 0xffffffff) == 0x80092004 else 'unavailable'
            if not current.contents.der or not 0 < current.contents.length <= 1024 * 1024:
                return 'unavailable'
            if der != c.string_at(current.contents.der, current.contents.length):
                return 'same_subject_conflict'
            result = 'already_present'
    finally:
        if current:
            free(current)


def machine_publisher_membership(crypt, der):
    open_store = bind(crypt, 'CertOpenStore', w.HANDLE, w.LPVOID, w.DWORD, w.HANDLE, w.DWORD, w.LPCWSTR)
    close = bind(crypt, 'CertCloseStore', w.BOOL, w.HANDLE, w.DWORD)
    # SYSTEM_W, LocalMachine, READONLY, OPEN_EXISTING. Never create an absent store.
    store = open_store(10, 0, None, 0x20000 | 0x8000 | 0x4000, 'TrustedPublisher')
    if not store:
        return 'unavailable'
    try:
        return publisher_membership(crypt, store, der)
    finally:
        close(store, 0)


def inspect_signature(path, expected_publisher=None):
    trust = c.WinDLL('wintrust', use_last_error=True)
    crypt = c.WinDLL('crypt32', use_last_error=True)
    verify = bind(trust, 'WinVerifyTrust', w.LONG, w.HWND, c.POINTER(GUID), c.POINTER(TrustData))
    get_provider = bind(trust, 'WTHelperProvDataFromStateData', w.LPVOID, w.HANDLE)
    get_signer = bind(trust, 'WTHelperGetProvSignerFromChain', c.POINTER(Signer),
                      w.LPVOID, w.DWORD, w.BOOL, w.DWORD)
    policy = GUID.from_buffer_copy(uuid.UUID('00aac56b-cd44-11d0-8cc2-00c04fc295ee').bytes_le)
    file = FileInfo(c.sizeof(FileInfo), str(path), None, None)
    data = TrustData()
    data.size, data.ui, data.choice, data.action = c.sizeof(data), 2, 1, 1
    data.file = c.pointer(file)
    # Same cache-only, no UI Authenticode policy as guarddesk.native_browser_identity.
    data.flags = 0x1000 | 0x80
    try:
        rc = verify(w.HWND(-1), c.byref(policy), c.byref(data)) & 0xffffffff
        report = {'authenticode_error': rc, 'signer_sha256': None, 'current_user': None,
                  'local_machine_trusted_publisher': 'not_checked',
                  'local_machine': None, 'timestamp': 'unavailable', 'timestamp_machine_chain': None}
        provider = get_provider(data.state) if data.state else None
        signer = get_signer(provider, 0, False, 0) if provider else None
        cert = provider_certificate(trust, signer)
        if not cert:
            return report
        if not cert.contents.der or not 0 < cert.contents.length <= 1024 * 1024:
            raise ValueError('Invalid signer certificate in Windows trust provider state')
        der = c.string_at(cert.contents.der, cert.contents.length)
        report['signer_sha256'] = hashlib.sha256(der).hexdigest()
        if report['signer_sha256'] == expected_publisher:
            report['local_machine_trusted_publisher'] = machine_publisher_membership(crypt, der)
        # Use Authenticode's signing time only when WinTrust has verified the timestamp.
        counter = get_signer(provider, 0, True, 0) if signer.contents.counter_count else None
        tsa = provider_certificate(trust, counter)
        verified_time = bool(rc == 0 and tsa and not counter.contents.error and counter.contents.kind & 0x10)
        when = c.byref(signer.contents.verify_as_of) if verified_time else None
        report['current_user'] = chain_status(crypt, cert, when, CODE_SIGNING, False)
        report['local_machine'] = chain_status(crypt, cert, when, CODE_SIGNING, True)
        if not signer.contents.counter_count:
            report['timestamp'] = 'missing'
        else:
            report['timestamp'] = 'verified' if verified_time else 'present_unverified'
            if verified_time:
                report['timestamp_machine_chain'] = chain_status(crypt, tsa, when, TIME_STAMPING, True)
        return report
    finally:
        data.action = 2  # WTD_STATEACTION_CLOSE
        verify(w.HWND(-1), c.byref(policy), c.byref(data))


def findings(report, pin):
    errors = []
    rc = report['authenticode_error']
    if rc:
        errors.append({0x800B0100: 'unsigned', 0x80096010: 'invalid_file_digest'}.get(rc, 'authenticode_failed'))
    signer = report['signer_sha256']
    if signer != pin:
        errors.append('wrong_publisher' if signer else 'signer_unavailable')
    machine = report['local_machine'] or {}
    user = report['current_user'] or {}
    if machine.get('status') != 'trusted':
        if user.get('status') == 'trusted' and machine.get('errors') in (UNTRUSTED_ROOT, PARTIAL_CHAIN,
                                                                          UNTRUSTED_ROOT | PARTIAL_CHAIN):
            errors.append('current_user_trust_only')
        elif signer:
            errors.append('machine_signer_chain_failed')
    if report['timestamp'] != 'verified':
        errors.append('timestamp_' + report['timestamp'])
    elif (report['timestamp_machine_chain'] or {}).get('status') != 'trusted':
        errors.append('machine_timestamp_chain_failed')
    return errors


def diagnose(path, publisher):
    if not isinstance(publisher, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', publisher):
        raise ValueError('An independently approved publisher SHA-256 is required')
    path = Path(path).absolute()
    if path.suffix.lower() != '.msi' or path.anchor.startswith('\\\\'):
        raise ValueError('Select an MSI on a local disk')
    get_drive = bind(c.WinDLL('kernel32'), 'GetDriveTypeW', w.UINT, w.LPCWSTR)
    if get_drive(path.anchor) not in (2, 3, 5, 6):
        raise ValueError('Select an MSI on a local disk')
    # Reject reparses root-to-leaf before ever accessing children of a redirected folder.
    for part in (*reversed(path.parents), path):
        if part.lstat().st_file_attributes & 0x400:
            raise ValueError('Select a local MSI outside reparse points')
    with path.open('rb') as stream:
        if stream.read(8) != bytes.fromhex('d0cf11e0a1b11ae1'):
            raise ValueError('Not a Windows Installer compound database')
    from guarddesk.software_msi import api, handle
    dll = api()
    with handle(dll, dll.MsiOpenDatabaseW, str(path), None):
        report = inspect_signature(path, publisher.lower())
    report['findings'] = findings(report, publisher.lower())
    return report
