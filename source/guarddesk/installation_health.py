"""Read-only diagnostics for the installed machine worker. Never authorizes an install."""
import ctypes
from ctypes import wintypes as w
import os
import sys
import threading
import time
from pathlib import Path

FIELDS = {
    'publisher': ('ok', 'missing', 'invalid', 'unknown'),
    'enrollment': ('ok', 'missing', 'invalid', 'unknown'),
    'root': ('ok', 'missing', 'unknown'),
    'signature': ('ok', 'invalid', 'unknown'),
    'broker_signature': ('ok', 'missing', 'invalid', 'unknown'),
    'refresh': ('ok', 'identity_error', 'error', 'unknown'),
}


def sanitize(value):
    """Never accept extra data (paths, certificate bytes or installation settings)."""
    if not isinstance(value, dict) or set(value) != set(FIELDS):
        return None
    if not all(isinstance(value[k], str) and value[k] in choices for k, choices in FIELDS.items()):
        return None
    return {k: value[k] for k in FIELDS}


# ctypes retains POINTER target types. Share layouts only, never per-call values or handles.
class Blob(ctypes.Structure):
    _fields_ = [('size', w.DWORD), ('data', ctypes.c_void_p)]


class Context(ctypes.Structure):
    _fields_ = [('encoding', w.DWORD), ('encoded', ctypes.c_void_p), ('size', w.DWORD)]


def machine_root(pin, *, details=None):
    """Look up the exact public DER SHA-256 in the existing local-machine ROOT store."""
    raw = bytes.fromhex(pin)
    if len(raw) != 32:
        return 'unknown'
    api = ctypes.WinDLL('crypt32', use_last_error=True)
    api.CertOpenStore.argtypes = [ctypes.c_void_p, w.DWORD, ctypes.c_void_p, w.DWORD, w.LPCWSTR]
    api.CertOpenStore.restype = ctypes.c_void_p
    api.CertFindCertificateInStore.argtypes = [ctypes.c_void_p, w.DWORD, w.DWORD, w.DWORD,
                                               ctypes.POINTER(Blob), ctypes.c_void_p]
    api.CertFindCertificateInStore.restype = ctypes.c_void_p
    api.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    api.CertCloseStore.argtypes = [ctypes.c_void_p, w.DWORD]
    # CERT_STORE_PROV_SYSTEM_W, LOCAL_MACHINE | OPEN_EXISTING | READONLY
    store = api.CertOpenStore(10, 0, None, 0x20000 | 0x4000 | 0x8000, 'ROOT')
    if not store:
        return 'unknown'
    try:
        digest = ctypes.create_string_buffer(raw)
        blob = Blob(len(raw), ctypes.addressof(digest))
        context = api.CertFindCertificateInStore(store, 1, 0, 22 << 16, ctypes.byref(blob), None)
        if not context:
            # ctypes may expose CRYPT_E_NOT_FOUND as a signed Windows LONG.
            return 'missing' if (ctypes.get_last_error() & 0xffffffff) == 0x80092004 else 'unknown'
        try:
            if details is not None:
                # Copy only the matching public certificate while its context is live.
                # No certificate bytes, subject or local paths leave this process.
                from cryptography import x509
                item = Context.from_address(context)
                if item.encoded and 0 < item.size <= 65536:
                    certificate = x509.load_der_x509_certificate(ctypes.string_at(item.encoded, item.size))
                    details['publisher_expires'] = int(certificate.not_valid_after_utc.timestamp())
        finally:
            api.CertFreeCertificateContext(context)
        return 'ok'
    finally:
        api.CertCloseStore(store, 0)


TRUST_FIELDS = ('publisher','enrollment','root','signature','broker_signature')


def complete(evidence):
    """Updater maintenance is independent of the five installation trust checks."""
    return isinstance(evidence, dict) and all(evidence.get(k) == 'ok' for k in TRUST_FIELDS)


def require_machine_publisher():
    """Only the approved MSI or independent company policy can provision this root."""
    from .installer_trust import publisher_pin
    try:
        root = machine_root(publisher_pin())
    except (OSError, ValueError, AttributeError) as exc:
        raise PermissionError('GUARDDESK_STAGE=installer_trust\n無法核對公司發行者指紋與電腦憑證庫。') from exc
    if root != 'ok':
        detail = '電腦缺少公司簽署憑證' if root == 'missing' else '電腦憑證庫讀取未確認'
        raise PermissionError('GUARDDESK_STAGE=installer_trust\n' + detail + '，請 MIS 核對公司佈建。')


def require_installed(agent, native):
    """Gate a new switch, never a rollback. Use the worker image even in the broker."""
    evidence = inspect_installation(agent, native_image=native / 'GuardDesk.exe')
    if not complete(evidence):
        raise PermissionError('安裝信任尚未完整核對，保留舊版。請 MIS 核對公司憑證、站台資料與兩個程式的簽章。')


def inspect_installation(agent, *, native_image=None, details=None):
    from . import installer_trust as trust
    from .update_packages import plain
    result = dict.fromkeys(FIELDS, 'unknown')
    base = trust.release_directory().parents[1]
    try:
        plain(base / 'publisher.sha256').stat()
        pin = trust.publisher_pin()
    except FileNotFoundError:
        result['publisher'] = 'missing'
    except (OSError, ValueError):
        result['publisher'] = 'invalid'
    else:
        result['publisher'] = 'ok'
        try:
            result['root'] = machine_root(pin) if details is None else machine_root(pin, details=details)
        except (OSError, ValueError, AttributeError):
            pass  # An unavailable store is not evidence of a missing certificate.
        image = Path(sys.executable) if native_image is None else native_image
        for key, path in (('signature', image), ('broker_signature', image.parent.parent/'Updater'/'GuardDesk.exe')):
            try:
                plain(path).stat()
                trust.verify_publisher(path, pin)
                result[key] = 'ok'
            except FileNotFoundError:
                result[key] = 'missing' if key == 'broker_signature' else 'invalid'
            except (OSError, ValueError):
                result[key] = 'invalid'
    try:
        plain(base / 'enrollment-trust.json').stat()
        ca_path = plain(agent.config_path.parent / 'company-ca.pem')
        if 'ca' in agent.config and (not isinstance(agent.config['ca'], str)
                                     or Path(agent.config['ca']) != ca_path):
            raise ValueError('installed CA path mismatch')
        with ca_path.open('rb') as stream:
            ca = stream.read(65537)
        if len(ca) > 65536:
            raise ValueError('oversize CA')
        trust.require_enrollment_authority(agent.config, ca)
        result['enrollment'] = 'ok'
    except FileNotFoundError:
        result['enrollment'] = 'missing'
    except (OSError, ValueError):
        result['enrollment'] = 'invalid'
    return result


def start(agent, stop):
    """One low-frequency check off the heartbeat and policy threads."""
    from .machine_service import enabled
    from .machine_agent import eligible
    from .remote_trial import enabled as trial
    if os.name != 'nt' or not enabled() or trial() or not eligible(agent):
        return

    wake = agent.certificate_wake = threading.Event()

    def sample():
        while not stop.is_set():
            if getattr(agent, 'idle_revision', 0):
                agent.installation_sample = None
                stop.wait(30)
                continue
            wake.clear()
            challenge = getattr(agent, 'certificate_request', None)
            details = {}
            try:
                result = inspect_installation(agent, details=details)
            except Exception:
                details.clear()
                result = dict.fromkeys(FIELDS, 'unknown')
            if challenge:
                details['certificate_check'] = challenge
            agent.installation_sample = (time.monotonic(), result, details)
            # Keep WinVerifyTrust off the policy thread and bound requested resampling.
            deadline = time.monotonic() + 300
            if stop.wait(10):
                break
            while not stop.is_set() and time.monotonic() < deadline and not wake.wait(2):
                pass

    threading.Thread(target=sample, name='GuardDesk-InstallationHealth', daemon=True).start()


def request_check(agent, challenge):
    import re
    wake = getattr(agent, 'certificate_wake', None)
    if (wake is not None and isinstance(challenge, str) and re.fullmatch('[0-9a-f]{32}', challenge)
            and challenge != getattr(agent, 'certificate_request', None)):
        agent.certificate_request = challenge
        wake.set()


def snapshot(agent, *, details=None):
    sampled = getattr(agent, 'installation_sample', None)
    if not sampled or getattr(agent, 'idle_revision', 0):
        return None
    at, result = sampled[:2]
    if not 0 <= time.monotonic() - at < 600:
        return None
    if details is not None and len(sampled) == 3:
        details.update(sampled[2])
    return {**result, 'refresh': getattr(agent, 'updater_check', 'unknown')}
