"""The machine administrator provisions the bootstrap and publisher independently of enrollment."""
import hashlib
import json
import re
import sys
from pathlib import Path

from . import __version__
from .native_browser_identity import protected_browser_image, signed_publisher
from .remote_trial import enabled
from .update_native import folder
from .update_packages import plain


def release_directory():
    # Keep the public, read-only bootstrap separate from private service/data ACLs.
    return folder(38).parent / 'GuardDesk Setup' / ('remote-trial' if enabled() else 'standard') / __version__


def publisher_pin():
    policy = release_directory().parents[1] / 'publisher.sha256'
    protected_browser_image(policy)
    with policy.open('rb') as stream:
        raw = stream.read(67)
    if not re.fullmatch(rb'[0-9a-fA-F]{64}(?:\r?\n)?', raw):
        raise PermissionError('公司安裝發行者指紋格式不正確')
    return raw.strip().decode('ascii').lower()


def verify_publisher(image, expected):
    if signed_publisher(image, certificate_sha256=True) != expected:
        raise PermissionError('安裝元件的簽署發行者與公司核准指紋不符')


def trusted_bootstrap():
    try:
        image = release_directory() / 'GuardDeskSetup.exe'
        protected_browser_image(image)
        from .source_permissions import WindowsSecurity, validate_descriptor, SYSTEM, ADMINISTRATORS
        security = WindowsSecurity()
        for directory in list(image.parents)[:3]:
            validate_descriptor(directory, *security.descriptor(directory), {SYSTEM, ADMINISTRATORS})
        verify_publisher(image, publisher_pin())
        return image
    except (ValueError, OSError) as exc:
        raise PermissionError('GUARDDESK_STAGE=installer_trust\n公司安裝入口或發行者驗證失敗。請 MIS 核對受保護位置的同版 GuardDeskSetup.exe、權限與簽章。') from exc


def verify_programs(root):
    """Check all GuardDesk PE roles on the protected copy, including service/rollback targets."""
    from .update_packages import MAX_FILES
    pin = publisher_pin()
    verify_publisher(root / 'GuardDesk.exe', pin)
    for count, path in enumerate(root.rglob('*'), 1):
        if count > 2 * MAX_FILES:
            raise ValueError('受保護安裝元件數量超過上限')
        if (path.name.casefold().startswith('guarddesk') and path.suffix.casefold() in ('.exe','.dll')
                and path != root / 'GuardDesk.exe'):
            verify_publisher(plain(path), pin)


def require_staged_runtime(source):
    root = release_directory()
    app = plain(source)
    image = app / ('GuardDeskInstaller.exe' if enabled() else 'GuardDesk.exe')
    if (not getattr(sys, 'frozen', False) or Path(sys.executable) != image
            or app.name != 'app' or app.parent.parent != root
            or not re.fullmatch(r'stage-[0-9a-f]{32}', app.parent.name)):
        raise PermissionError('GUARDDESK_STAGE=installer_trust\n高權限安裝只接受公司安裝入口建立的受保護元件。')
    protected_browser_image(image)
    verify_publisher(image, publisher_pin())


def require_enrollment_authority(settings, ca_bytes):
    # Otherwise a writable first-install configuration could nominate its own
    # update signer and replace all of the verified programs on the next update.
    path = release_directory().parents[1] / 'enrollment-trust.json'
    try:
        protected_browser_image(path)
        with path.open('rb') as stream:
            raw = stream.read(4097)
        if len(raw) > 4096 or not ca_bytes or len(ca_bytes) > 65536:
            raise ValueError('missing enrollment trust')
        expected = {'server':settings['server'], 'update_key':settings['update_key'],
                    'ca_sha256':hashlib.sha256(ca_bytes).hexdigest()}
        if json.loads(raw) != expected or not expected['server'].lower().startswith('https://'):
            raise ValueError('enrollment authority mismatch')
    except (KeyError, ValueError, OSError) as exc:
        raise PermissionError('GUARDDESK_STAGE=installer_trust\n此中心、CA 或更新公鑰與公司佈建的安裝資料不符。') from exc
