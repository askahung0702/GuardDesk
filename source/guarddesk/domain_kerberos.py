"""Windows Kerberos with mutual authentication and a GuardDesk TLS channel binding."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
import struct

from cryptography import x509


MAX_PROOF = 40 * 1024
MAX_STEPS = 4
CONTINUE = 0x00090312
COMPLETE_NEEDED, COMPLETE_AND_CONTINUE = 0x00090313, 0x00090314
MUTUAL, REPLAY, ALLOCATE = 0x2, 0x4, 0x100
CLIENT_INTEGRITY, SERVER_INTEGRITY = 0x10000, 0x20000
NATIVE_DATA = 0x10


class AuthenticationError(PermissionError):
    pass


def tls_binding(certificate_der):
    leaf = x509.load_der_x509_certificate(certificate_der)
    algorithm = leaf.signature_hash_algorithm
    name = algorithm.name if algorithm else 'sha256'
    if name in ('md5', 'sha1'):
        name = 'sha256'
    value = b'tls-server-end-point:' + hashlib.new(name, certificate_der).digest()
    return struct.pack('<8I', 0, 0, 0, 0, 0, 0, len(value), 32) + value


class Handle(c.Structure):
    _fields_ = [('lower', c.c_size_t), ('upper', c.c_size_t)]


class Buffer(c.Structure):
    _fields_ = [('size', w.ULONG), ('kind', w.ULONG), ('data', c.c_void_p)]


class Description(c.Structure):
    _fields_ = [('version', w.ULONG), ('count', w.ULONG), ('buffers', c.POINTER(Buffer))]


class Buffers:
    def __init__(self, items):
        self.storage = [c.create_string_buffer(data) for _, data in items]
        self.entries = (Buffer * len(items))(*(
            Buffer(len(data), kind, c.cast(backing, c.c_void_p))
            for (kind, data), backing in zip(items, self.storage)))
        self.desc = Description(0, len(items), self.entries)


def configure(dll, name, types):
    call = getattr(dll, name)
    call.argtypes = types
    call.restype = w.LONG
    return call


class Kerberos:
    def __init__(self, binding, *, target=None):
        dll = c.WinDLL('secur32', use_last_error=True)
        handle, buffer = c.POINTER(Handle), c.POINTER(Description)
        stamp, flags = c.POINTER(w.FILETIME), c.POINTER(w.ULONG)
        self.acquire = configure(dll, 'AcquireCredentialsHandleW',
                                 [w.LPCWSTR, w.LPCWSTR, w.ULONG, c.c_void_p, c.c_void_p, c.c_void_p,
                                  c.c_void_p, handle, stamp])
        self.initialize = configure(dll, 'InitializeSecurityContextW',
                                   [handle, handle, w.LPCWSTR, w.ULONG, w.ULONG, w.ULONG, buffer,
                                    w.ULONG, handle, buffer, flags, stamp])
        self.accept = configure(dll, 'AcceptSecurityContext',
                                [handle, handle, buffer, w.ULONG, w.ULONG, handle, buffer, flags, stamp])
        self.complete_token = configure(dll, 'CompleteAuthToken', [handle, buffer])
        self.token = configure(dll, 'QuerySecurityContextToken', [handle, c.POINTER(w.HANDLE)])
        self.free_buffer = configure(dll, 'FreeContextBuffer', [c.c_void_p])
        self.delete = configure(dll, 'DeleteSecurityContext', [handle])
        self.free = configure(dll, 'FreeCredentialsHandle', [handle])
        self.credential, self.context = Handle(), Handle()
        self.binding, self.target = binding, target
        self.ready = self.complete = False

    def __enter__(self):
        status = self.acquire(None, 'Kerberos', 2 if self.target else 1, None, None, None, None,
                              c.byref(self.credential), c.byref(w.FILETIME()))
        if status:
            raise AuthenticationError(f'無法取得 Windows Kerberos 憑證 (0x{status & 0xffffffff:08x})')
        return self

    def __exit__(self, *_):
        if self.context.lower or self.context.upper:
            self.delete(c.byref(self.context))
        self.free(c.byref(self.credential))

    def step(self, proof=None):
        if self.complete or (not self.target or self.ready) != (proof is not None):
            raise AuthenticationError('Kerberos 交換順序不正確')
        if proof is not None and not 0 < len(proof) <= MAX_PROOF:
            raise AuthenticationError('Kerberos 端點驗證資料大小不正確')
        items = [(14, self.binding)]
        if proof is not None:
            items.insert(0, (2, proof))
        source = Buffers(items)
        dest = Buffer(0, 2, None)
        output = Description(0, 1, c.pointer(dest))
        state = c.byref(self.context)
        flags, stamp = w.ULONG(), w.FILETIME()
        asked = MUTUAL | REPLAY | ALLOCATE
        try:
            if self.target:
                integrity = CLIENT_INTEGRITY
                status = self.initialize(c.byref(self.credential), state if self.ready else None,
                                         self.target, asked | integrity, 0, NATIVE_DATA,
                                         c.byref(source.desc), 0, state, c.byref(output),
                                         c.byref(flags), c.byref(stamp))
            else:
                integrity = SERVER_INTEGRITY
                status = self.accept(c.byref(self.credential), state if self.ready else None, c.byref(source.desc),
                                     asked | integrity, NATIVE_DATA, state, c.byref(output),
                                     c.byref(flags), c.byref(stamp))
            if status in (COMPLETE_NEEDED, COMPLETE_AND_CONTINUE):
                completion = self.complete_token(state, c.byref(output))
                if completion:
                    raise AuthenticationError(f'無法完成 Kerberos 驗證資料 (0x{completion & 0xffffffff:08x})')
                status = CONTINUE if status == COMPLETE_AND_CONTINUE else 0
            self.ready = True
            if status not in (0, CONTINUE) or dest.size > MAX_PROOF or (dest.size and not dest.data):
                raise AuthenticationError(f'Windows Kerberos 驗證失敗 (0x{status & 0xffffffff:08x})')
            if not status:
                wanted_flags = MUTUAL | REPLAY | integrity
                if flags.value & wanted_flags != wanted_flags:
                    raise AuthenticationError('Kerberos 未建立所需的相互驗證')
                self.complete = True
            return c.string_at(dest.data, dest.size) if dest.size else b''
        finally:
            if dest.data:
                self.free_buffer(dest.data)

    def peer_sid(self):
        if not self.complete or self.target:
            raise AuthenticationError('Kerberos 用戶端身分尚未驗證')
        token = w.HANDLE()
        if self.token(c.byref(self.context), c.byref(token)):
            raise AuthenticationError('無法取得已驗證的 Windows 電腦身分')
        from .source_permissions import WindowsSecurity
        security = WindowsSecurity()
        try:
            size = w.DWORD()
            security.adv.GetTokenInformation(token, 1, None, 0, c.byref(size))
            if not 0 < size.value <= 4096:
                raise AuthenticationError('Windows Kerberos SID 格式不符')
            result = c.create_string_buffer(size.value)
            if not security.adv.GetTokenInformation(token, 1, result, len(result), c.byref(size)):
                raise AuthenticationError('無法讀取 Windows Kerberos SID')
            return security.sid(c.cast(result, c.POINTER(c.c_void_p))[0])
        finally:
            security.kernel.CloseHandle(token)
