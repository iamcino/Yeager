"""Shared helpers for Windows Authenticode signing scripts.

Typed Windows CryptoAPI bindings; no PowerShell or Python packages. The
certificate-store and Authenticode operations use the same Win32 primitives
that the PowerShell signing scripts used through their cmdlets.
SPDX-License-Identifier: MIT
"""
import base64
import ctypes as c
from ctypes import wintypes as w
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

def get_repo_root():
    start = Path(__file__).resolve().parent
    for candidate in (start, *start.parents):
        if (candidate / ".git").exists():
            return candidate
    return start.parents[1]


REPO_ROOT = get_repo_root()


def configure(project_name=None):
    global PROJECT_NAME, PUBLIC_CERT_PATH, SIGNING_DIR, LOCAL_PFX_PATH, PASSWORD_PATH
    PROJECT_NAME = project_name or os.environ.get("CODESIGN_PROJECT_NAME") or REPO_ROOT.name
    PUBLIC_CERT_PATH = REPO_ROOT / "docs" / "signing" / f"{PROJECT_NAME}-codesign.cer"
    SIGNING_DIR = REPO_ROOT / ".signing"
    LOCAL_PFX_PATH = SIGNING_DIR / f"{PROJECT_NAME}-codesign.pfx"
    PASSWORD_PATH = Path(os.environ.get("LOCALAPPDATA", "")) / f"{PROJECT_NAME}-signing" / "pfx-password.clixml"


configure()
DEFAULT_TIMESTAMP_URLS = ["http://timestamp.digicert.com", "http://timestamp.sectigo.com"]


def get_signtool():
    candidates = []
    roots = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "bin",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Kits" / "10" / "bin",
    ]
    for root in roots:
        if not root.is_dir():
            continue
        for path in root.rglob("signtool.exe"):
            if path.parent.name.lower() != "x64":
                continue
            version_text = "".join(ch if ch.isdigit() or ch == "." else "" for ch in path.parent.parent.name).strip(".")
            try:
                version = tuple(int(part) for part in version_text.split(".") if part != "")
            except ValueError:
                version = ()
            candidates.append((version, str(path)))
    if not candidates:
        raise RuntimeError("signtool.exe not found. Please install the Windows 10/11 SDK or Visual Studio C++ build tools.")
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return candidates[0][1]


def get_pinned_thumbprint():
    if not PUBLIC_CERT_PATH.is_file():
        raise RuntimeError(f"Public certificate not found: {PUBLIC_CERT_PATH}. Run tools\\signing\\new-cert.py first.")
    cert = load_cert(PUBLIC_CERT_PATH)
    try:
        return thumbprint(cert)
    finally:
        free_cert(cert)


def api(dll, name, restype, *types):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = restype, types
    return fn


class Blob(c.Structure):
    _fields_ = [('size', w.DWORD), ('data', c.c_void_p)]


class Algorithm(c.Structure):
    _fields_ = [('oid', c.c_char_p), ('params', Blob)]


class BitBlob(c.Structure):
    _fields_ = [('size', w.DWORD), ('data', c.c_void_p), ('unused', w.DWORD)]


class PublicKey(c.Structure):
    _fields_ = [('algorithm', Algorithm), ('key', BitBlob)]


class CertInfo(c.Structure):
    _fields_ = [('version', w.DWORD), ('serial', Blob), ('signature', Algorithm), ('issuer', Blob), ('not_before', w.FILETIME), ('not_after', w.FILETIME), ('subject', Blob), ('public_key', PublicKey), ('issuer_id', BitBlob), ('subject_id', BitBlob), ('extensions_count', w.DWORD), ('extensions', c.c_void_p)]


class Cert(c.Structure):
    _fields_ = [('encoding', w.DWORD), ('encoded', c.c_void_p), ('length', w.DWORD), ('info', c.POINTER(CertInfo)), ('store', c.c_void_p)]


PCert = c.POINTER(Cert)


def crypt32():
    return c.WinDLL('crypt32', use_last_error=True)


def check(value):
    if not value:
        raise c.WinError(c.get_last_error())
    return value


def load_cert(path):
    raw = Path(path).read_bytes()
    if raw.startswith(b'-----BEGIN'):
        raw = base64.b64decode(b''.join(raw.splitlines()[1:-1]))
    cert = api(crypt32(), 'CertCreateCertificateContext', PCert, w.DWORD, c.c_void_p, w.DWORD)(1, raw, len(raw))
    return check(cert)


def free_cert(cert):
    api(crypt32(), 'CertFreeCertificateContext', w.BOOL, PCert)(cert)


def certificate_bytes(cert):
    return c.string_at(cert.contents.encoded, cert.contents.length)


def thumbprint(cert):
    return hashlib.sha1(certificate_bytes(cert)).hexdigest().upper()


def name(blob):
    fn = api(crypt32(), 'CertNameToStrW', w.DWORD, w.DWORD, c.POINTER(Blob), w.DWORD, w.LPWSTR, w.DWORD)
    count = check(fn(1, c.byref(blob), 3 | 0x02000000, None, 0))
    buf = c.create_unicode_buffer(count)
    check(fn(1, c.byref(blob), 3 | 0x02000000, buf, count))
    return buf.value


def oid_name(oid):
    class OIDInfo(c.Structure):
        _fields_ = [('size', w.DWORD), ('oid', c.c_char_p), ('name', w.LPWSTR), ('group', w.DWORD), ('value', w.DWORD), ('extra', Blob)]
    p = api(crypt32(), 'CryptFindOIDInfo', c.POINTER(OIDInfo), w.DWORD, c.c_void_p, w.DWORD)(1, oid, 0)
    return p.contents.name if p else oid.decode('ascii')


def certificate_info(cert):
    info = cert.contents.info.contents
    expiry = ((info.not_after.dwHighDateTime << 32) | info.not_after.dwLowDateTime) / 10000000 - 11644473600
    subject, issuer = name(info.subject), name(info.issuer)
    return dict(signer=subject, thumbprintSha1=thumbprint(cert), keyAlgorithm=oid_name(info.public_key.algorithm.oid), signatureAlgorithm=oid_name(info.signature.oid), certificateNotAfter=datetime.fromtimestamp(expiry,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), selfSigned=subject == issuer)


def store_open(store='My'):
    return check(api(crypt32(), 'CertOpenStore', c.c_void_p, c.c_void_p, w.DWORD, c.c_void_p, w.DWORD, w.LPCWSTR)(10, 0, None, 0x00010000, store))


def store_close(store):
    api(crypt32(), 'CertCloseStore', w.BOOL, c.c_void_p, w.DWORD)(store, 0)


def find_cert(store, pin):
    raw = bytes.fromhex(pin)
    buf = c.create_string_buffer(raw)
    blob = Blob(len(raw), c.cast(buf, c.c_void_p))
    return api(crypt32(), 'CertFindCertificateInStore', PCert, c.c_void_p, w.DWORD, w.DWORD, w.DWORD, c.c_void_p, PCert)(store, 1, 0, 0x00010000, c.byref(blob), None)


def add_cert(store, cert):
    check(api(crypt32(), 'CertAddCertificateContextToStore', w.BOOL, c.c_void_p, PCert, w.DWORD, c.POINTER(PCert))(store, cert, 3, None))


def remove_cert(store, pin, delete_key=False):
    cert = find_cert(store, pin)
    if not cert:
        return False
    if delete_key:
        handle, spec, caller_free = c.c_void_p(), w.DWORD(), w.BOOL()
        check(api(crypt32(), 'CryptAcquireCertificatePrivateKey', w.BOOL, PCert, w.DWORD, c.c_void_p, c.POINTER(c.c_void_p), c.POINTER(w.DWORD), c.POINTER(w.BOOL))(cert, 0x00040000, None, c.byref(handle), c.byref(spec), c.byref(caller_free)))
        status = api(c.WinDLL('ncrypt'), 'NCryptDeleteKey', c.c_long, c.c_void_p, w.DWORD)(handle, 0)
        if status:
            free_cert(cert)
            raise OSError(f'NCryptDeleteKey failed: {status & 0xffffffff:08X}')
    check(api(crypt32(), 'CertDeleteCertificateFromStore', w.BOOL, PCert)(cert))
    return True


def inspect_pfx(path, password):
    raw = Path(path).read_bytes()
    buf = c.create_string_buffer(raw)
    blob = Blob(len(raw), c.cast(buf, c.c_void_p))
    temporary = check(api(crypt32(), 'PFXImportCertStore', c.c_void_p, c.POINTER(Blob), w.LPCWSTR, w.DWORD)(c.byref(blob), password, 0))
    try:
        cert = api(crypt32(), 'CertEnumCertificatesInStore', PCert, c.c_void_p, PCert)(temporary, None)
        check(cert)
        try:
            size = w.DWORD()
            has_key = api(crypt32(), 'CertGetCertificateContextProperty', w.BOOL, PCert, w.DWORD, c.c_void_p, c.POINTER(w.DWORD))(cert, 2, None, c.byref(size))
            if not has_key:
                raise RuntimeError('The PFX carries no private key.')
            return thumbprint(cert)
        finally:
            free_cert(cert)
    finally:
        store_close(temporary)


def import_pfx(path, password, pin=None, exportable=False):
    raw = Path(path).read_bytes()
    buf = c.create_string_buffer(raw)
    blob = Blob(len(raw), c.cast(buf, c.c_void_p))
    # Current-user keyset; persist for signtool, never place password in argv.
    temporary = check(api(crypt32(), 'PFXImportCertStore', c.c_void_p, c.POINTER(Blob), w.LPCWSTR, w.DWORD)(c.byref(blob), password, 0x1000 | (1 if exportable else 0)))
    target = None
    try:
        cert = find_cert(temporary, pin) if pin else api(crypt32(), 'CertEnumCertificatesInStore', PCert, c.c_void_p, PCert)(temporary, None)
        check(cert)
        try:
            actual = thumbprint(cert)
            if pin and actual != pin:
                raise RuntimeError(f'The PFX certificate ({actual}) is not the pinned certificate ({pin}).')
            # Require a private-key property before installing the cert.
            size = w.DWORD()
            has_key = api(crypt32(), 'CertGetCertificateContextProperty', w.BOOL, PCert, w.DWORD, c.c_void_p, c.POINTER(w.DWORD))(cert, 2, None, c.byref(size))
            if not has_key:
                raise RuntimeError('The PFX carries no private key.')
            target = store_open()
            existing = find_cert(target, actual)
            if existing:
                free_cert(existing)
                return actual, False
            add_cert(target, cert)
            return actual, True
        finally:
            free_cert(cert)
    finally:
        if target:
            store_close(target)
        store_close(temporary)


def protect_password(password, path):
    raw = password.encode('utf-16-le')
    buf = c.create_string_buffer(raw)
    source, result = Blob(len(raw),c.cast(buf,c.c_void_p)), Blob()
    check(api(crypt32(), 'CryptProtectData', w.BOOL, c.POINTER(Blob), w.LPCWSTR, c.c_void_p, c.c_void_p, c.c_void_p, w.DWORD, c.POINTER(Blob))(c.byref(source), None, None, None, None, 1, c.byref(result)))
    try:
        encrypted = c.string_at(result.data,result.size).hex()
    finally:
        api(c.WinDLL('kernel32'), 'LocalFree', c.c_void_p, c.c_void_p)(result.data)
    Path(path).write_text('<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><SS>'+encrypted+'</SS></Objs>',encoding='utf-8')


def read_password(path):
    node = ET.parse(path).getroot().find('.//{*}SS')
    if node is None or not node.text:
        raise RuntimeError('No DPAPI SecureString in password file')
    raw = bytes.fromhex(node.text)
    buf, result = c.create_string_buffer(raw), Blob()
    source = Blob(len(raw), c.cast(buf,c.c_void_p))
    check(api(crypt32(), 'CryptUnprotectData', w.BOOL, c.POINTER(Blob), c.c_void_p, c.c_void_p, c.c_void_p, c.c_void_p, w.DWORD, c.POINTER(Blob))(c.byref(source), None, None, None, None, 1, c.byref(result)))
    try:
        return c.string_at(result.data,result.size).decode('utf-16-le')
    finally:
        api(c.WinDLL('kernel32'), 'LocalFree', c.c_void_p, c.c_void_p)(result.data)


def create_certificate(subject, years, public_path, pfx_path, password_path):
    if any(x in subject for x in ('\r','\n','"')):
        raise ValueError('Certificate subject cannot contain quotes or newlines')
    with tempfile.TemporaryDirectory(prefix='codesign-enroll-') as work:
        work = Path(work)
        inf, cer = work/'request.inf', work/'certificate.cer'
        inf.write_text('[Version]\nSignature="$Windows NT$"\n[NewRequest]\nSubject="'+subject+'"\nRequestType=Cert\nKeyAlgorithm=ECDSA_P256\nKeyLength=256\nHashAlgorithm=sha256\nProviderName="Microsoft Software Key Storage Provider"\nKeyUsage=0x80\nExportable=TRUE\nMachineKeySet=FALSE\nValidityPeriod=Years\nValidityPeriodUnits='+str(years)+'\n[Extensions]\n2.5.29.37="{text}1.3.6.1.5.5.7.3.3"\n',encoding='utf-16')
        result = subprocess.run(['certreq','-new','-user','-q',str(inf),str(cer)],capture_output=True)
        if result.returncode != 0:
            detail = (result.stdout + result.stderr).decode('utf-8', errors='replace').strip()
            raise RuntimeError('certreq failed with exit code ' + str(result.returncode) + (': ' + detail if detail else ''))
        cert = load_cert(cer)
        try:
            pin = thumbprint(cert)
            public = certificate_bytes(cert)
            details = certificate_info(cert)
        finally:
            free_cert(cert)
        store = store_open()
        memory = None
        try:
            cert = check(find_cert(store,pin))
            try:
                memory = check(api(crypt32(),'CertOpenStore',c.c_void_p,c.c_void_p,w.DWORD,c.c_void_p,w.DWORD,c.c_void_p)(2,0,None,0,None))
                add_cert(memory,cert)
            finally:
                free_cert(cert)
            password = base64.b64encode(__import__('secrets').token_bytes(32)).decode('ascii')
            blob = Blob()
            export = api(crypt32(),'PFXExportCertStoreEx',w.BOOL,c.c_void_p,c.POINTER(Blob),w.LPCWSTR,c.c_void_p,w.DWORD)
            check(export(memory,c.byref(blob),password,None,7))
            buf = c.create_string_buffer(blob.size)
            blob.data = c.cast(buf,c.c_void_p)
            check(export(memory,c.byref(blob),password,None,7))
            for path in (public_path,pfx_path,password_path):
                Path(path).parent.mkdir(parents=True,exist_ok=True)
            Path(pfx_path).write_bytes(buf.raw[:blob.size])
            Path(public_path).write_bytes(public)
            protect_password(password,password_path)
            remove_cert(store,pin,delete_key=True)
            import_pfx(pfx_path,password,pin)
            return details
        finally:
            if memory:
                store_close(memory)
            store_close(store)


def verify_signature(path, pin, narrow=True):
    class GUID(c.Structure):
        _fields_ = [('a',w.DWORD),('b',w.WORD),('d',w.WORD),('e',w.BYTE*8)]
    class File(c.Structure):
        _fields_ = [('size',w.DWORD),('path',w.LPCWSTR),('file',c.c_void_p),('subject',c.c_void_p)]
    class Trust(c.Structure):
        _fields_ = [('size',w.DWORD),('policy',c.c_void_p),('sip',c.c_void_p),('ui',w.DWORD),('revocation',w.DWORD),('choice',w.DWORD),('file',c.POINTER(File)),('action',w.DWORD),('state',c.c_void_p),('url',w.LPCWSTR),('flags',w.DWORD),('context',w.DWORD),('settings',c.c_void_p)]
    class ProviderCert(c.Structure):
        _fields_ = [('size',w.DWORD),('cert',PCert)]
    class Signer(c.Structure):
        pass
    Signer._fields_ = [('size',w.DWORD),('time',w.FILETIME),('count',w.DWORD),('certs',c.POINTER(ProviderCert)),('type',w.DWORD),('info',c.c_void_p),('error',w.DWORD),('counter_count',w.DWORD),('counters',c.POINTER(Signer)),('chain',c.c_void_p)]
    trust = c.WinDLL('wintrust',use_last_error=True)
    action = GUID(0x00AAC56B,0xCD44,0x11D0,(w.BYTE*8)(0x8C,0xC2,0x00,0xC0,0x4F,0xC2,0x95,0xEE))
    file = File(c.sizeof(File),str(Path(path).resolve(strict=True)),None,None)
    data = Trust()
    data.size, data.ui, data.choice, data.file, data.action = c.sizeof(Trust),2,1,c.pointer(file),1
    verify = api(trust,'WinVerifyTrust',c.c_long,w.HWND,c.POINTER(GUID),c.POINTER(Trust))
    status = verify(None,c.byref(action),c.byref(data)) & 0xffffffff
    try:
        invalid = (0x800B0100,0x80096010,0x800B0001,0x800B0003)
        if status in invalid or (narrow and status not in (0,0x800B0109,0x800B0111)):
            raise RuntimeError(f'Invalid signature on {path}: WinVerifyTrust=0x{status:08X}')
        provider = check(api(trust,'WTHelperProvDataFromStateData',c.c_void_p,c.c_void_p)(data.state))
        signer = check(api(trust,'WTHelperGetProvSignerFromChain',c.POINTER(Signer),c.c_void_p,w.DWORD,w.BOOL,w.DWORD)(provider,0,False,0))
        if not signer.contents.count:
            raise RuntimeError('No signer certificate')
        cert = signer.contents.certs[0].cert
        info = certificate_info(cert)
        if info['thumbprintSha1'] != pin:
            raise RuntimeError(f"Signed by {info['thumbprintSha1']}, expected {pin}")
        counter = api(trust,'WTHelperGetProvSignerFromChain',c.POINTER(Signer),c.c_void_p,w.DWORD,w.BOOL,w.DWORD)(provider,0,True,0)
        if not counter or not counter.contents.count:
            raise RuntimeError(f'{path} is signed but not timestamped')
        info['timestampAuthority'] = certificate_info(counter.contents.certs[0].cert)['signer']
        info['status'] = 'Valid' if status == 0 else 'NotTrusted' if status == 0x800B0111 else 'UnknownError'
        info['verifiedAt'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        info['file'], info['sha256'] = Path(path).name,hashlib.sha256(Path(path).read_bytes()).hexdigest()
        return info
    finally:
        data.action = 2
        verify(None,c.byref(action),c.byref(data))
