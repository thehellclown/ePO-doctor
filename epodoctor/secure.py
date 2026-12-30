"""Private output files and optional, authenticated offline report bundles.

No ACLs of existing directories are changed. Use an output parent controlled
by the current user. Windows ACL and POSIX permission guarantees do not extend
to administrators, process memory, backups or copies created by other tools.
"""
import getpass
import json
import os
from pathlib import Path
import stat
import warnings

MAGIC = b"EPODOCTOR\x01"
MAX_PAYLOAD = 64 * 1024 * 1024
MAX_BUNDLE = MAX_PAYLOAD + len(MAGIC) + 16 + 12 + 16
NAMES = {"report.html", "findings.json"}
BUNDLE_NAME = "report.epoenc"


def _crypto():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError:
        raise ValueError("Encrypted bundles require the optional cryptography package") from None
    return AESGCM, Scrypt


def _key(password, salt):
    if not isinstance(password, str) or not password or len(password) > 1024:
        raise ValueError("Invalid passphrase")
    _, scrypt = _crypto()
    return scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode("utf-8"))


def _validate(files):
    if not isinstance(files, dict) or not files or not set(files) <= NAMES:
        raise ValueError("Invalid report bundle")
    if any(not isinstance(v, str) for v in files.values()):
        raise ValueError("Invalid report contents")
    return files


def pack(files, password):
    """AES-256-GCM with unique salt/nonce and fixed scrypt parameters."""
    aesgcm, _ = _crypto()
    raw = json.dumps(_validate(files), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(raw) > MAX_PAYLOAD:
        raise ValueError("Report exceeds encrypted bundle size limit")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    return header + aesgcm(_key(password, salt)).encrypt(nonce, raw, header)


def unpack(blob, password):
    """Authenticate before parsing or returning any plaintext."""
    aesgcm, _ = _crypto()
    from cryptography.exceptions import InvalidTag

    pos = len(MAGIC)
    if (
        not isinstance(blob, bytes)
        or not pos + 44 <= len(blob) <= MAX_BUNDLE
        or not blob.startswith(MAGIC)
    ):
        raise ValueError("Invalid encrypted report format or size")
    salt, nonce = blob[pos : pos + 16], blob[pos + 16 : pos + 28]
    header = blob[: pos + 28]
    try:
        raw = aesgcm(_key(password, salt)).decrypt(nonce, blob[len(header) :], header)
        return _validate(json.loads(raw.decode("utf-8")))
    except (InvalidTag, ValueError, UnicodeError, RecursionError, TypeError):
        raise ValueError("Incorrect passphrase or damaged encrypted report") from None


def prompt(confirm=False):
    """Fail closed if the platform cannot suppress terminal echo."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Report passphrase: ")
            if confirm:
                if len(password) < 12:
                    raise ValueError("Use a passphrase of at least 12 characters")
                if password != getpass.getpass("Confirm passphrase: "):
                    raise ValueError("Passphrases do not match")
            if not password or len(password) > 1024:
                raise ValueError("Invalid passphrase")
            return password
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        raise ValueError("A private interactive passphrase prompt is required") from None


def check_path(path):
    p = Path(path)
    if str(p).startswith(("//", "\\\\")) or ".." in p.parts:
        raise ValueError("Use a local path without parent traversal")
    p = p.absolute()
    if os.name == "nt":
        import ctypes

        if (
            len(p.drive) != 2
            or ":" in str(p)[2:]
            or ctypes.windll.kernel32.GetDriveTypeW(p.anchor) != 3
        ):
            raise ValueError("Use a fixed local Windows drive")
        from ctypes import wintypes as w
        flags = w.DWORD()
        get_volume = ctypes.windll.kernel32.GetVolumeInformationW
        get_volume.argtypes = [
            w.LPCWSTR, w.LPWSTR, w.DWORD, ctypes.POINTER(w.DWORD),
            ctypes.POINTER(w.DWORD), ctypes.POINTER(w.DWORD), w.LPWSTR, w.DWORD,
        ]
        if not get_volume(p.anchor, None, 0, None, None, ctypes.byref(flags), None, 0):
            raise ValueError("Cannot verify Windows volume security")
        if not flags.value & 8:  # FILE_PERSISTENT_ACLS
            raise ValueError("Windows volume must support persistent access-control lists")
    for item in [*reversed(p.parents), p]:
        try:
            info = item.lstat()
        except FileNotFoundError:
            break
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Linked paths are not supported")
    return p



def read_bytes(path, max_bytes):
    """Read a bounded regular file after rejecting linked and remote paths."""
    path = check_path(path)
    if max_bytes < 0:
        raise ValueError("Invalid read limit")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            raise ValueError("Use a regular file within the permitted size")
        data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("File exceeds the permitted size")
        return data


def _posix_dir(path):
    """Walk directory descriptors. Reject links and unsafe pre-existing parents."""
    parent_fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in path.parts[1:]:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
            except FileNotFoundError:
                os.mkdir(name, 0o700, dir_fd=parent_fd)
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
            info = os.fstat(fd)
            # Sticky directories such as /tmp permit safe creation of a new
            # private child. A non-owned writable parent is unsafe otherwise.
            if info.st_uid not in (0, os.geteuid()) or (
                info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
            ):
                os.close(fd)
                raise ValueError("Output parent must be trusted and not shared writable")
            os.close(parent_fd)
            parent_fd = fd
        info = os.fstat(parent_fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Use a private output directory owned by the current user (0700)")
        return parent_fd
    except BaseException:
        os.close(parent_fd)
        raise


def _win_write(path, data):
    """Use a protected DACL at creation, without a permissive intermediate file."""
    import ctypes
    from ctypes import wintypes as w
    import msvcrt

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    pointer = ctypes.c_void_p

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", w.DWORD), ("lpSecurityDescriptor", pointer), ("bInheritHandle", w.BOOL)]

    # D:P protects the ACL against permissive inheritance. Grant the
    # current token user's actual SID and LocalSystem explicitly.
    convert = a.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(pointer), pointer]
    convert.restype = w.BOOL
    k.LocalFree.argtypes = [pointer]
    k.LocalFree.restype = pointer

    k.GetCurrentProcess.restype = w.HANDLE
    k.CloseHandle.argtypes = [w.HANDLE]
    k.CloseHandle.restype = w.BOOL
    a.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    a.OpenProcessToken.restype = w.BOOL
    a.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, pointer, w.DWORD, ctypes.POINTER(w.DWORD)]
    a.GetTokenInformation.restype = w.BOOL
    a.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(w.LPWSTR)]
    a.ConvertSidToStringSidW.restype = w.BOOL
    token = w.HANDLE()
    if not a.OpenProcessToken(k.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        needed = w.DWORD()
        a.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if not needed.value:
            raise ctypes.WinError(ctypes.get_last_error())
        record = ctypes.create_string_buffer(needed.value)
        if not a.GetTokenInformation(token, 1, record, needed, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid_pointer = ctypes.cast(record, ctypes.POINTER(pointer)).contents
        sid_text = w.LPWSTR()
        if not a.ConvertSidToStringSidW(sid_pointer, ctypes.byref(sid_text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            sid = sid_text.value
        finally:
            k.LocalFree(ctypes.cast(sid_text, pointer))
    finally:
        k.CloseHandle(token)

    sddl_dir = f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
    sddl_file = f"D:P(A;;FA;;;{sid})(A;;FA;;;SY)"

    def descriptor(sddl):
        sd = pointer()
        if not convert(sddl, 1, ctypes.byref(sd), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return sd, SecurityAttributes(ctypes.sizeof(SecurityAttributes), sd, False)

    mkdir = k.CreateDirectoryW
    mkdir.argtypes = [w.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    mkdir.restype = w.BOOL
    create = k.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.POINTER(SecurityAttributes), w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE
    k.CloseHandle.argtypes = [w.HANDLE]
    k.CloseHandle.restype = w.BOOL
    for parent in reversed(path.parent.parents):
        if not parent.exists():
            _create_win_dir(parent, mkdir, descriptor, k, sddl_dir, ctypes)
    if not path.parent.exists():
        _create_win_dir(path.parent, mkdir, descriptor, k, sddl_dir, ctypes)
    check_path(path.parent)
    sd, sa = descriptor(sddl_file)
    try:
        # CREATE_NEW, GENERIC_WRITE, no sharing, OPEN_REPARSE_POINT
        handle = create(str(path), 0x40000000, 0, ctypes.byref(sa), 1, 0x00200080, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
        except BaseException:
            k.CloseHandle(handle)
            raise
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    finally:
        k.LocalFree(sd)


def _create_win_dir(path, mkdir, descriptor, k, sddl, ctypes):
    sd, sa = descriptor(sddl)
    try:
        if not mkdir(str(path), ctypes.byref(sa)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        k.LocalFree(sd)


def secure_write(out, files):
    """Write fixed-name outputs exclusively with private permissions.

    Existing Windows output-directory ACLs are left intact. Each created file
    uses a protected private DACL; any existing path must be operator-trusted.
    """
    if not isinstance(files, dict) or not files or not set(files) <= NAMES | {BUNDLE_NAME}:
        raise ValueError("Invalid output filenames")
    if BUNDLE_NAME in files and len(files) != 1:
        raise ValueError("Do not mix encrypted and plaintext outputs")
    data = {}
    for name, value in files.items():
        if isinstance(value, str):
            value = value.encode("utf-8")
        if not isinstance(value, bytes):
            raise ValueError("Invalid output contents")
        data[name] = value
    out = check_path(out)
    if os.name == "nt":
        if any((out / name).exists() for name in NAMES | {BUNDLE_NAME}):
            raise ValueError("Output exists. Use a new directory")
        for name, content in data.items():
            _win_write(out / name, content)
    else:
        fd = _posix_dir(out)
        try:
            for name in NAMES | {BUNDLE_NAME}:
                try:
                    os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise ValueError("Output exists. Use a new directory")
            for name, content in data.items():
                file_fd = os.open(
                    name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd
                )
                with os.fdopen(file_fd, "wb") as stream:
                    stream.write(content)
        finally:
            os.close(fd)
