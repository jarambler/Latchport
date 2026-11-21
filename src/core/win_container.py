"""Start the network worker in a Windows AppContainer, with only three inherited handles."""
from contextlib import ExitStack, contextmanager
import ctypes as c
from ctypes import wintypes as w
import hashlib
import msvcrt
import os
from pathlib import Path
import shutil
import subprocess
import sys
import _winapi


P = c.c_void_p
K = c.WinDLL("kernel32", use_last_error=True)
U = c.WinDLL("userenv", use_last_error=True)
A = c.WinDLL("advapi32", use_last_error=True)


class Start(c.Structure):
    _fields_ = [("cb", w.DWORD), ("reserved", P), ("desktop", P), ("title", P),
                ("dimensions", w.DWORD * 7), ("flags", w.DWORD), ("show", w.WORD),
                ("reserved2", w.WORD), ("extra", P), ("stdin", P), ("stdout", P), ("stderr", P),
                ("attributes", P)]


class Process(c.Structure):
    _fields_ = [("handle", P), ("thread", P), ("pid", w.DWORD), ("tid", w.DWORD)]


class Capabilities(c.Structure):
    _fields_ = [("sid", P), ("capabilities", P), ("count", w.DWORD), ("reserved", w.DWORD)]


def checked(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


def acl(path, *args):
    subprocess.run([str(Path(os.environ["SystemRoot"]) / "System32/icacls.exe"),
                    str(path), *args, "/L"], check=True, capture_output=True,
                   creationflags=subprocess.CREATE_NO_WINDOW)


def check_boundary(identity):
    token, flag, used = P(), w.DWORD(), w.DWORD()
    checked(A.OpenProcessToken(P(-1), 8, c.byref(token)))
    try:
        checked(A.GetTokenInformation(token, 29, c.byref(flag), c.sizeof(flag), c.byref(used)))
        if flag.value != 1:
            raise PermissionError("网络服务必须在 AppContainer 中运行")
    finally:
        K.CloseHandle(token)
    # Exercise the same kernel boundary that protects the user's other private files.
    try:
        with (identity.parent/"ca.key").open("rb"):
            pass
    except PermissionError:
        pass
    else:
        raise PermissionError("隔离失效：网络服务可读取 CA 私钥")
    import uuid
    probe = identity.parent/(".boundary-" + uuid.uuid4().hex)
    try:
        with probe.open("xb"):
            pass
    except PermissionError:
        return
    probe.unlink()
    raise PermissionError("隔离失效：网络服务可写签发目录")


def executable(profile, sid):
    # The distribution can be read-only. Grant RX on a private runtime copy, never on user documents.
    source = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2]/"lib"
    root = profile / "service-engine"
    (root/"_internal").mkdir(parents=True, exist_ok=True)
    for file in [source/"Latchport.Core.exe", *(source/"_internal").rglob("*")]:
        dest = root / file.relative_to(source)
        if file.is_dir():
            dest.mkdir(exist_ok=True)
        elif not dest.exists() or (dest.stat().st_size, dest.stat().st_mtime_ns) != (file.stat().st_size, file.stat().st_mtime_ns):
            shutil.copy2(file, dest)
    acl(root, "/grant:r", "*" + sid + ":(OI)(CI)RX")
    return root/"Latchport.Core.exe"


@contextmanager
def launch(profile, state, identity, extra=()):
    name = "Latchport." + hashlib.sha256(os.fsencode(os.path.normcase(str(profile)))).hexdigest()[:32]
    with ExitStack() as stack:
        sid = P()
        hr = U.CreateAppContainerProfile(name, name, "Latchport file service", None, 0, c.byref(sid))
        if hr == -2147024713:  # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
            hr = U.DeriveAppContainerSidFromAppContainerName(name, c.byref(sid))
        if hr:
            raise OSError(f"AppContainer 不能建立 (0x{hr & 0xffffffff:08x})")
        stack.callback(A.FreeSid, sid)
        stack.callback(U.DeleteAppContainerProfile, name)
        value = c.c_wchar_p()
        checked(A.ConvertSidToStringSidW(sid, c.byref(value)))
        sid_text = value.value
        K.LocalFree(c.cast(value, P))
        exe = executable(profile, sid_text)
        acl(identity, "/grant:r", "*" + sid_text + ":R")
        acl(state, "/grant:r", "*" + sid_text + ":(OI)(CI)M")
        acl(state, "/setintegritylevel", "(OI)(CI)L")
        # Child inherits pipe endpoints, never an owner token, directory or broker process handle.
        read_in, write_in = os.pipe()
        read_out, write_out = os.pipe()
        stream_in = stack.enter_context(os.fdopen(write_in, "wb", buffering=0))
        stream_out = stack.enter_context(os.fdopen(read_out, "rb", buffering=0))
        with os.fdopen(read_in, "rb") as cin, os.fdopen(write_out, "wb") as cout, open(os.devnull, "wb") as err:
            handles = (P * 3)(*(msvcrt.get_osfhandle(f.fileno()) for f in (cin, cout, err)))
            for handle in handles:
                os.set_handle_inheritable(handle, True)
            si, pi, caps = Start(), Process(), Capabilities(sid, None, 0, 0)
            si.cb, si.flags = c.sizeof(si), 0x100
            si.stdin, si.stdout, si.stderr = handles
            size = c.c_size_t()
            K.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
            attrs = c.create_string_buffer(size.value)
            si.attributes = c.cast(attrs, P)
            checked(K.InitializeProcThreadAttributeList(attrs, 2, 0, c.byref(size)))
            try:
                for kind, obj in ((0x20009, caps), (0x20002, handles)):
                    checked(K.UpdateProcThreadAttribute(attrs, 0, kind, c.byref(obj), c.sizeof(obj), None, None))
                cmd = c.create_unicode_buffer(subprocess.list2cmdline(
                    [str(exe), "--worker", str(state), "--identity", str(identity), *map(str, extra)]))
                checked(K.CreateProcessW(str(exe), cmd, None, None, True,
                                         0x80000 | subprocess.CREATE_NO_WINDOW, None, str(exe.parent),
                                         c.byref(si), c.byref(pi)))
            finally:
                K.DeleteProcThreadAttributeList(attrs)
        _winapi.CloseHandle(pi.thread)
        try:
            yield pi.pid, stream_in, stream_out
        finally:
            stream_in.close()
            if _winapi.WaitForSingleObject(pi.handle, 5000) == _winapi.WAIT_TIMEOUT:
                _winapi.TerminateProcess(pi.handle, 1)
                _winapi.WaitForSingleObject(pi.handle, 5000)
            _winapi.CloseHandle(pi.handle)
