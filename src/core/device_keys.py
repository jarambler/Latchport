"""This Windows user's DPAPI-protected Ed25519 key for one server/account."""
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class _Blob(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("data", ctypes.c_void_p)]


def _dpapi(data, *, decrypt):
    backing = ctypes.create_string_buffer(data)
    source = _Blob(len(data), ctypes.addressof(backing))
    result = _Blob()
    dll = ctypes.WinDLL("crypt32", use_last_error=True)
    call = dll.CryptUnprotectData if decrypt else dll.CryptProtectData
    if not call(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.length)
    finally:
        ctypes.memset(result.data, 0, result.length)
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(result.data))


def device_path(state_dir, server_id, username):
    identity = hashlib.sha256(bytes.fromhex(server_id) + username.encode("utf-8")).hexdigest()
    return Path(state_dir) / "devices" / (identity + ".keyblob")


def device_key(state_dir, server_id, username, create=False):
    path = device_path(state_dir, server_id, username)
    if create and not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        protected = _dpapi(key.private_bytes_raw(), decrypt=False)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(protected)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.rename(temporary, path)  # Windows refuses to replace a concurrent enrollment.
            except FileExistsError:
                pass
        finally:
            if temporary:
                temporary.unlink(missing_ok=True)
    if not path.is_file():
        raise FileNotFoundError("本机未保存此账号的设备密钥，请先用密码登录并绑定。")
    return Ed25519PrivateKey.from_private_bytes(_dpapi(path.read_bytes(), decrypt=True))


def signed_challenge(key, challenge_hex, server_id, username):
    challenge = bytes.fromhex(challenge_hex)
    prefix = b"SFT-KEY-V2\x00" + bytes.fromhex(server_id) + username.encode("utf-8") + b"\x00"
    if not challenge.startswith(prefix) or len(challenge) != len(prefix) + 32:
        raise ValueError("签名挑战与已验证的服务器或当前账号不匹配")
    return key.sign(challenge).hex()
