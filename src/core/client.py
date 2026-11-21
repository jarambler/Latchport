"""One sequential file-transfer session over a verified TLS connection."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path, PureWindowsPath
import socket
import ssl
import tempfile
import threading

from protocol import CHUNK, ProtocolError, interrupt_socket, recv_frame, send_frame, tune_socket


class RemoteError(Exception):
    """The server rejected one request and is ready for another."""


class CapacityBusy(RemoteError):
    """Authenticated, temporary admission pressure: leave the transfer queued."""


def _reply(sock, expected):
    kind, meta, data = recv_frame(sock, idle_timeout=sock.gettimeout())
    if kind == "ERROR" and not data:
        if meta.get("busy") is True:
            raise CapacityBusy(str(meta.get("message", "传输名额暂满")))
        raise RemoteError(str(meta.get("message", "服务器拒绝了请求")))
    if kind != expected or data:
        raise ProtocolError(f"期望 {expected}，收到 {kind}")
    return meta


def _is_size(value):
    return type(value) is int and value >= 0


def _listed_name(name):
    # Filenames received from a peer may become GUI save-dialog suggestions.
    return (isinstance(name, str) and bool(name) and name not in {".", ".."}
            and PureWindowsPath(name).name == name and not PureWindowsPath(name).is_reserved()
            and not name.endswith((" ", ".")) and not any(
                ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in name))


def _publish_new(temporary, destination):
    if os.name == "nt":
        os.rename(temporary, destination)  # Windows atomically rejects existing targets.
    else:
        os.link(temporary, destination)


class Client:
    """Call one operation at a time. close() can interrupt it from another thread."""

    def __init__(self):
        self.sock = None
        self.server_id = ""
        self.username = ""
        self.rate = 0
        self.parallel = 1
        self._lock = threading.Lock()
        self._operation = threading.RLock()
        self._in_use = None
        self._generation = 0

    def connect(self, host, port, ca):
        with self._lock:
            if self.sock is not None:
                raise RuntimeError("已有活动连接")
            generation = self._generation
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cafile=os.fspath(ca))
        raw = socket.create_connection((host, port), timeout=8)
        try:
            tune_socket(raw)
            secure = context.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False)
        finally:
            raw.close()
        secure.settimeout(30)
        with self._operation:
            with self._lock:
                if generation != self._generation or self.sock is not None:
                    secure.close()
                    raise ConnectionAbortedError("连接已取消")
                self.sock = secure
            with self._exchange() as sock:
                sock.settimeout(8)
                sock.do_handshake()
                sock.settimeout(30)
                from cert_status import server_id, verify_status
                self.server_id = server_id(verify_status(sock, Path(ca))).hex()
                self._endpoint = (host, port, Path(ca).absolute())
                self.username = ""
                self.rate = 0

    def _drop(self, expected=None):
        with self._lock:
            if expected is not None and self.sock is not expected:
                return
            self._generation += 1
            sock, self.sock = self.sock, None
            if sock is not None:
                interrupt_socket(sock)
                if self._in_use is not sock:
                    sock.close()

    def close(self):
        self._drop()

    @contextmanager
    def _exchange(self):
        with self._operation:
            with self._lock:
                sock = self.sock
                if sock is None:
                    raise ConnectionError("请先连接服务器")
                previous = sock.gettimeout()
                self._in_use = sock
            try:
                yield sock
            except RemoteError:
                raise
            except BaseException:
                # After a partial frame or a failed transfer the stream cannot be reused.
                self._drop(sock)
                raise
            finally:
                with self._lock:
                    self._in_use = None
                    if self.sock is sock:
                        sock.settimeout(previous)
                    else:
                        sock.close()

    def register(self, username, password):
        with self._exchange() as sock:
            send_frame(sock, "REGISTER", {"username": username, "password": password})
            _reply(sock, "OK")

    def login(self, username, password):
        with self._exchange() as sock:
            send_frame(sock, "LOGIN", {"username": username, "password": password})
            self._features(_reply(sock, "OK"))
            self.username = username

    def bind_device(self, state_dir):
        from device_keys import device_key
        key = device_key(state_dir, self.server_id, self.username, create=True)
        with self._exchange() as sock:
            send_frame(sock, "BIND", {"public": key.public_key().public_bytes_raw().hex()})
            _reply(sock, "OK")

    def unbind_device(self, state_dir):
        from device_keys import device_path
        with self._exchange() as sock:
            send_frame(sock, "UNBIND")
            _reply(sock, "OK")
        device_path(state_dir, self.server_id, self.username).unlink(missing_ok=True)

    def login_device(self, username, state_dir):
        from device_keys import device_key, signed_challenge
        key = device_key(state_dir, self.server_id, username)
        with self._exchange() as sock:
            send_frame(sock, "KEY_BEGIN", {"username": username})
            challenge = _reply(sock, "READY")["challenge"]
            sig = signed_challenge(key, challenge, self.server_id, username)
            send_frame(sock, "KEY_PROVE", {"signature": sig})
            self._features(_reply(sock, "OK"))
            self.username = username

    def open_worker(self):
        with self._operation:
            return self._open_worker()

    def _features(self, reply):
        self.rate = reply.get("rate", 0)
        self.parallel = reply.get("parallel", 1)
        if type(self.parallel) is not int or self.parallel < 1:
            raise ProtocolError("服务器并发预算无效")

    def _open_worker(self):
        if self.sock is None:
            raise ConnectionError("主连接已断开")
        endpoint, username, fingerprint = self._endpoint, self.username, self.server_id
        worker = Client()
        try:
            worker.connect(*endpoint)
            if worker.server_id != fingerprint:
                raise ProtocolError("工作连接的服务器证书与主连接不符")
            with self._exchange() as sock:
                send_frame(sock, "TICKET")
                ticket = _reply(sock, "OK")["ticket"]
            with worker._exchange() as sock:
                send_frame(sock, "ATTACH", {"ticket": ticket})
                worker.rate = _reply(sock, "OK").get("rate", self.rate)
                worker.username = username
            return worker
        except BaseException:
            worker.close()
            raise

    def administer(self, secret, **fields):
        with self._exchange() as sock:
            if "name" in fields:
                send_frame(sock, "ADMIN", dict(secret=secret, **fields))
                _reply(sock, "OK")
            result = []
            while True:
                send_frame(sock, "ADMIN", dict(secret=secret, offset=len(result)))
                page = _reply(sock, "OK")
                result.extend(page["rates"])
                if not page["more"]:
                    return result

    def pause_upload(self, task_id):
        with self._exchange() as sock:
            send_frame(sock, "HOLD", {"id": task_id})
            offset = _reply(sock, "OK").get("offset")
            if not _is_size(offset):
                raise ProtocolError("服务端返回了无效的暂停位置")
            return offset

    def list_files(self):
        files = []
        offset = 0
        with self._exchange() as sock:
            while True:
                send_frame(sock, "LIST", {"offset": offset, "limit": 32})
                page = _reply(sock, "OK")
                rows = page.get("files")
                if not isinstance(rows, list) or len(rows) > 32:
                    raise ProtocolError("无效的目录列表")
                for row in rows:
                    if (not isinstance(row, dict) or not _listed_name(row.get("name"))
                            or not _is_size(row.get("size"))):
                        raise ProtocolError("无效的目录项")
                files.extend(rows)
                next_offset = page["next"]
                if next_offset is None:
                    return files
                if not rows or type(next_offset) is not int or next_offset != offset + len(rows):
                    raise ProtocolError("无效的目录游标")
                offset = next_offset

    def upload(self, local_path, remote_name=None, progress=None):
        source = Path(local_path)
        name = source.name if remote_name is None else remote_name
        with source.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            with self._exchange() as sock:
                send_frame(sock, "PUT", {"name": name, "size": size})
                _reply(sock, "READY")
                digest = hashlib.sha256()
                sent = 0
                if progress:
                    progress(0, size)
                while block := stream.read(CHUNK):
                    sent += len(block)
                    if sent > size:
                        raise OSError("上传期间源文件大小发生变化")
                    send_frame(sock, "DATA", data=block)
                    digest.update(block)
                    if progress:
                        progress(sent, size)
                if sent != size:
                    raise OSError("上传期间源文件大小发生变化")
                checksum = digest.hexdigest()
                send_frame(sock, "END", {"sha256": checksum})
                _reply(sock, "OK")
                return checksum

    def download(self, remote_name, local_path, progress=None):
        destination = Path(local_path)
        if os.path.lexists(destination):
            raise FileExistsError("本地目标已存在，请换一个文件名")
        with self._exchange() as sock:
            send_frame(sock, "GET", {"name": remote_name})
            info = _reply(sock, "READY")
            size = info.get("size")
            if info.get("name") != remote_name or not _is_size(size):
                raise ProtocolError("下载元数据与请求不一致")
            digest = hashlib.sha256()
            received = 0
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".sft-",
                                                 suffix=".part", delete=False) as stream:
                    temporary = Path(stream.name)
                    if progress:
                        progress(0, size)
                    while received < size:
                        kind, meta, block = recv_frame(sock, idle_timeout=30)
                        if kind != "DATA" or meta or not block or received + len(block) > size:
                            raise ProtocolError("下载数据与声明长度不一致")
                        stream.write(block)
                        digest.update(block)
                        received += len(block)
                        if progress:
                            progress(received, size)
                    checksum = digest.hexdigest()
                    if _reply(sock, "END").get("sha256") != checksum:
                        raise ProtocolError("下载 SHA-256 校验失败")
                    stream.flush()
                    os.fsync(stream.fileno())
                _publish_new(temporary, destination)
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            # ACK certifies that the verified bytes have actually been published locally.
            try:
                send_frame(sock, "ACK", {})
                _reply(sock, "OK")
            except (EOFError, OSError, RemoteError, ProtocolError) as exc:
                raise ConnectionError(f"文件已校验并保存至 {destination}，服务端最终确认未收到") from exc
            return checksum

    def quit(self, timeout=None):
        try:
            if self.sock is not None:
                with self._exchange() as sock:
                    if timeout is not None:
                        sock.settimeout(timeout)
                    send_frame(sock, "QUIT", {})
                    _reply(sock, "OK")
        finally:
            self.close()
