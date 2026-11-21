"""Serve authenticated file operations over persistent TLS connections."""
from __future__ import annotations

from collections import Counter, deque
from contextlib import suppress
import hashlib
import hmac
import logging
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import threading
import time

import protocol
from file_pipeline import writer
from protocol import CHUNK, ProtocolError, recv_frame, send_frame
from resume_store import ResumeStore, hash_prefix, valid_digest
from sessions import Bandwidth, Identities, hex_bytes
from storage import Limits, Rejected, Storage, list_rates, set_rate, regular_file, safe_directory


class Busy(Rejected):
    pass


class TransferServer:
    def __init__(self, state: Path, host: str = '127.0.0.1', port: int = 8443,
                 limits: Limits | None = None, *, status, identity=None, listener=None, admin_secret=None):
        state = Path(state).absolute()
        safe_directory(state)
        cert, key = (identity, identity) if identity else (state / 'server.crt', state / 'server.key')
        if not regular_file(cert) or not regular_file(key):
            raise ValueError('服务器证书或私钥不是安全的普通文件')
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.tls.load_cert_chain(cert, key)
        self.limits = limits or Limits()
        self.status, self.admin_secret = status, admin_secret
        self.control_budget = max(1, self.limits.max_connections // 2)
        self.worker_budget = max(1, self.limits.max_connections - self.control_budget)
        self.share_floor = max(1, protocol.MIN_RATE // self.limits.max_connections)
        self.storage = Storage(state, self.limits)
        self.lock = threading.Lock()
        self.listener_lock = threading.Lock()
        self.stop = threading.Event()
        self.workers: dict[ssl.SSLSocket, threading.Thread] = {}
        self.pending: Counter[str] = Counter()
        self.accounts: dict[ssl.SSLSocket, int] = {}
        self.parents: dict[ssl.SSLSocket, ssl.SSLSocket] = {}
        self.auth_log: deque[tuple[float, str]] = deque()
        try:
            self.identities = Identities(self.storage, cert)
            self.bandwidth = Bandwidth(self.storage, self.stop)
            self.resumes = ResumeStore(self.storage)
            self.listener = listener if listener is not None else socket.create_server((host, port), backlog=self.limits.max_connections)
            self.listener.settimeout(0.25)
        except BaseException:
            if hasattr(self, 'resumes'):
                self.resumes.db.close()
            self.storage.close()
            raise
        self.address = self.listener.getsockname()

    def serve_forever(self) -> None:
        while not self.stop.is_set():
            try:
                with self.listener_lock:
                    if self.stop.is_set():
                        return
                    raw, (ip, _port) = self.listener.accept()
            except TimeoutError:
                with self.lock:
                    if not self.stop.is_set():
                        self.resumes.expire()
                continue
            except OSError:
                if self.stop.is_set():
                    break
                raise
            with self.lock:
                if (self.stop.is_set() or self.pending.total() >= self.limits.max_pending
                        or self.pending[ip] >= self.limits.per_ip):
                    raw.close()
                    continue
                try:
                    protocol.tune_socket(raw)
                    sock = self.tls.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
                except OSError:
                    raw.close()
                    continue
                worker = threading.Thread(target=self._worker, args=(sock, ip), daemon=True)
                self.workers[sock] = worker
                self.pending[ip] += 1
                try:
                    worker.start()
                except RuntimeError:
                    del self.workers[sock]
                    self._release_pending(ip)
                    sock.close()

    def shutdown(self) -> None:
        with self.lock:
            if self.stop.is_set():
                return
            self.stop.set()
            active = list(self.workers.items())
            for sock, _ in active:
                protocol.interrupt_socket(sock)
        with self.listener_lock:
            self.listener.close()
        for _, worker in active:
            worker.join()
        self.resumes.db.close()
        self.storage.close()

    def _worker(self, sock: ssl.SSLSocket, ip: str) -> None:
        try:
            sock.settimeout(self.limits.handshake_timeout)
            sock.do_handshake()
            sock.settimeout(self.limits.transfer_timeout)
            self._session(sock, ip)
        except ProtocolError:
            # 损坏的帧或错误的传输顺序不能安全地恢复边界。
            with suppress(OSError):
                send_frame(sock, 'ERROR', {'message': '帧或传输顺序无效，连接已关闭'})
        except (EOFError, OSError):
            pass
        except sqlite3.Error:
            logging.exception('本地账号库错误')
            with suppress(OSError):
                send_frame(sock, 'ERROR', {'message': '账号服务暂不可用'})
        finally:
            self.identities.revoke_tickets(sock)
            with self.lock:
                del self.workers[sock]
                self.parents.pop(sock, None)
                for child, parent in self.parents.items():
                    if parent is sock:
                        protocol.interrupt_socket(child)
                if self.accounts.pop(sock, None) is None:
                    self._release_pending(ip)
            sock.close()

    def _release_pending(self, ip):
        self.pending[ip] -= 1
        if not self.pending[ip]:
            del self.pending[ip]

    def _admit(self, sock, ip, uid, *, parent=None):
        with self.lock:
            if parent is not None and self.accounts.get(parent) != uid:
                raise Rejected('签发工作凭据的主连接已关闭')
            controls = self.accounts.keys() - self.parents.keys()
            # Each admitted window can start a transfer even if other windows keep all their sockets.
            reserved = controls.difference(self.parents.values())
            worker_cost = 0 if parent in reserved else 1
            owned = {s for s, owner in self.accounts.items() if owner == uid}
            account_cost = len(owned) + len(owned & reserved) + worker_cost + int(parent is None)
            if account_cost > self.limits.per_account:
                raise Busy('该账号的活动连接已达上限，请稍后重试')
            if ((parent is None and len(controls) >= self.control_budget)
                    or len(self.parents) + len(reserved) + worker_cost > self.worker_budget):
                raise Busy('服务当前繁忙，请稍后重试')
            self.accounts[sock] = uid
            if parent is not None:
                self.parents[sock] = parent
            self._release_pending(ip)
        return uid

    def _allow_auth(self, ip: str) -> None:
        now = time.monotonic()
        with self.lock:
            while self.auth_log and self.auth_log[0][0] <= now - self.limits.auth_window:
                self.auth_log.popleft()
            if (sum(addr == ip for _, addr in self.auth_log) >= self.limits.auth_attempts
                    or len(self.auth_log) >= 8 * self.limits.auth_attempts):
                raise Rejected('认证请求过于频繁，请稍后重试')
            self.auth_log.append((now, ip))

    def _session(self, sock: ssl.SSLSocket, ip: str) -> None:
        uid = None
        login_method = None
        challenge = None
        checked_status = False
        login_by = time.monotonic() + self.limits.auth_timeout
        while not self.stop.is_set():
            idle = None if uid is not None else login_by - time.monotonic()
            if idle is not None and idle <= 0:
                return
            kind, meta, data = recv_frame(sock, idle_timeout=idle, frame_timeout=self.limits.frame_timeout,
                                          interrupted=lambda: self.stop.is_set() or sock.fileno() < 0)
            try:
                if data:
                    raise ProtocolError('控制帧不能包含文件数据')
                if kind == 'QUIT':
                    send_frame(sock, 'OK')
                    return
                if kind == 'STATUS' and not checked_status:
                    serial = meta.get('serial')
                    if not isinstance(serial, str) or not re.fullmatch('[1-9a-f][0-9a-f]{0,39}', serial):
                        raise ProtocolError('证书序列号无效')
                    proof = self.status(int(serial, 16), hex_bytes(meta.get('nonce'), 32))
                    send_frame(sock, 'OK', {'ocsp': proof.hex()})
                    checked_status = True
                elif not checked_status:
                    raise ProtocolError('须先检查证书状态')
                elif kind == 'ADMIN':
                    if (not self.admin_secret or ip != '127.0.0.1' or not isinstance(meta.get('secret'), str)
                            or not hmac.compare_digest(meta['secret'].encode(), self.admin_secret.encode())):
                        raise Rejected('仅本机服务的 Windows 所有者可管理带宽')
                    if 'name' in meta:
                        try:
                            set_rate(self.storage.state, meta['name'], meta.get('rate'))
                        except ValueError as exc:
                            raise Rejected(str(exc)) from exc
                        send_frame(sock, 'OK')
                    else:
                        offset = meta.get('offset')
                        if type(offset) is not int or offset < 0:
                            raise Rejected('列表参数无效')
                        rows = list_rates(self.storage.state)
                        send_frame(sock, 'OK', {'rates': [dict(name=n, rate=r) for n,r in rows[offset:offset+32]],
                                                'more': offset+32 < len(rows)})
                elif kind in ('REGISTER', 'LOGIN'):
                    if uid is not None:
                        raise Rejected('当前连接已登录')
                    self._allow_auth(ip)
                    user = self.storage.account(kind == 'REGISTER', meta)
                    if kind == 'LOGIN':
                        uid = self._admit(sock, ip, user)
                        login_method = 'password'
                    send_frame(sock, 'OK', self._features(uid) if uid is not None else {})
                elif kind in ('KEY_BEGIN', 'KEY_PROVE', 'ATTACH'):
                    if uid is not None:
                        raise Rejected('当前连接已登录')
                    if kind == 'KEY_BEGIN':
                        self._allow_auth(ip)
                        challenge = self.identities.challenge(meta.get('username'))
                        send_frame(sock, 'READY', {'challenge': challenge[1].hex()})
                    else:
                        if kind == 'KEY_PROVE':
                            attempt, challenge = challenge, None
                            uid = self._admit(sock, ip, self.identities.verify(attempt, meta.get('signature')))
                            login_method = 'key'
                        else:
                            user, parent = self.identities.redeem(ip, meta.get('ticket'))
                            try:
                                uid = self._admit(sock, ip, user, parent=parent)
                            except Rejected as exc:
                                send_frame(sock, 'ERROR', {'message': str(exc), 'busy': isinstance(exc, Busy)})
                                return
                            login_method = 'worker'
                        send_frame(sock, 'OK', self._features(uid))
                elif uid is None:
                    raise Rejected('请先登录')
                elif kind in ('BIND', 'UNBIND'):
                    if login_method != 'password':
                        raise Rejected('管理设备密钥需要使用口令登录')
                    public = hex_bytes(meta.get('public'), 32) if kind == 'BIND' else None
                    self.identities.bind(uid, public)
                    send_frame(sock, 'OK')
                elif kind == 'TICKET':
                    if login_method == 'worker':
                        raise Rejected('仅主连接能签发凭据')
                    send_frame(sock, 'OK', {'ticket': self.identities.issue(sock, uid, ip)})
                elif kind == 'RPUT':
                    self._resume_put(sock, uid, meta)
                elif kind == 'RGET':
                    self._resume_get(sock, uid, meta)
                elif kind in ('HOLD', 'ABORT'):
                    offset = self.resumes.interrupt(uid, meta.get('id'), discard=kind == 'ABORT')
                    send_frame(sock, 'OK', {'offset': offset} if kind == 'HOLD' else {})
                elif kind == 'LIST':
                    if meta.keys() - {'offset', 'limit'}:
                        raise Rejected('列表参数无效')
                    page = self.storage.list_page(uid, meta.get('offset', 0), meta.get('limit', 32))
                    send_frame(sock, 'OK', page)
                elif kind == 'PUT':
                    if meta.keys() != {'name', 'size'}:
                        raise Rejected('上传参数无效')
                    self._upload(sock, uid, meta)
                elif kind == 'GET':
                    if meta.keys() != {'name'}:
                        raise Rejected('下载参数无效')
                    self._download(sock, uid, meta)
                else:
                    raise ProtocolError('意外的请求类型')
            except Rejected as exc:
                send_frame(sock, 'ERROR', {'message': str(exc), 'busy': isinstance(exc, Busy)})

    def _features(self, uid):
        return {'version': 3, 'rate': self.bandwidth.rate(uid),
                'parallel': max(1, min(self.worker_budget, self.limits.per_account - 1))}

    def _resume_put(self, sock, uid, meta):
        with self.resumes.upload(uid, meta, sock) as (job, output):
            if job.done:
                send_frame(sock, 'READY', {'done': True, 'offset': job.size, 'prefix': job.digest})
                return
            offset = os.fstat(output.fileno()).st_size
            if offset > job.size:
                job.corrupt = True
                raise Rejected('缓存超过声明长度')
            sha = hash_prefix(output, offset)
            send_frame(sock, 'READY', {'done': False, 'offset': offset, 'prefix': sha.hexdigest(),
                                       'share_floor': self.share_floor})
            remain = job.size - offset
            deadline = self._deadline(remain)
            with writer(output, sha, enabled=remain >= 4*1024**2) as write:
                while remain:
                    kind, fields, block = self._read_transfer(sock, deadline)
                    if kind != 'BULK' or fields or not block or len(block) > remain:
                        raise ProtocolError('续传数据超过声明范围')
                    deadline += self.bandwidth.consume(uid, len(block), job.interrupted)
                    write(block)
                    remain -= len(block)
            kind, fields, _ = self._read_transfer(sock, deadline)
            if kind != 'END':
                raise ProtocolError('缺少结束消息')
            if fields.get('sha256') != job.digest or sha.hexdigest() != job.digest:
                job.corrupt = True
                raise Rejected('SHA-256 校验失败，已清除缓存')
        send_frame(sock, 'OK')

    def _resume_get(self, sock, uid, meta):
        name, offset = meta.get('name'), meta.get('offset')
        with self.storage.open_download(uid, name) as source:
            size = os.fstat(source.fileno()).st_size
            if type(offset) is not int or not 0 <= offset <= size:
                raise Rejected('续传位置越界')
            digest = self.resumes.file_digest(uid, name, source)
            expected = meta.get('sha256')
            if expected != '' and valid_digest(expected) != digest:
                raise Rejected('服务器文件已改变')
            prefix = hash_prefix(source, offset)
            if valid_digest(meta.get('prefix')) != prefix.hexdigest():
                raise Rejected('本地文件前缀和服务端不匹配')
            send_frame(sock, 'READY', {'name': name, 'size': size, 'sha256': digest, 'offset': offset,
                                       'share_floor': self.share_floor})
            deadline = self._deadline(size-offset)
            while block := source.read(CHUNK if self.bandwidth.rate(uid) else protocol.BATCH_SIZE):
                if time.monotonic() >= deadline:
                    raise TimeoutError('下载超时')
                deadline += self.bandwidth.consume(uid, len(block))
                send_frame(sock, 'BULK', data=block)
            send_frame(sock, 'END', {'sha256': digest})
            kind, fields, data = self._read_transfer(sock, deadline)
            if kind != 'ACK' or fields or data:
                raise ProtocolError('缺少下载确认')
        send_frame(sock, 'OK')

    def _read_transfer(self, sock: ssl.SSLSocket, deadline: float):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError('传输总时限已到')
        return recv_frame(sock, idle_timeout=min(self.limits.transfer_timeout, left),
                          frame_timeout=min(self.limits.frame_timeout, left),
                          interrupted=lambda: self.stop.is_set() or sock.fileno() < 0)

    def _deadline(self, size: int) -> float:
        # 每帧时限针对半帧攻击，总时限防单字节 DATA 长期占用临时文件。
        return time.monotonic() + self.limits.transfer_timeout + math.ceil(size / 32768)

    def _upload(self, sock: ssl.SSLSocket, uid: int, meta: dict) -> None:
        size = meta['size']
        with self.storage.upload(uid, meta['name'], size) as output:
            send_frame(sock, 'READY')
            remaining = size
            sha = hashlib.sha256()
            deadline = self._deadline(size)
            while remaining:
                kind, fields, data = self._read_transfer(sock, deadline)
                if kind != 'DATA' or fields or not data or len(data) > remaining:
                    raise ProtocolError('上传数据与声明长度不一致')
                deadline += self.bandwidth.consume(uid, len(data))
                output.write(data)
                sha.update(data)
                remaining -= len(data)
            kind, fields, data = self._read_transfer(sock, deadline)
            if kind != 'END' or data:
                raise ProtocolError('缺少上传结束帧')
            digest = fields.get('sha256')
            if (not isinstance(digest, str) or not re.fullmatch('[0-9a-fA-F]{64}', digest)
                    or not hmac.compare_digest(digest.lower(), sha.hexdigest())):
                raise Rejected('SHA-256 校验失败')
        send_frame(sock, 'OK')

    def _download(self, sock: ssl.SSLSocket, uid: int, meta: dict) -> None:
        with self.storage.open_download(uid, meta['name']) as source:
            size = os.fstat(source.fileno()).st_size
            send_frame(sock, 'READY', {'name': meta['name'], 'size': size})
            deadline = self._deadline(size)
            sha = hashlib.sha256()
            while block := source.read(CHUNK):
                if time.monotonic() >= deadline:
                    raise TimeoutError('下载超时')
                deadline += self.bandwidth.consume(uid, len(block))
                send_frame(sock, 'DATA', data=block)
                sha.update(block)
            send_frame(sock, 'END', {'sha256': sha.hexdigest()})
            kind, fields, data = self._read_transfer(sock, deadline)
            if kind != 'ACK' or fields or data:
                raise ProtocolError('缺少下载完成确认')
        send_frame(sock, 'OK')


