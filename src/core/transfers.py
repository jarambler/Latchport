"""Persistent, owner-scoped transfer journals. Only completed files are published."""
from contextlib import contextmanager
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import re
import stat
import sqlite3
import threading
import uuid

from client import _listed_name, _publish_new, _reply
from file_pipeline import writer
from protocol import BATCH_SIZE, BULK_SIZE, MIN_RATE, ProtocolError, recv_frame, send_frame


def _data_wait(info, outstanding):
    # A policy change applies to established connections. Budget for a share of
    # the lowest rate supported by existing accounts, including older limits.
    floor = info.get("share_floor", MIN_RATE // 32)
    if type(floor) is not int or not 1 <= floor <= MIN_RATE:
        raise ProtocolError("服务端带宽份额无效")
    return 30 + outstanding / floor


def _regular(path):
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _hash_prefix(stream, length):
    digest = hashlib.sha256()
    while length:
        block = stream.read(min(length, BULK_SIZE))
        if not block:
            raise OSError("文件内容短于已记录的偏移")
        digest.update(block)
        length -= len(block)
    return digest


@contextmanager
def _claim(journal):
    # Windows releases the byte-range lock and temporary handle on process exit.
    fd = os.open(journal.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_TEMPORARY)
    try:
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise RuntimeError("另一窗口正在处理此任务，请先暂停后重试") from exc
        yield
    finally:
        os.close(fd)


class TransferStore:
    def __init__(self, state_dir):
        self.root = Path(state_dir).absolute() / "transfers"
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.root / "tasks.sqlite3", timeout=8,
                                  isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, server TEXT NOT NULL, "
                        "account TEXT NOT NULL, record TEXT NOT NULL)")

    def close(self):
        with self.lock:
            self.db.close()

    @staticmethod
    def _owner(client):
        if not client.username or not re.fullmatch("[0-9a-f]{64}", client.server_id):
            raise ValueError("请先登录已验证的服务器")
        return client.server_id, client.username

    def _load(self, client, task_id):
        if not isinstance(task_id, str) or not re.fullmatch("[0-9a-f]{32}", task_id):
            raise ValueError("任务 ID 无效")
        with self.lock:
            row = self.db.execute("SELECT record FROM tasks WHERE id=? AND server=? AND account=?",
                                  (task_id, *self._owner(client))).fetchone()
        return json.loads(row[0]) if row else None

    def _save(self, record):
        with self.lock:
            self.db.execute("UPDATE tasks SET record=? WHERE id=?",
                            (json.dumps(record,ensure_ascii=False), record["id"]))

    def _remove(self, task_id):
        with self.lock:
            self.db.execute("DELETE FROM tasks WHERE id=?", (task_id,))

    def create(self, client, direction, local_path, remote_name):
        if direction not in ("upload", "download") or not _listed_name(remote_name):
            raise ValueError("传输方向或远程文件名无效")
        local = Path(local_path).absolute()
        if direction == "upload" and not local.is_file():
            raise FileNotFoundError("请选择可读取的本地文件")
        if direction == "download" and os.path.lexists(local):
            raise FileExistsError("本地目标已存在，请选择其他目录或文件名")
        record = dict(id=uuid.uuid4().hex, direction=direction, local=str(local), name=remote_name,
                      size=local.stat().st_size if direction == "upload" else 0, sha256="")
        with self.lock:
            self.db.execute("INSERT INTO tasks VALUES(?,?,?,?)",
                            (record["id"], *self._owner(client), json.dumps(record,ensure_ascii=False)))
        return record

    def list(self, client):
        with self.lock:
            rows = self.db.execute("SELECT record FROM tasks WHERE server=? AND account=? ORDER BY rowid",
                                   self._owner(client)).fetchall()
        return [json.loads(row[0]) for row in rows]

    @staticmethod
    def _part(record):
        return Path(record["local"]).parent / (".sft-" + record["id"] + ".part")

    def run(self, client, task_id, progress=None):
        if not self._load(client, task_id):
            raise FileNotFoundError("找不到当前账号的任务")
        with _claim(self.root / task_id):
            record = self._load(client, task_id)
            if record is None:
                raise FileNotFoundError("任务已在另一窗口完成")
            if record["direction"] == "upload":
                result = self._upload(client, record, progress)
            else:
                result = self._download(client, record, progress)
            self._remove(task_id)
            return result

    def cancel(self, client, task_id):
        if not self._load(client, task_id):
            return
        with _claim(self.root / task_id):
            record = self._load(client, task_id)
            if record is None:
                return
            if record["direction"] == "upload":
                with client._exchange() as sock:
                    send_frame(sock, "ABORT", {"id": task_id})
                    _reply(sock, "OK")
            else:
                self._part(record).unlink(missing_ok=True)
            self._remove(task_id)

    def _upload(self, client, task, progress):
        with Path(task["local"]).open("rb") as source:
            size = os.fstat(source.fileno()).st_size
            checksum = hashlib.file_digest(source, "sha256").hexdigest()
            if task["size"] != size or (task["sha256"] and task["sha256"] != checksum):
                raise ValueError("源文件已改变，请取消旧任务后重新选择")
            if not task["sha256"]:
                task["sha256"] = checksum
                self._save(task)
            source.seek(0)
            with client._exchange() as sock:
                send_frame(sock, "RPUT", {"id": task["id"], "name": task["name"],
                                          "size": size, "sha256": checksum})
                reply = _reply(sock, "READY")
                offset = reply.get("offset")
                if type(offset) is not int or not 0 <= offset <= size:
                    raise ProtocolError("服务端恢复偏移无效")
                done = reply.get("done")
                if type(done) is not bool or (done and offset != size):
                    raise ProtocolError("服务端完成标志无效")
                matched = checksum if done else _hash_prefix(source, offset).hexdigest()
                if reply.get("prefix") != matched:
                    raise ProtocolError("服务端保留的前缀与源文件不符，请取消任务后重传")
                position = offset
                if progress:
                    progress(position, size)
                if not done:
                    # An END receipt can be behind data queued in both TCP buffers,
                    # a TLS frame and a pending file-writer block. Charge each once.
                    buffered = 3 * BATCH_SIZE + BULK_SIZE
                    sock.settimeout(_data_wait(reply, min(size-offset, buffered)))
                    while position < size:
                        block = source.read(min(BATCH_SIZE, size-position))
                        if not block:
                            raise OSError("传输中源文件已截短")
                        send_frame(sock, "BULK", data=block)
                        position += len(block)
                        if progress:
                            progress(position, size)
                    send_frame(sock, "END", {"sha256": checksum})
                    _reply(sock, "OK")
        return dict(sha256=checksum, size=size, offset=offset, wire_bytes=size-offset)

    def _download(self, client, task, progress):
        target, part = Path(task["local"]), self._part(task)
        published = os.path.lexists(target)
        if published and not (task.get("publishing") and _regular(target)):
            raise FileExistsError("本地目标已存在，请选择其他目录或文件名")
        prefix_file = target if published else part
        if os.path.lexists(prefix_file):
            if not _regular(prefix_file):
                raise OSError("恢复文件不是安全的普通文件")
            with prefix_file.open("rb") as stream:
                offset = os.fstat(stream.fileno()).st_size
                digest = _hash_prefix(stream, offset)
        else:
            offset, digest = 0, hashlib.sha256()
        if published and (offset != task["size"] or digest.hexdigest() != task["sha256"]):
            raise FileExistsError("本地已发布文件发生变化，已保留现有文件")
        with client._exchange() as sock:
            send_frame(sock, "RGET", {"name": task["name"], "offset": offset,
                                      "prefix": digest.hexdigest(), "sha256": task["sha256"]})
            info = _reply(sock, "READY")
            size, checksum = info.get("size"), info.get("sha256")
            if (info.get("name") != task["name"] or type(size) is not int or size < offset or
                    info.get("offset") != offset or not isinstance(checksum, str) or
                    not re.fullmatch("[0-9a-f]{64}", checksum) or
                    (task["sha256"] and (task["sha256"] != checksum or task["size"] != size))):
                raise ProtocolError("下载身份、长度或内容摘要与任务不匹配")
            if not task["sha256"]:
                task.update(size=size, sha256=checksum)
                self._save(task)
            if progress:
                progress(offset, size)
            position = offset
            if not published:
                mode = "r+b" if os.path.lexists(part) else "xb"
                with part.open(mode) as stream:
                    if stream.seek(0, os.SEEK_END) != offset:
                        raise OSError("本地暂存文件已变化")
                    frame_wait = _data_wait(info, min(size-offset, BULK_SIZE))
                    with writer(stream, digest, enabled=size-offset >= 4*1024**2) as write:
                        while position < size:
                            kind, fields, block = recv_frame(sock, idle_timeout=frame_wait)
                            if kind != "BULK" or fields or not block or position + len(block) > size:
                                raise ProtocolError("下载分块与预告长度不符")
                            write(block)
                            position += len(block)
                            if progress:
                                progress(position, size)
                    if _reply(sock, "END").get("sha256") != checksum or digest.hexdigest() != checksum:
                        raise ProtocolError("下载 SHA-256 校验失败，请取消后重试")
                    stream.flush()
                    os.fsync(stream.fileno())
                # Persist the intent before rename so a missing final ACK can be retried idempotently.
                task["publishing"] = True
                self._save(task)
                _publish_new(part, target)
            elif _reply(sock, "END").get("sha256") != checksum:
                raise ProtocolError("已保存文件与服务端签收摘要不符")
            send_frame(sock, "ACK")
            _reply(sock, "OK")
        return dict(sha256=checksum, size=size, offset=offset, wire_bytes=size-offset)
