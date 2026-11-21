"""Durable upload reservations; on-disk length is the authoritative checkpoint."""
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import os
import re
import sqlite3
import threading
import time

from protocol import interrupt_socket
from storage import Rejected, check_name, regular_file, safe_directory


def valid_id(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{32}', value):
        raise Rejected('任务标识无效')
    return value


def valid_digest(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{64}', value):
        raise Rejected('文件摘要无效')
    return value


def hash_prefix(stream, length):
    digest = hashlib.sha256()
    stream.seek(0)
    while length:
        block = stream.read(min(length, 1024*1024))
        if not block:
            raise Rejected('文件长度发生变化')
        digest.update(block)
        length -= len(block)
    return digest


@dataclass
class Upload:
    uid: int
    id: str
    name: str
    size: int
    digest: str
    interrupted: threading.Event = field(default_factory=threading.Event)
    discard: bool = False
    done: bool = False
    corrupt: bool = False

    @property
    def key(self):
        return self.uid, self.id

    @property
    def file_key(self):
        return self.uid, self.name.casefold()


class ResumeStore:
    def __init__(self, storage):
        self.storage = storage
        self.condition = threading.Condition(storage.lock)
        self.active = {}
        self.db = sqlite3.connect(storage.db, check_same_thread=False)
        self.last_sweep = 0
        try:
            self._recover()
            self.expire()
        except BaseException:
            self.db.close()
            raise

    def _part(self, uid, task_id):
        return self.storage.staging / f'resume-{int(uid)}-{valid_id(task_id)}.part'

    def _remove(self, uid, ident, name):
        part = self._part(uid, ident)
        if os.path.lexists(part):
            if not regular_file(part):
                raise Rejected('续传缓存路径不安全')
            part.unlink()
        with self.db:
            self.db.execute('DELETE FROM resumes WHERE uid=? AND id=?', (uid, ident))
        self.storage.pending.pop((uid, name.casefold()), None)

    def _recover(self):
        s = self.storage
        known = set()
        for uid, ident, name, size, digest, done in self.db.execute(
                'SELECT uid,id,name,size,digest,done FROM resumes').fetchall():
            part = self._part(uid, ident)
            known.add(part)
            dest = s.directory(uid) / check_name(name)
            if os.path.lexists(part) and not regular_file(part):
                raise Rejected('续传缓存不安全')
            if done:
                if not dest.exists():
                    self._remove(uid, ident, name)
                continue
            if os.path.lexists(dest):
                # The rename may have committed immediately before a process crash.
                if regular_file(dest) and dest.stat().st_size == size:
                    with dest.open('rb') as stream:
                        matches = hashlib.file_digest(stream, 'sha256').hexdigest() == digest
                    if matches:
                        with self.db:
                            self.db.execute('UPDATE resumes SET done=1,mtime=? WHERE uid=? AND id=?',
                                            (dest.stat().st_mtime_ns, uid, ident))
                        part.unlink(missing_ok=True)
                        continue
                self._remove(uid, ident, name)
            else:
                s.pending[(uid, name.casefold())] = size
        for orphan in s.staging.glob('resume-*.part'):
            if orphan not in known and regular_file(orphan):
                orphan.unlink()

    def expire(self):
        now = time.monotonic()
        with self.condition:
            if now - self.last_sweep < min(60, self.storage.limits.resume_ttl):
                return
            self.last_sweep = now
            cutoff = time.time() - self.storage.limits.resume_ttl
            for uid, ident, name in self.db.execute(
                    'SELECT uid,id,name FROM resumes WHERE done=0 AND touched<?', (cutoff,)).fetchall():
                if (uid, ident) not in self.active:
                    self._remove(uid, ident, name)

    def interrupt(self, uid, ident, *, discard):
        key = (uid, valid_id(ident))
        with self.condition:
            row = self.db.execute('SELECT name,done,size FROM resumes WHERE uid=? AND id=?', key).fetchone()
            if not row:
                return 0
            if row[1]:
                return row[2]
            if key in self.active:
                job, sock = self.active[key]
                job.discard |= discard
                job.interrupted.set()
                interrupt_socket(sock)
                if not self.condition.wait_for(lambda: key not in self.active, timeout=8):
                    raise Rejected('任务正在停止，请稍后重试')
            elif discard:
                self._remove(uid, ident, row[0])
            part = self._part(uid, ident)
            return part.stat().st_size if not discard and part.exists() and regular_file(part) else 0

    @contextmanager
    def upload(self, uid, meta, sock):
        s = self.storage
        job = Upload(uid, valid_id(meta.get('id')), check_name(meta.get('name')),
                     meta.get('size'), valid_digest(meta.get('sha256')))
        if type(job.size) is not int or not 0 <= job.size <= s.limits.max_file:
            raise Rejected('文件大小超出单文件限制')
        dest = s.directory(uid) / job.name
        part = self._part(*job.key)
        self.expire()
        with self.condition:
            if job.key in self.active:
                raise Rejected('同一任务正在传输，请稍后继续')
            row = self.db.execute('SELECT name,size,digest,done,mtime FROM resumes WHERE uid=? AND id=?',
                                  job.key).fetchone()
            if row is not None:
                if row[:3] != (job.name, job.size, job.digest):
                    raise Rejected('任务与原文件不匹配')
                job.done = bool(row[3])
                if job.done and (not os.path.lexists(dest) or not regular_file(dest)
                                 or dest.stat().st_mtime_ns != row[4] or dest.stat().st_size != job.size):
                    raise Rejected('已发布文件已改变')
            else:
                s.reserve(uid, dest, job.size)
                try:
                    with self.db:
                        self.db.execute('INSERT INTO resumes(uid,id,name,folded,size,digest,touched) '
                                        'VALUES(?,?,?,?,?,?,?)', (uid, job.id, job.name, job.name.casefold(),
                                                                   job.size, job.digest, time.time()))
                except BaseException:
                    s.pending.pop(job.file_key, None)
                    raise
            self.active[job.key] = job, sock
        try:
            if job.done:
                yield job, None
                return
            safe_directory(s.staging)
            if os.path.lexists(part) and not regular_file(part):
                raise Rejected('续传缓存不安全')
            with part.open('r+b' if part.exists() else 'x+b') as stream:
                yield job, stream
                stream.flush()
                os.fsync(stream.fileno())
            with self.condition:
                if job.interrupted.is_set():
                    raise ConnectionAbortedError()
                safe_directory(dest.parent)
                if os.name == 'nt':
                    part.rename(dest)
                else:
                    os.link(part, dest)
                    part.unlink()
                s.pending.pop(job.file_key, None)
                s.count[uid] += 1
                s.used[uid] += job.size
                with self.db:
                    self.db.execute('UPDATE resumes SET done=1,mtime=? WHERE uid=? AND id=?',
                                    (dest.stat().st_mtime_ns, *job.key))
                job.done = True
        finally:
            with self.condition:
                try:
                    if not job.done:
                        if job.corrupt or job.discard:
                            self._remove(uid, job.id, job.name)
                        else:
                            with self.db:
                                self.db.execute('UPDATE resumes SET touched=? WHERE uid=? AND id=?',
                                                (time.time(), *job.key))
                finally:
                    self.active.pop(job.key, None)
                    self.condition.notify_all()

    def file_digest(self, uid, name, stream):
        info = os.fstat(stream.fileno())
        with self.condition:
            row = self.db.execute('SELECT digest FROM resumes WHERE uid=? AND folded=? AND done=1 '
                                  'AND size=? AND mtime=?',
                                  (uid, name.casefold(), info.st_size, info.st_mtime_ns)).fetchone()
        if row:
            return row[0]
        stream.seek(0)
        return hashlib.file_digest(stream, 'sha256').hexdigest()
