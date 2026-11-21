"""账号、私有文件目录和上传配额。数据根仅由一个服务端进程管理。"""
from __future__ import annotations

from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from capacity import transfer_slots
from pathlib import Path
import hashlib
import hmac
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import threading


class Rejected(Exception):
    """可以向客户端公开且允许继续同一会话的错误。"""


@dataclass(frozen=True)
class Limits:
    max_connections: int = field(default_factory=lambda: max(12, 6 * transfer_slots()))
    per_ip: int = 8
    max_pending: int = 12
    per_account: int = field(default_factory=lambda: 1 + transfer_slots())
    handshake_timeout: float = 5
    auth_timeout: float = 120
    frame_timeout: float = 10
    transfer_timeout: float = 30
    auth_attempts: int = 32
    auth_window: float = 60
    max_file: int = 10 * 1024**3
    user_quota: int = 20 * 1024**3
    total_quota: int = 80 * 1024**3
    max_user_files: int = 2048
    max_accounts: int = field(default_factory=lambda: 1024 * transfer_slots())
    resume_ttl: float = 24 * 3600
    challenge_ttl: float = 30


def regular_file(path: Path) -> bool:
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and not is_reparse(info)
            and info.st_nlink == 1)


def is_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


confined_root = None  # The owner validates all ancestors before starting the AppContainer.


def safe_directory(path: Path, *, create: bool = False) -> None:
    """检查整条路径；NTFS junction 和其他重解析点也不能作为数据根。"""
    parts = (*reversed(path.parents), path)
    if confined_root is not None:
        if confined_root not in parts or '..' in path.parts:
            raise Rejected('目录超出服务存储区')
        parts = parts[parts.index(confined_root):]
    for part in parts:
        try:
            info = part.lstat()
        except FileNotFoundError:
            if not create:
                raise
            part.mkdir(exist_ok=True)
            info = part.lstat()
        if is_reparse(info) or not stat.S_ISDIR(info.st_mode):
            raise Rejected('存储目录不安全，已拒绝访问')


def check_name(name: object) -> str:
    if not isinstance(name, str) or not name or len(name) > 120:
        raise Rejected('文件名须为 1–120 个字符')
    if (name[-1] in ' .' or any(c in '<>:"/\\|?*' or ord(c) < 32 for c in name)
            or re.search(r'[\x7f-\x9f\ud800-\udfff]', name)
            or re.fullmatch(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|(?:COM|LPT)[0-9¹²³])',
                            name.split('.')[0].rstrip(' ').upper())):
        raise Rejected('文件名含路径、保留设备名或禁止字符')
    return name


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode('utf-8'), salt=salt, n=2**15, r=8, p=1,
                          maxmem=64 * 1024**2, dklen=32)


def _admin_db(state: Path) -> sqlite3.Connection:
    path = Path(state).absolute()
    safe_directory(path)
    db = path / 'accounts.sqlite3'
    if not regular_file(db):
        raise ValueError('账号库不是普通文件')
    return sqlite3.connect(db.as_uri() + '?mode=rw', uri=True)


def list_rates(state: Path) -> list[tuple[str, int]]:
    with closing(_admin_db(state)) as db:
        return db.execute('SELECT name, rate FROM users ORDER BY name').fetchall()


def set_rate(state: Path, username: str, bytes_per_second: int) -> None:
    if type(bytes_per_second) is not int or bytes_per_second not in (0, 2*1024**2, 4*1024**2, 8*1024**2):
        raise ValueError('请选择 2、4、8 MiB/s 或不限速')
    with closing(_admin_db(state)) as db, db:
        if db.execute('UPDATE users SET rate=? WHERE name=?', (bytes_per_second, username)).rowcount != 1:
            raise ValueError('找不到指定账号')


class Storage:
    def __init__(self, state: Path, limits: Limits):
        self.state = state.absolute()
        safe_directory(self.state, create=True)
        self.root = self.state / 'files'
        self.staging = self.state / 'staging'
        self.db = self.state / 'accounts.sqlite3'
        self.limits = limits
        self.lock = threading.Lock()
        self.hash_slots = threading.BoundedSemaphore(2)
        self.pending: dict[tuple[int, str], int] = {}
        self.used: Counter[int] = Counter()
        self.count: Counter[int] = Counter()
        # 单独的 SQLite 排他事务随进程退出自动释放，避免两个实例竞争配额或清理活动上传。
        lockfile = self.state / 'service.lock'
        for path in (self.db, lockfile, *(self.state / n for n in (
                'accounts.sqlite3-journal', 'accounts.sqlite3-wal', 'accounts.sqlite3-shm',
                'service.lock-journal'))):
            if os.path.lexists(path) and not regular_file(path):
                raise Rejected('状态文件不安全')
        self.owner = sqlite3.connect(lockfile, timeout=0, check_same_thread=False)
        try:
            self.owner.execute('BEGIN EXCLUSIVE')
            self._initialize()
        except BaseException:
            self.owner.close()
            raise

    def _initialize(self) -> None:
        safe_directory(self.root, create=True)
        safe_directory(self.staging, create=True)
        for orphan in self.staging.glob('upload-*.part'):
            if regular_file(orphan):
                orphan.unlink()
        with closing(sqlite3.connect(self.db)) as db, db:
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if version not in (0, 2):
                raise Rejected('账号库版本不受支持')
            legacy = db.execute("SELECT 1 FROM sqlite_master WHERE name='users'").fetchone()
            if not version and legacy:
                backup = self.state / 'accounts.before-v2.sqlite3'
                if not os.path.lexists(backup):
                    with tempfile.NamedTemporaryFile(dir=self.state, delete=False) as temporary:
                        temporary_path = Path(temporary.name)
                    try:
                        with closing(sqlite3.connect(temporary_path)) as target:
                            db.backup(target)
                        temporary_path.rename(backup)
                    finally:
                        temporary_path.unlink(missing_ok=True)
                elif not regular_file(backup):
                    raise Rejected('迁移备份路径不安全')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, '
                       'salt BLOB NOT NULL, digest BLOB NOT NULL, pub BLOB, rate INTEGER NOT NULL DEFAULT 0)')
            if not version and legacy:
                db.execute('ALTER TABLE users ADD COLUMN pub BLOB')
                db.execute('ALTER TABLE users ADD COLUMN rate INTEGER NOT NULL DEFAULT 0')
            db.execute('CREATE TABLE IF NOT EXISTS resumes (uid INTEGER NOT NULL, id TEXT NOT NULL, '
                       'name TEXT NOT NULL, folded TEXT NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL, '
                       'touched REAL NOT NULL, done INTEGER NOT NULL DEFAULT 0, mtime INTEGER, '
                       'PRIMARY KEY(uid,id), UNIQUE(uid,folded))')
            db.execute('PRAGMA user_version=2')
        # WAL shares read pages with the local administration window while transfers are active.
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('PRAGMA journal_mode=WAL')
        for directory in self.root.iterdir():
            if not directory.name.isascii() or not directory.name.isdecimal():
                raise Rejected('数据根存在非用户目录')
            safe_directory(directory)
            uid = int(directory.name)
            for file in directory.iterdir():
                if regular_file(file):
                    self.used[uid] += file.stat().st_size
                    self.count[uid] += 1

    def close(self) -> None:
        self.owner.close()

    def account(self, register: bool, meta: dict) -> int:
        name, password = meta.get('username'), meta.get('password')
        if (not isinstance(name, str) or not 1 <= len(name) <= 32
                or not all(c.isalnum() or c in '_-' for c in name)):
            raise Rejected('用户名须为 1–32 位字母、数字、下划线或减号')
        if (not isinstance(password, str) or not 8 <= len(password) <= 128
                or re.search(r'[\ud800-\udfff]', password)):
            raise Rejected('密码须为 8–128 个有效字符')
        if not self.hash_slots.acquire(timeout=min(2, self.limits.auth_timeout)):
            raise Rejected('认证服务繁忙，请稍后重试')
        try:
            with closing(sqlite3.connect(self.db)) as db, db:
                if register:
                    salt = os.urandom(16)
                    digest = hash_password(password, salt)
                    db.execute('BEGIN IMMEDIATE')
                    if db.execute('SELECT COUNT(*) FROM users').fetchone()[0] >= self.limits.max_accounts:
                        raise Rejected('账号数已达上限')
                    try:
                        row = db.execute('INSERT INTO users(name,salt,digest) VALUES(?,?,?)',
                                         (name, salt, digest))
                    except sqlite3.IntegrityError:
                        raise Rejected('用户名已注册') from None
                    return row.lastrowid
                row = db.execute('SELECT id,salt,digest FROM users WHERE name=?', (name,)).fetchone()
                candidate = hash_password(password, row[1] if row else bytes(16))
                if row is None or not hmac.compare_digest(row[2], candidate):
                    raise Rejected('用户名或密码错误')
                return row[0]
        finally:
            self.hash_slots.release()

    def directory(self, uid: int) -> Path:
        path = self.root / str(uid)
        safe_directory(path, create=True)
        return path

    def list_page(self, uid: int, offset: int, limit: int) -> dict:
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 32:
            raise Rejected('列表分页参数无效')
        with self.lock:
            files = sorted((file for file in self.directory(uid).iterdir() if regular_file(file)),
                           key=lambda p: p.name.casefold())
            end = offset + limit
            return {'files': [{'name': p.name, 'size': p.stat().st_size} for p in files[offset:end]],
                    'next': end if end < len(files) else None}

    def open_download(self, uid: int, name: object):
        path = self.directory(uid) / check_name(name)
        with self.lock:
            if not os.path.lexists(path) or not regular_file(path):
                raise Rejected('文件不存在或禁止读取')
            return path.open('rb')

    def reserve(self, uid, path, size):
        """Caller holds lock. V1 temporary uploads and durable reservations share one budget."""
        if type(size) is not int or not 0 <= size <= self.limits.max_file:
            raise Rejected('文件大小超出单文件限制')
        key = (uid, path.name.casefold())
        if key in self.pending or os.path.lexists(path):
            raise Rejected('同名文件已存在或正在上传')
        own = [n for (owner, _), n in self.pending.items() if owner == uid]
        reserved = sum(self.pending.values())
        if (self.count[uid] + len(own) >= self.limits.max_user_files
                or self.used[uid] + sum(own) + size > self.limits.user_quota
                or self.used.total() + reserved + size > self.limits.total_quota
                or size + reserved > shutil.disk_usage(self.state).free):
            raise Rejected('文件数量、存储配额或可用空间不足')
        self.pending[key] = size

    @contextmanager
    def upload(self, uid: int, name: object, size: object):
        path = self.directory(uid) / check_name(name)
        key = (uid, path.name.casefold())
        with self.lock:
            self.reserve(uid, path, size)
        tmp = None
        try:
            safe_directory(self.staging)
            with tempfile.NamedTemporaryFile(dir=self.staging, prefix='upload-', suffix='.part',
                                             delete=False) as stream:
                tmp = Path(stream.name)
                yield stream
                stream.flush()
                os.fsync(stream.fileno())
            with self.lock:
                safe_directory(path.parent)
                try:
                    # NTFS 的 rename 遇到同名目标会失败；POSIX 使用等效的不覆盖发布。
                    if os.name == 'nt':
                        os.rename(tmp, path)
                    else:
                        os.link(tmp, path)
                        tmp.unlink()
                except FileExistsError:
                    raise Rejected('同名文件已存在') from None
                self.used[uid] += size
                self.count[uid] += 1
        finally:
            try:
                if tmp is not None:
                    tmp.unlink(missing_ok=True)
            finally:
                with self.lock:
                    self.pending.pop(key, None)
