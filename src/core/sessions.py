"""Authentication and a process-wide bandwidth budget for each verified user."""
from contextlib import closing
import secrets
import sqlite3
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from storage import Rejected


def hex_bytes(value, size):
    if not isinstance(value, str) or len(value) != 2*size:
        raise Rejected('参数编码无效')
    try:
        result = bytes.fromhex(value)
    except ValueError:
        raise Rejected('参数编码无效') from None
    if len(result) != size:
        raise Rejected('参数编码无效')
    return result


class Identities:
    def __init__(self, store, certificate):
        self.store = store
        from cert_status import server_id
        self.fingerprint = server_id(x509.load_pem_x509_certificate(certificate.read_bytes()))
        self.lock = threading.Lock()
        self.tickets = {}

    def bind(self, uid, public):
        with closing(sqlite3.connect(self.store.db)) as db, db:
            db.execute('UPDATE users SET pub=? WHERE id=?', (public, uid))

    def challenge(self, username):
        if not isinstance(username, str) or not 1 <= len(username) <= 32 or not all(
                c.isalnum() or c in '_-' for c in username):
            raise Rejected('账号格式无效')
        data = b'SFT-KEY-V2\0' + self.fingerprint + username.encode() + b'\0' + secrets.token_bytes(32)
        return username, data, time.monotonic() + self.store.limits.challenge_ttl

    def verify(self, challenge, signature):
        if challenge is None or time.monotonic() > challenge[2]:
            raise Rejected('挑战已失效')
        name, data, _ = challenge
        sig = hex_bytes(signature, 64)
        with closing(sqlite3.connect(self.store.db)) as db:
            row = db.execute('SELECT id,pub FROM users WHERE name=?', (name,)).fetchone()
        if row is None or row[1] is None:
            raise Rejected('设备身份验证失败')
        try:
            Ed25519PublicKey.from_public_bytes(row[1]).verify(sig, data)
        except (ValueError, InvalidSignature):
            raise Rejected('设备身份验证失败') from None
        return row[0]

    def issue(self, sock, uid, ip):
        with self.lock:
            now = time.monotonic()
            self.tickets = {k:v for k,v in self.tickets.items() if v[3] > now}
            if sum(v[0] is sock for v in self.tickets.values()) >= 8:
                raise Rejected('待使用工作凭据过多')
            token = secrets.token_hex(32)
            self.tickets[token] = (sock, uid, ip, now + 30)
            return token

    def redeem(self, ip, ticket):
        hex_bytes(ticket, 32)
        with self.lock:
            item = self.tickets.pop(ticket, None)
            if item is None or item[2] != ip or item[3] <= time.monotonic():
                raise Rejected('工作凭据无效或已过期')
            return item[1], item[0]

    def revoke_tickets(self, sock):
        with self.lock:
            self.tickets = {k:v for k,v in self.tickets.items() if v[0] is not sock}


class Bandwidth:
    """All ingress and egress streams for a uid share a 64 KiB token bucket."""
    BURST = 65536

    def __init__(self, store, stopping):
        self.store, self.stopping = store, stopping
        self.lock = threading.Lock()
        self.policies = {}
        self.next_refresh = 0
        self.buckets = {}

    def _rate(self, uid, now):
        if now >= self.next_refresh:
            with closing(sqlite3.connect(self.store.db)) as db:
                policies = dict(db.execute('SELECT id,rate FROM users WHERE rate>0'))
            for user in list(self.buckets):
                if policies.get(user) != self.policies.get(user):
                    del self.buckets[user]
            self.policies = policies
            self.next_refresh = now + 0.25
        return self.policies.get(uid, 0)

    def rate(self, uid):
        with self.lock:
            return self._rate(uid, time.monotonic())

    def consume(self, uid, size, cancelled=None):
        start = time.monotonic()
        while size:
            amount = min(size, self.BURST)
            with self.lock:
                now = time.monotonic()
                rate = self._rate(uid, now)
                if not rate:
                    return now - start
                # Reserve before waiting. Advancing from the prior deadline carries
                # Windows timer overshoot forward instead of losing it on every block.
                cursor = self.buckets.get(uid, now - self.BURST/rate)
                due = max(cursor, now - self.BURST/rate) + amount/rate
                self.buckets[uid] = due
            while True:
                if self.stopping.is_set() or (cancelled and cancelled.is_set()):
                    raise ConnectionAbortedError('传输已停止')
                delay = due - time.monotonic()
                if delay <= 0:
                    size -= amount
                    break
                self.stopping.wait(min(delay, 0.125))
                if delay > 0.125 and self.rate(uid) != rate:
                    break  # A new policy invalidated outstanding reservations.
        return time.monotonic() - start
