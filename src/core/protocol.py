"""Version 1 framing over a connected byte stream."""
from contextlib import suppress
import json
import socket
import struct
import time


VERSION = 1
HEADER = struct.Struct("!BBHI")
MAX_META = 16_384
CHUNK = 65_536
BULK_SIZE = 1_048_576
BATCH_SIZE = 262_144
MIN_RATE = 65_536
CODES = {
    "REGISTER": 1, "LOGIN": 2, "LIST": 3, "PUT": 4, "GET": 5, "QUIT": 6,
    "OK": 16, "ERROR": 17, "READY": 18, "DATA": 19, "END": 20, "ACK": 21,
    "RPUT": 32, "RGET": 33, "ABORT": 34, "BIND": 35, "UNBIND": 36,
    "KEY_BEGIN": 37, "KEY_PROVE": 38, "TICKET": 39, "ATTACH": 40, "BULK": 41, "HOLD": 42,
    "STATUS": 43, "ADMIN": 44,
}
NAMES = {code: name for name, code in CODES.items()}


def tune_socket(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, BATCH_SIZE)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BATCH_SIZE)


def interrupt_socket(sock):
    # Wake the TLS reader without disposing a Winsock handle another thread is polling.
    with suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)


class ProtocolError(ValueError):
    """A frame cannot safely be interpreted; close the connection."""


def _lengths(kind, meta_len, data_len):
    if meta_len > MAX_META or data_len > (BULK_SIZE if kind == "BULK" else CHUNK):
        raise ProtocolError("Frame exceeds its size limit")
    if kind in ("DATA", "BULK"):
        if meta_len or not data_len:
            raise ProtocolError("DATA must contain only a nonempty binary chunk")
    elif data_len:
        raise ProtocolError("Unexpected binary payload in a control frame")


def send_frame(sock, kind, meta=None, data=b""):
    if kind not in CODES or (meta is not None and not isinstance(meta, dict)):
        raise ProtocolError("Unknown message type or invalid metadata")
    encoded = json.dumps(meta, ensure_ascii=False, allow_nan=False,
                         separators=(",", ":")).encode("utf-8") if meta else b""
    _lengths(kind, len(encoded), len(data))
    sock.sendall(HEADER.pack(VERSION, CODES[kind], len(encoded), len(data))
                 + encoded + data)


def _read_exact(sock, size, deadline):
    if not size:
        return b""
    result = bytearray(size)
    view = memoryview(result)
    pos = 0
    # Keep one short read timeout across normal TLS records. Resetting Winsock's
    # nonblocking mode for every 16 KiB record is costly for large payloads.
    read_timeout = min(1.0, max(0.000001, (deadline - time.monotonic()) * 0.5))
    sock.settimeout(read_timeout)
    while pos < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Frame assembly deadline exceeded")
        if read_timeout > remaining:
            read_timeout = remaining
            sock.settimeout(read_timeout)
        try:
            received = sock.recv_into(view[pos:])
        except TimeoutError:
            continue
        if not received:
            raise EOFError("Peer disconnected inside a frame")
        pos += received
    return result


def recv_frame(sock, idle_timeout=None, frame_timeout=10, interrupted=None):
    """Wait for the first byte, then bound the *whole* remaining frame in time."""
    previous = sock.gettimeout()
    try:
        if interrupted is None:
            sock.settimeout(idle_timeout)
            first = sock.recv(HEADER.size)
        else:
            idle_deadline = None if idle_timeout is None else time.monotonic() + idle_timeout
            while True:
                if interrupted():
                    raise ConnectionAbortedError("Session stopped")
                remaining = 0.25 if idle_deadline is None else idle_deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Idle deadline exceeded")
                sock.settimeout(min(0.25, remaining))
                try:
                    first = sock.recv(HEADER.size)
                    break
                except TimeoutError:
                    continue
        if not first:
            raise EOFError("Peer disconnected")
        deadline = time.monotonic() + frame_timeout
        raw = first if len(first) == HEADER.size else first + _read_exact(sock, HEADER.size - len(first), deadline)
        version, code, meta_len, data_len = HEADER.unpack(raw)
        if version != VERSION or code not in NAMES:
            raise ProtocolError("Unsupported version or message type")
        kind = NAMES[code]
        _lengths(kind, meta_len, data_len)
        encoded = _read_exact(sock, meta_len, deadline)
        try:
            meta = json.loads(encoded.decode("utf-8")) if encoded else {}
        except (ValueError, RecursionError) as exc:
            raise ProtocolError("Invalid UTF-8 JSON metadata") from exc
        if not isinstance(meta, dict):
            raise ProtocolError("Expected a JSON metadata object")
        payload = _read_exact(sock, data_len, deadline)
        return kind, meta, payload if kind == "BULK" else bytes(payload)
    finally:
        # A GUI disconnect can close the descriptor while a read is in progress.
        try:
            sock.settimeout(previous)
        except OSError:
            pass
