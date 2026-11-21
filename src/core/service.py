"""Local desktop windows share one service owned by their Windows profile."""

from contextlib import contextmanager
import base64
import json
import msvcrt
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import subprocess
import sys
import threading
import time

from local_runtime import config, ensure_runtime, write_json


@contextmanager
def locked(path, timeout=0):
    with path.open("a+b") as f:
        if f.tell() == 0:
            f.write(b"1")
            f.flush()
        end = time.monotonic() + timeout
        while True:
            f.seek(0)
            try:
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                if time.monotonic() >= end:
                    raise
                time.sleep(0.05)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def active_windows(profile):
    for lease in (profile / "windows").glob("*.lease"):
        try:
            with locked(lease):
                pass
            lease.unlink(missing_ok=True)
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False


def _read_ready(profile):
    try:
        return json.loads((profile / "service.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _send(stream, line):
    stream.write(line + b"\n")
    stream.flush()


def worker(state, identity):
    from server import TransferServer
    from win_container import check_boundary

    inp, out = sys.stdin.buffer, sys.stdout.buffer
    check_boundary(identity)
    import storage
    storage.confined_root = state
    boot = json.loads(inp.readline(8192))
    listener = socket.fromshare(base64.b64decode(boot["socket"], validate=True))
    proof = queue.Queue(1)
    signing, writing = threading.Lock(), threading.Lock()
    def send(line):
        with writing:
            _send(out, line)
    def status(serial, nonce):
        with signing:
            send(f"S {serial:x} {nonce.hex()}".encode("ascii"))
            try:
                return proof.get(timeout=8)
            except queue.Empty:
                raise ConnectionAbortedError("证书状态服务不可用") from None
    srv = TransferServer(state, identity=identity, status=status, listener=listener, admin_secret=boot["secret"])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        send(b"READY")
        while line := inp.readline(8192):
            if line == b"?\n":
                with srv.lock:
                    busy = bool(srv.workers)
                send(b"BUSY" if busy else b"IDLE")
            elif line.startswith(b"S "):
                proof.put_nowait(bytes.fromhex(line[2:].decode("ascii")))
            else:
                break
    finally:
        srv.shutdown()
        thread.join()


def service(profile):
    from cert_status import Responder
    from win_container import launch

    settings = config(profile)
    runtime = Path(settings["runtime"])
    lan = settings["mode"] == "lan"
    hostname = settings["host"] if lan else "127.0.0.1"
    with locked(profile/"pki.lock", 12):
        serial = ensure_runtime(runtime, hostname)
    identity = runtime/"authority/identity.pem"
    responder = Responder(runtime)
    info = {"runtime": str(runtime), "pid": os.getpid(), "host": hostname, "mode": settings["mode"]}
    try:
        with socket.create_server(("0.0.0.0" if lan else "127.0.0.1", settings["port"] if lan else 0)) as listener:
            while True:
                with launch(profile, runtime/"server", identity) as (pid, inp, out):
                    secret = secrets.token_hex(32)
                    _send(inp, json.dumps(dict(socket=base64.b64encode(listener.share(pid)).decode(), secret=secret)).encode())
                    ready = out.readline(1200)
                    if ready != b"READY\n":
                        raise RuntimeError("隔离服务启动失败：" + ready.decode(errors="replace").strip())
                    info.update(port=listener.getsockname()[1], serial=serial, worker=pid, secret=secret)
                    write_json(profile/"service.json", info)
                    responses = queue.Queue(1)
                    io_lock = threading.Lock()
                    def relay():
                        try:
                            while line := out.readline(128):
                                if line in (b"BUSY\n", b"IDLE\n"):
                                    responses.put_nowait(line)
                                    continue
                                request = re.fullmatch(rb"S ([0-9a-f]{1,40}) ([0-9a-f]{64})\n", line)
                                if not request:
                                    break
                                reply = responder(int(request[1], 16), bytes.fromhex(request[2].decode()))
                                with io_lock:
                                    _send(inp, b"S " + reply.hex().encode())
                        except (OSError, ValueError, queue.Full):
                            pass
                    relay_thread = threading.Thread(target=relay, daemon=True)
                    relay_thread.start()
                    while relay_thread.is_alive():
                        time.sleep(0.3)
                        from cryptography import x509
                        latest = format(x509.load_pem_x509_certificate(identity.read_bytes()).serial_number, "x")
                        if serial != latest:
                            serial = latest
                            break
                        if not active_windows(profile):
                            with locked(profile/"startup.lock", 12):
                                if active_windows(profile):
                                    continue
                                if lan:
                                    with io_lock:
                                        _send(inp, b"?")
                                    if responses.get(timeout=4) == b"BUSY\n":
                                        continue
                                return
                    else:
                        raise RuntimeError("隔离服务意外退出")
                    with io_lock:
                        _send(inp, b"STOP")
                    relay_thread.join(5)
    finally:
        if _read_ready(profile).get("pid") == os.getpid():
            (profile / "service.json").unlink(missing_ok=True)


def _service_active(profile):
    # An OS lease survives a saturated TCP listener and releases automatically on crash.
    try:
        with locked(profile / "service.owner"):
            return False
    except PermissionError:
        return True


def start_local(profile):
    with locked(profile / "startup.lock", 20):
        info = _read_ready(profile)
        if info and _service_active(profile):
            if not info.get("worker") or not info.get("serial"):
                raise RuntimeError("旧版服务仍在运行。请关闭旧窗口并断开远端连接，再重新启动。")
            return info
        cmd = [sys.executable]
        if not getattr(sys, "frozen", False):
            cmd.append(str(Path(__file__).with_name("engine.py")))
        log = profile / "service.log"
        with log.open("wb") as out:
            proc = subprocess.Popen(
                cmd + ["--service", "--profile", str(profile)],
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=out,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    "本机服务启动失败。请检查原服务是否仍在运行，以及数据目录和端口。\n"
                    + log.read_text(encoding="utf-8", errors="replace")[-1100:]
                )
            info = _read_ready(profile)
            if info.get("pid") == proc.pid and _service_active(profile):
                return info
            time.sleep(0.08)
        proc.terminate()
        proc.wait(timeout=5)
        raise TimeoutError("服务准备超时，请检查数据目录与端口。")
