"""Private JSON-lines bridge for the WPF client, or the local TLS service."""
import argparse
from contextlib import suppress
import json
import os
from pathlib import Path
import sys
import threading
import uuid

from client import Client
from local_runtime import _san, config, ensure_runtime, private_folder, write_json
from queue_manager import TransferQueue
from service import locked, service, start_local, worker, _read_ready
from transfers import TransferStore


class DesktopSession:
    def __init__(self, profile, emit):
        self.profile, self.emit = profile, emit
        self.client = Client()
        self.store = TransferStore(profile)
        self.queue = None
        self.admin = None

    def disconnect(self):
        if self.queue:
            self.queue.close()
            self.queue = None
        else:
            self.client.close()
        self.client = Client()
        self.admin = None

    def connect(self):
        self.disconnect()
        settings = config(self.profile)
        mode = settings["mode"]
        if mode == "remote":
            host, port, ca = settings["remote_host"], settings["remote_port"], settings["remote_ca"]
            display = host
        else:
            info = start_local(self.profile)
            if (info["mode"] != mode or
                mode == "lan" and (info["port"] != settings["port"] or info["host"] != settings["host"])):
                raise ValueError("旧监听仍在运行。关闭其他本机窗口、断开远端会话后重新启动。")
            host, port = "127.0.0.1", info["port"]
            display = info["host"]
            runtime = Path(info["runtime"])
            ca = runtime / "client" / "ca.crt"
        self.client.connect(host, port, ca)
        if mode != "remote":
            self.admin = info
        return dict(endpoint=f"{display}:{port}", ca=str(ca), admin=self.admin is not None, mode=mode)

    def command(self, op, args):
        if op == "connect":
            return self.connect()
        if op == "settings":
            return config(self.profile)
        if op == "configure":
            settings = config(self.profile)
            mode = args["mode"]
            if mode not in ("local", "lan", "remote"):
                raise ValueError("无效的连接模式")
            settings["mode"] = mode
            if mode != "local":
                host = str(args["host"]).strip()
                port = int(args["port"])
                if not 1 <= port <= 65535:
                    raise ValueError("端口须为 1–65535")
                _san(host)
                if mode == "lan":
                    settings.update(host=host, port=port)
                else:
                    ca = Path(args["ca"])
                    if not ca.is_absolute() or not ca.is_file():
                        raise ValueError("请选择远端服务器的可信 CA 公共证书")
                    settings.update(remote_host=host, remote_port=port, remote_ca=str(ca))
            write_json(self.profile / "settings.json", settings)
            return
        if op == "disconnect":
            self.disconnect()
            return
        if op in ("rates", "setRate", "rotate"):
            if self.admin is None:
                raise PermissionError("仅本机服务的 Windows 所有者可管理此服务")
            if op == "rotate":
                import time
                with locked(self.profile/"pki.lock", 12):
                    serial = ensure_runtime(Path(self.admin["runtime"]), self.admin["host"], rotate=True)
                until = time.monotonic() + 30
                while time.monotonic() < until:
                    if _read_ready(self.profile).get("serial") == serial:
                        return serial
                    time.sleep(0.1)
                raise TimeoutError("旧证书已撤销。请重启本机服务以加载新证书。")
            return self.client.administer(self.admin["secret"], **(dict(name=args["name"], rate=args["rate"]) if op == "setRate" else {}))
        if self.client.sock is None:
            raise ConnectionError("连接已断开，请重新连接服务器")
        if op in ("register", "login", "keyLogin"):
            if self.queue:
                raise ValueError("请先退出当前账号")
            username = args["name"].strip()
            if op == "register":
                self.client.register(username, args["password"])
            if op == "keyLogin":
                self.client.login_device(username, self.profile)
            else:
                self.client.login(username, args["password"])
            self.queue = TransferQueue(self.client, self.store, self.emit)
            return dict(name=username, keyLogin=op == "keyLogin")
        if self.queue is None:
            raise PermissionError("请先登录")
        if op == "files":
            return self.client.list_files()
        if op == "enqueue":
            self.queue.add(args["direction"], args["local"], args["name"])
        elif op in ("pause", "resume", "cancel"):
            self.queue.action(args["id"], op)
        elif op == "bind":
            self.client.bind_device(self.profile)
        elif op == "unbind":
            self.client.unbind_device(self.profile)
        else:
            raise ValueError("未知操作")

    def close(self):
        self.disconnect()
        self.store.close()


def serve_pipe(profile):
    sys.stdin.reconfigure(encoding="utf-8-sig")
    sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    output_lock = threading.Lock()
    def emit(**message):
        with output_lock:
            with suppress(BrokenPipeError, OSError):
                print(json.dumps(message, ensure_ascii=False, separators=(",", ":")), flush=True)

    (profile / "windows").mkdir(exist_ok=True)
    lease = profile / "windows" / (uuid.uuid4().hex + ".lease")
    try:
        with locked(lease):
            session = DesktopSession(profile, emit)
            try:
                for line in sys.stdin:
                    seq = None
                    op = None
                    try:
                        request = json.loads(line)
                        seq, op = request["seq"], request["op"]
                        result = session.command(op, request.get("args", {}))
                        emit(seq=seq, result=result)
                    except Exception as exc:
                        emit(seq=seq, error=str(exc) or "远端已断开连接")
                        if session.client.sock is None and op in ("login", "register", "keyLogin", "files", "bind", "unbind"):
                            session.disconnect()
                            emit(event="offline")
            finally:
                session.close()
    finally:
        lease.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Latchport transport engine")
    parser.add_argument("--profile", type=Path, default=Path(os.environ["LOCALAPPDATA"]) / "Latchport")
    parser.add_argument("--service", action="store_true")
    parser.add_argument("--worker", type=Path)
    parser.add_argument("--identity", type=Path)
    args = parser.parse_args()
    profile = args.profile.absolute()
    if args.worker:
        try:
            worker(args.worker, args.identity)
        except Exception as exc:
            print("FAIL " + ascii(str(exc)), flush=True)
            raise
    elif args.service:
        sys.stderr.reconfigure(encoding="utf-8")
        with locked(profile / "service.owner"):
            service(profile)
    else:
        private_folder(profile)
        serve_pipe(profile)


if __name__ == "__main__":
    main()
