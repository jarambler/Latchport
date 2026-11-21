"""Resource-budgeted duplex queue. The journal holds recoverable jobs."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
import threading
import time
import ssl
from capacity import transfer_slots
from client import CapacityBusy, RemoteError


@dataclass
class Job:
    record: dict
    state: str = "waiting"
    channel: object = None
    current: int = 0
    size: int = 0
    speed: float = 0
    error: str = ""
    result: dict | None = None
    opening: bool = False


class TransferQueue:
    def __init__(self, control, store, emit):
        self.control, self.store, self.emit = control, store, emit
        self.lock = threading.RLock()
        self.pool = ThreadPoolExecutor(max_workers=min(transfer_slots(), control.parallel), thread_name_prefix="transfer")
        self.jobs = {}
        self.idle = []
        self.closing = False
        for record in store.list(control):
            job = Job(record, "paused", size=record["size"])
            self.jobs[record["id"]] = job
            self.publish(job)

    def publish(self, job):
        data = {k: job.record[k] for k in ("id", "direction", "local", "name")}
        data.update(state=job.state, current=job.current, size=job.size,
                    speed=job.speed, error=job.error)
        if job.result:
            data.update(job.result)
        self.emit(event="job", data=data)

    def add(self, direction, local, name):
        record = self.store.create(self.control, direction, local, name)
        with self.lock:
            job = Job(record, size=record["size"])
            self.jobs[record["id"]] = job
            self.publish(job)
            self.pool.submit(self.run, job)

    def _release_worker(self, channel):
        if self.closing or channel.sock is None:
            channel.close()
        else:
            self.idle.append(channel)

    def run(self, job):
        with self.lock:
            if self.closing or job.state != "waiting" or job.opening:
                return
            job.opening = True

        channel, reused = None, False

        last_time, last_pos = None, 0
        def progress(position, total):
            nonlocal last_time, last_pos
            now = time.monotonic()
            with self.lock:
                if self.closing or job.state != "running":
                    raise InterruptedError("任务已中断")
                if last_time is None or position == total or now - last_time >= 0.14:
                    job.speed = (position-last_pos) / (now-last_time) if last_time and now > last_time else 0
                    job.current, job.size = position, total
                    last_time, last_pos = now, position
                    self.publish(job)

        try:
            delay = 0.15
            first_reset = None
            while channel is None:
                with self.lock:
                    if self.closing or job.state != "waiting":
                        job.opening = False
                        return
                    if self.idle:
                        channel, reused = self.idle.pop(), True
                        break
                try:
                    channel = self.control.open_worker()
                except CapacityBusy:
                    first_reset = None
                except (ConnectionAbortedError, ConnectionResetError, EOFError, ssl.SSLEOFError):
                    now = time.monotonic()
                    if first_reset is None:
                        first_reset = now
                    if self.control.sock is None or now - first_reset > 12:
                        raise
                if channel is None:
                    time.sleep(delay)
                    delay = min(1, delay * 1.5)
            with self.lock:
                job.opening = False
                if self.closing or job.state != "waiting":
                    self._release_worker(channel)
                    return
                job.state = "running"
                job.channel = channel
                self.publish(job)
            result = self.store.run(channel, job.record["id"], progress)
        except Exception as exc:
            finish = None
            with self.lock:
                if channel is not None:
                    self._release_worker(channel)
                was_opening, job.opening = job.opening, False
                if was_opening and job.state != "waiting":
                    return
                job.channel = None
                job.speed = 0
                if (reused and channel.sock is None and not self.closing
                        and job.state == "running" and isinstance(exc, (ConnectionError, EOFError, ssl.SSLEOFError))):
                    # Discard each dead cached socket. A failure on a newly opened socket remains visible.
                    job.state = "waiting"
                    self.publish(job)
                    self.pool.submit(self.run, job)
                elif job.state == "cancelling" and not self.closing:
                    finish = self.discard
                elif job.state == "pausing" and job.record["direction"] == "upload" and not self.closing:
                    finish = self.confirm_pause
                else:
                    paused = self.closing or job.state == "pausing"
                    job.state, job.error = ("paused", "") if paused else ("failed", str(exc) or "连接已断开，可重试")
                    self.publish(job)
            if finish:
                finish(job)
            return

        with self.lock:
            job.channel = None
            self._release_worker(channel)
            job.state, job.error, job.result = "done", "", result
            job.current = job.size = result["size"]
            job.speed = 0
            self.publish(job)
            self.emit(event="filesChanged", direction=job.record["direction"])

    def confirm_pause(self, job):
        try:
            # The sender may have filled TCP buffers ahead of a rate-limited server.
            offset = self.control.pause_upload(job.record["id"])
            state, error = "paused", ""
        except Exception as exc:
            offset, state, error = job.current, "failed", str(exc)
        with self.lock:
            job.current, job.state, job.error = offset, state, error
            self.publish(job)

    def discard(self, job):
        try:
            self.store.cancel(self.control, job.record["id"])
            status, error = "cancelled", ""
        except Exception as exc:
            status, error = "failed", str(exc)
        with self.lock:
            job.state, job.error, job.speed = status, error, 0
            self.publish(job)

    def action(self, job_id, op):
        with self.lock:
            job = self.jobs[job_id]
            if op == "resume" and job.state in ("paused", "failed"):
                job.error, job.state = "", "waiting"
                self.publish(job)
                self.pool.submit(self.run, job)
            elif op in ("pause", "cancel") and job.state == "running":
                job.state = "pausing" if op == "pause" else "cancelling"
                self.publish(job)
                if job.channel is not None:
                    job.channel.close()
            elif op == "pause" and job.state == "waiting":
                job.state = "paused"
                self.publish(job)
            elif op == "cancel" and job.state in ("waiting", "paused", "failed"):
                job.state = "cancelling"
                self.publish(job)
                self.pool.submit(self.discard, job)

    def close(self):
        with self.lock:
            self.closing = True
            active = any(job.state in ("running", "pausing", "cancelling") for job in self.jobs.values())
            for job in self.jobs.values():
                if job.channel is not None:
                    job.channel.close()
            for channel in self.idle:
                channel.close()
            self.idle.clear()
        if not active and self.control.sock is not None:
            with suppress(OSError, EOFError, ValueError, RemoteError):
                self.control.quit(timeout=2)
        self.control.close()
        self.pool.shutdown(wait=True, cancel_futures=True)
