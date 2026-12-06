import time
from contextvars import ContextVar
from threading import Event, Lock


class ScanInterrupted(Exception):
    def __init__(self, reason):
        self.reason = reason


class ScanControl:
    def __init__(self, seconds, cancellation_probe=None):
        self.cancelled = Event()
        self.seconds = seconds
        self.deadline = None
        self.cancellation_probe = cancellation_probe
        self.next_probe = 0.0
        self.probe_lock = Lock()

    def begin(self):
        self.deadline = time.monotonic() + self.seconds

    def check(self):
        if self.cancelled.is_set():
            raise ScanInterrupted("cancelled")
        now = time.monotonic()
        if self.deadline is not None and now >= self.deadline:
            raise ScanInterrupted("timeout")
        if self.cancellation_probe and now >= self.next_probe:
            with self.probe_lock:
                if now >= self.next_probe:
                    self.next_probe = now + 3
                    if self.cancellation_probe():
                        self.cancelled.set()
        if self.cancelled.is_set():
            raise ScanInterrupted("cancelled")


active_scan = ContextVar("active_scan", default=None)


def check_scan():
    control = active_scan.get()
    if control is not None:
        control.check()
