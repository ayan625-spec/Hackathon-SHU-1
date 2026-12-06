import time
from contextvars import ContextVar
from threading import Event


class ScanInterrupted(Exception):
    def __init__(self, reason):
        self.reason = reason


class ScanControl:
    def __init__(self, seconds):
        self.cancelled = Event()
        self.seconds = seconds
        self.deadline = None

    def begin(self):
        self.deadline = time.monotonic() + self.seconds

    def check(self):
        if self.cancelled.is_set():
            raise ScanInterrupted("cancelled")
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise ScanInterrupted("timeout")


active_scan = ContextVar("active_scan", default=None)


def check_scan():
    control = active_scan.get()
    if control is not None:
        control.check()
