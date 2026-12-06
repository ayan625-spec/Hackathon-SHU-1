import time
from concurrent.futures import ThreadPoolExecutor, wait
from threading import Lock


class ToolDiagnostics:
    def __init__(self, scanners, probe, *, wait_seconds=12, max_age=90):
        self.scanners = scanners
        self.probe = probe
        self.wait_seconds = wait_seconds
        self.max_age = max_age
        self.executor = ThreadPoolExecutor(max_workers=len(scanners), thread_name_prefix="devflow-probe")
        self.lock = Lock()
        self.futures = {}

    def _probe(self, scanner):
        try:
            result = self.probe(scanner)
        except Exception:
            result = {"scanner": scanner, "status": "failed", "message": "The executable probe could not complete."}
        return time.monotonic(), result

    def read(self):
        with self.lock:
            now = time.monotonic()
            for scanner in self.scanners:
                future = self.futures.get(scanner)
                if future is None or (future.done() and now - future.result()[0] > self.max_age):
                    self.futures[scanner] = self.executor.submit(self._probe, scanner)
            pending = self.futures.copy()
        complete, _ = wait(pending.values(), timeout=self.wait_seconds)
        return [
            future.result()[1] if future in complete else
            {"scanner": scanner, "status": "timeout",
             "message": f"The probe is still running after {self.wait_seconds:g} seconds. Check tools again to see its result."}
            for scanner, future in pending.items()
        ]
