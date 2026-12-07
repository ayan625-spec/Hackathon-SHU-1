"""Measure the same pinned snapshot and inert fixture on Windows and Linux."""
import argparse
import contextlib
import json
import os
import platform
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from services.github_service import GitHubService
from services.health_score_engine import HealthScoreEngine
from services.scanner_orchestrator import ScannerOrchestrator
from tests.fixtures import SAMPLE_COMMIT, SAMPLE_REPOSITORY, write_fixture
from utils.repo_utils import describe_repository


def windows_processes():
    import ctypes
    from ctypes import wintypes
    from utils.windows_process import _KERNEL, _process_parents

    class MemoryCounters(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("faults", wintypes.DWORD),
                    ("peak", ctypes.c_size_t), ("working_set", ctypes.c_size_t),
                    ("other", ctypes.c_size_t * 6)]

    memory_info = _KERNEL.K32GetProcessMemoryInfo
    memory_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD]
    memory_info.restype = wintypes.BOOL

    def memory(pid):
        handle = _KERNEL.OpenProcess(0x1000, False, pid)
        if not handle:
            return 0
        try:
            counters = MemoryCounters()
            counters.length = ctypes.sizeof(counters)
            return counters.working_set if memory_info(handle, ctypes.byref(counters), counters.length) else 0
        finally:
            _KERNEL.CloseHandle(handle)

    return _process_parents() or {}, memory


def linux_processes():
    parents = {}
    for process in Path("/proc").iterdir():
        if process.name.isdecimal():
            try:
                fields = (process / "stat").read_text().rsplit(")", 1)[1].split()
                parents[int(process.name)] = int(fields[1])
            except (OSError, ValueError, IndexError):
                continue

    def memory(pid):
        try:
            return int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError, IndexError):
            return 0

    return parents, memory


def sample_memory():
    parents, memory = windows_processes() if os.name == "nt" else linux_processes()
    descendants = {os.getpid()}
    while children := {pid for pid, parent in parents.items() if parent in descendants} - descendants:
        descendants.update(children)
    return sum(map(memory, descendants))


@contextlib.contextmanager
def fixture_snapshot():
    with tempfile.TemporaryDirectory(prefix="devflow_benchmark_") as root:
        fixture = Path(root) / "fixture"
        write_fixture(fixture)
        yield fixture, "synthetic fixture", {"commit": None, "omitted_files": 0}


@contextlib.contextmanager
def scaled_snapshot(count):
    with tempfile.TemporaryDirectory(prefix="devflow_scale_") as temporary:
        root = Path(temporary)
        for index in range(count):
            (root / f"sample_{index:04d}.py").write_text("def identity(value):\n    return value\n", encoding="utf-8")
        yield root, f"{count} Python files", {"commit": None, "omitted_files": 0}


def measure(snapshot):
    peak = sample_memory()
    finished = threading.Event()

    def sample():
        nonlocal peak
        while not finished.wait(0.1):
            peak = max(peak, sample_memory())

    monitor = threading.Thread(target=sample)
    monitor.start()
    start = time.monotonic()
    cpu_start = time.process_time()
    if sys.platform == "linux":
        import resource
        children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        with snapshot as (root, name, metadata):
            snapshot_seconds = time.monotonic() - start
            inventory = describe_repository(root)
            results = ScannerOrchestrator(root).run_all(inventory)
            findings = results["findings"]
            health = HealthScoreEngine.calculate_score(findings, results["scanners"],
                omitted_files=metadata["omitted_files"], has_source=results["has_source"],
                unsupported_languages=results["unsupported_languages"])
    finally:
        finished.set()
        monitor.join()
    signatures = {json.dumps([finding.get(key) for key in
                  ("category", "severity", "file_path", "line_number", "rule_ids", "package", "version")])
                  for finding in findings}
    cpu_seconds = {"application": round(time.process_time() - cpu_start, 3)}
    if sys.platform == "linux":
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu_seconds["reaped_children"] = round(children.ru_utime + children.ru_stime -
                                              children_start.ru_utime - children_start.ru_stime, 3)
    return {"name": name, "commit": metadata["commit"], "files": inventory["files"],
            "snapshot_seconds": round(snapshot_seconds, 3), "cpu_seconds": cpu_seconds,
            "elapsed_seconds": round(time.monotonic() - start, 3), "peak_sampled_tree_rss_mib": round(peak / 2**20, 1),
            "scanners": results["scanners"], "coverage": health["coverage"], "grade": health["grade"],
            "finding_count": len(findings), "signatures": sorted(signatures)}


def comparison(previous, current):
    matches = {}
    for name, observed in current["scans"].items():
        if name not in previous["scans"]:
            continue
        baseline = previous["scans"][name]
        if observed["commit"] != baseline["commit"]:
            raise ValueError("The comparison inputs must use identical commits.")
        old = set(baseline["signatures"])
        new = set(observed["signatures"])
        matches[name] = {"common": len(old & new), "baseline_only": sorted(old - new), "observed_only": sorted(new - old),
                         "baseline_seconds": baseline["elapsed_seconds"], "observed_seconds": observed["elapsed_seconds"],
                         "baseline_rss_mib": baseline["peak_sampled_tree_rss_mib"],
                         "observed_rss_mib": observed["peak_sampled_tree_rss_mib"],
                         "baseline_coverage": baseline["coverage"], "observed_coverage": observed["coverage"]}
    return {"scans": matches, "tool_probes_match": previous["tools"] == current["tools"]}


def main():
    from backend.main import SCANNER_PROBES, _probe

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=SAMPLE_REPOSITORY)
    parser.add_argument("--commit", default=SAMPLE_COMMIT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--scale", nargs="+", type=int, metavar="FILES", default=[])
    options = parser.parse_args()
    if any(not 1 <= count <= 1500 for count in options.scale):
        parser.error("--scale values must be between 1 and 1500")
    scans = {"repository": measure(GitHubService.snapshot(options.repo, options.commit)),
             "fixture": measure(fixture_snapshot())}
    scans.update({f"scale_{count}": measure(scaled_snapshot(count)) for count in dict.fromkeys(options.scale)})
    with ThreadPoolExecutor(max_workers=len(SCANNER_PROBES)) as executor:
        tools = list(executor.map(_probe, SCANNER_PROBES))
    result = {"platform": platform.platform(), "python": platform.python_version(), "repository": options.repo,
              "tools": tools, "scans": scans}
    if options.compare:
        previous = json.loads(options.compare.read_text(encoding="utf-8-sig"))
        if previous["repository"] != options.repo:
            parser.error("--compare requires the same repository URL")
        result["comparison"] = comparison(previous, result)
    result_json = json.dumps(result, indent=2)
    if options.output:
        options.output.write_text(result_json + "\n", encoding="utf-8")
    print(result_json)


if __name__ == "__main__":
    main()
