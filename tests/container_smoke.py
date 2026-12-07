"""Check the production image with local SQLite and a disposable Docker volume."""
import argparse
import json
import subprocess
import time
import uuid
from urllib.error import URLError
from urllib.request import Request, urlopen

from tests.fixtures import SAMPLE_COMMIT, SAMPLE_REPOSITORY


def docker(*args, check=True, timeout=60):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check, timeout=timeout).stdout.strip()


def fetch(origin, path, data=None, *, timeout=6):
    body = json.dumps(data).encode() if data is not None else None
    request = Request(origin + path, body, {"Content-Type": "application/json"} if body else {})
    with urlopen(request, timeout=timeout) as response:
        return response.read(), response.headers


def wait_health(origin):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            started = time.monotonic()
            health, headers = fetch(origin, "/health")
            assert json.loads(health)["status"] == "healthy"
            assert headers["X-Content-Type-Options"] == "nosniff"
            return round((time.monotonic() - started) * 1000, 1)
        except (URLError, OSError):
            time.sleep(.5)
    raise TimeoutError("Container did not become healthy within 60 seconds.")


def cgroup_memory(name, metric):
    value = docker("exec", name, "cat", f"/sys/fs/cgroup/memory.{metric}", check=False)
    return int(value) if value.isdecimal() else None


def run_smoke(image, *, memory_bytes=4 * 1024**3, cpus=2):
    name = f"devflow-smoke-{uuid.uuid4().hex[:12]}"
    docker("volume", "create", name)
    try:
        docker("run", "-d", "--name", name, "--platform", "linux/amd64", "--memory", str(memory_bytes), "--cpus", str(cpus),
               "--pids-limit", "256", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
               "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m", "--mount", f"source={name},target=/var/lib/devflow",
               "-p", "127.0.0.1::8000", "-e", "DEVFLOW_MODE=local", "-e", "FASTAPI_HOST=0.0.0.0", image)
        origin = "http://" + docker("port", name, "8000/tcp")
        latency = wait_health(origin)
        idle_memory = cgroup_memory(name, "current")
        settings = json.loads(docker("inspect", name))[0]
        assert settings["Config"]["User"] == "10001:10001"
        assert set(settings["HostConfig"]["CapDrop"]) == {"ALL"}
        assert settings["HostConfig"]["ReadonlyRootfs"] and settings["HostConfig"]["PidsLimit"] == 256
        assert settings["HostConfig"]["Memory"] == memory_bytes
        assert settings["HostConfig"]["NanoCpus"] == cpus * 1_000_000_000
        assert all(mount["Destination"] != "/var/run/docker.sock" for mount in settings["Mounts"])
        assert not any(entry.split("=", 1)[0] in {"GEMINI_API_KEY", "APPWRITE_API_KEY", "DEVFLOW_ACCESS_KEYS"}
                       for entry in settings["Config"]["Env"])
        html, headers = fetch(origin, "/")
        assert b"DevFlow Sentinel" in html and headers["Content-Security-Policy"]
        assert fetch(origin, "/assets/console.js")[0]
        probes = json.loads(fetch(origin, "/api/tools", timeout=20)[0])
        semgrep_probe = next(probe for probe in probes if probe["scanner"] == "semgrep")
        assert semgrep_probe["status"] == "success" and "semgrep-core version" in semgrep_probe["message"], semgrep_probe
        queued, _ = fetch(origin, "/api/scans", {"repo_url": SAMPLE_REPOSITORY, "commit": SAMPLE_COMMIT})
        report_path = f"/api/scans/{json.loads(queued)['id']}"
        deadline = time.monotonic() + 120
        started = time.monotonic()
        scan_latency = []
        while time.monotonic() < deadline:
            state = json.loads(fetch(origin, report_path + "/status")[0])
            if state["state"] == "finished":
                break
            assert state["state"] != "failed", state["message"]
            scan_latency.append(wait_health(origin))
            time.sleep(.5)
        else:
            raise TimeoutError("The sample repository did not finish within 120 seconds.")
        workflow_seconds = time.monotonic() - started
        report = json.loads(fetch(origin, report_path)[0])
        assert report["repository"]["commit"] == SAMPLE_COMMIT and report["persistence"]["local"] == "saved"
        scanners = {item["scanner"]: item for item in report["scanners"]}
        for tool in ("semgrep", "bandit", "radon", "gitleaks", "web-static"):
            assert scanners[tool]["status"] == "success", scanners[tool]
        # The pinned sample declares dependencies without shipping an applicable lockfile.
        assert report["grade"] is None and scanners["osv-scanner"]["status"] == "skipped", report["scanners"]
        exported, headers = fetch(origin, report_path + "/export/json")
        assert json.loads(exported) == report and "attachment" in headers["Content-Disposition"]
        assert fetch(origin, report_path + "/export/csv")[0].startswith(b"severity,category,")
        peak_memory = cgroup_memory(name, "peak")
        db_check = "import os,sqlite3; db=sqlite3.connect(os.environ['DEVFLOW_DB_PATH']); print(db.execute('PRAGMA quick_check').fetchone()[0])"
        assert docker("exec", name, "python", "-c", db_check) == "ok"
        started = time.monotonic()
        docker("stop", "--time", "25", name)
        stop_seconds = time.monotonic() - started
        exit_status = docker("inspect", "--format", "{{.State.ExitCode}}", name)
        assert exit_status in {"0", "143"}, f"Unexpected exit after stopping Docker: {exit_status}"
        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=True, timeout=15)
        assert "Application shutdown complete" in logs.stderr
        docker("start", name)
        origin = "http://" + docker("port", name, "8000/tcp")
        wait_health(origin)
        assert json.loads(fetch(origin, report_path)[0]) == report
        assert report["id"] in {row["id"] for row in json.loads(fetch(origin, "/api/scans")[0])}
        print(json.dumps({"image": image, "uid": 10001, "coverage": report["coverage"],
                          "memory_limit_bytes": memory_bytes, "cpu_limit": cpus,
                          "health_ms": latency, "max_during_scan_health_ms": max(scan_latency, default=None),
                          "poll_to_finish_seconds": round(workflow_seconds, 3),
                          "graceful_stop_seconds": round(stop_seconds, 3), "exit_after_stop": int(exit_status),
                          "semgrep_probe": semgrep_probe["message"],
                          "idle_cgroup_bytes": idle_memory, "peak_cgroup_bytes": peak_memory,
                          "sqlite_quick_check": "ok",
                          "report_reopened_after_restart": True}, indent=2))
    finally:
        docker("rm", "-f", name, check=False)
        docker("volume", "rm", name, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="devflow-sentinel:local")
    parser.add_argument("--memory-bytes", type=int, default=4 * 1024**3)
    parser.add_argument("--cpus", type=int, default=2)
    args = parser.parse_args()
    if min(args.memory_bytes, args.cpus) < 1:
        parser.error("Memory and CPU limits must be positive.")
    run_smoke(args.image, memory_bytes=args.memory_bytes, cpus=args.cpus)


if __name__ == "__main__":
    main()
