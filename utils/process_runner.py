import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path
from threading import Event

from services.scan_control import check_scan

PROJECT_ROOT = Path(__file__).resolve().parents[1]
shutdown_requested = Event()


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int | None = None
    stdout: bytes = b""
    stderr: bytes = b""
    problem: str | None = None


def scanner_environment():
    allowed = {"path", "systemroot", "windir", "systemdrive", "pathext", "tmp", "temp",
               "userprofile", "home", "appdata", "localappdata", "programfiles",
               "programfiles(x86)", "comspec", "lang", "lc_all"}
    env = {key: value for key, value in os.environ.items() if key.lower() in allowed}
    env.update(PYTHONUTF8="1", NO_COLOR="1")
    return env


def resolve_tool(name):
    import shutil

    override = os.getenv(name.upper().replace("-", "_") + "_PATH")
    if override:
        path = Path(override)
        if path.is_absolute() and path.is_file() and (os.name != "nt" or path.suffix.lower() == ".exe"):
            return str(path)
        return None
    path = shutil.which(name + (".exe" if os.name == "nt" else ""))
    if path:
        return str(Path(path).absolute())
    if os.name == "nt" and os.getenv("LOCALAPPDATA"):
        winget = Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "WinGet"
        link = winget / "Links" / f"{name}.exe"
        if link.is_file():
            return str(link)
        package = {"gitleaks": "Gitleaks.Gitleaks", "osv-scanner": "Google.OSVScanner"}.get(name)
        if package:
            for candidate in sorted((winget / "Packages").glob(f"{package}_*/{name}.exe")):
                if candidate.is_file():
                    return str(candidate)
    return None


def python_tool(name, *, entry_point=None):
    command = [sys.executable, "-I", "-X", "utf8"]
    if os.getenv("DEVFLOW_VERCEL") == "1":
        package = find_spec(name)
        if package and package.origin:
            vendor = str(Path(package.origin).resolve().parent.parent)
            if entry_point is None:
                entry_point = (
                    "import runpy\n"
                    f"runpy.run_module({name!r}, run_name='__main__', alter_sys=True)"
                )
            # Vercel adds bundled packages to the app's sys.path, but isolated children start without it.
            entry_point = f"import sys\nsys.path.append({vendor!r})\n{entry_point}"
    if entry_point is not None:
        return [*command, "-c", entry_point]
    return [*command, "-m", name]


def native_command(*command):
    if os.name == "nt":
        return [sys.executable, "-I", "-X", "utf8", str(PROJECT_ROOT / "utils" / "native_process.py"), *command]
    return list(command)


def _windows_job():
    if os.name != "nt":
        return None
    try:
        import win32job
    except ImportError:
        return None
    job = None
    try:
        job = win32job.CreateJobObject(None, None)
        info = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
        info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, info)
        return job
    except Exception:
        if job is not None:
            job.Close()
        return None


def _attach_windows_job(job, process):
    import win32job
    try:
        win32job.AssignProcessToJobObject(job, int(process._handle))
        return job
    except Exception:
        job.Close()
        return None


def _resume_windows(process):
    import ctypes
    from ctypes import wintypes

    # subprocess closes the suspended primary thread handle. Resume through its retained process handle.
    resume = ctypes.WinDLL("ntdll").NtResumeProcess
    resume.argtypes = [wintypes.HANDLE]
    resume.restype = wintypes.LONG
    return resume(int(process._handle)) == 0


def terminate_tree(process):
    if os.name == "nt":
        from utils.windows_process import stop_children

        if not stop_children(process):
            taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
            try:
                subprocess.run([str(taskkill), "/F", "/T", "/PID", str(process.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=5, check=False, creationflags=subprocess.CREATE_NO_WINDOW)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if process.poll() is None:
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait(timeout=5)


def run_process(command, timeout, *, cwd=PROJECT_ROOT, env=None, input_data=None,
                max_output=16 * 1024 * 1024, monitor=None):
    check_scan()
    if shutdown_requested.is_set():
        return ProcessResult(problem="cancelled")
    if sys.platform == "linux" and os.getenv("DEVFLOW_PROCESS_LIMITS") == "1":
        command = [sys.executable, "-I", "-S", str(PROJECT_ROOT / "utils" / "linux_process.py"), str(timeout), *command]
    options = ({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt"
               else {"start_new_session": True})
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr, tempfile.TemporaryFile() as stdin:
        if input_data:
            stdin.write(input_data)
            stdin.seek(0)
        job = _windows_job()
        if job is not None:
            options["creationflags"] |= 0x00000004  # CREATE_SUSPENDED
        deadline = time.monotonic() + timeout
        try:
            process = subprocess.Popen(command, cwd=cwd, env=env or scanner_environment(),
                                       stdin=stdin, stdout=stdout, stderr=stderr, **options)
        except OSError as error:
            if job is not None:
                job.Close()
            blocked = getattr(error, "winerror", None) in {5, 577, 1260, 4551}
            if blocked or isinstance(error, (FileNotFoundError, PermissionError)):
                return ProcessResult(problem="unavailable")
            return ProcessResult(problem="failed")
        suspended = job is not None
        problem = None
        try:
            if suspended:
                job = _attach_windows_job(job, process)
                if not _resume_windows(process):
                    return ProcessResult(problem="unavailable")
            while not _exited(process):
                check_scan()
                if shutdown_requested.is_set():
                    problem = "cancelled"
                elif time.monotonic() >= deadline:
                    problem = "timeout"
                elif os.fstat(stdout.fileno()).st_size > max_output or os.fstat(stderr.fileno()).st_size > max_output:
                    problem = "output_limit"
                elif monitor and not monitor():
                    problem = "size_limit"
                if problem:
                    break
                time.sleep(0.05)
        finally:
            if job is not None:
                job.Close()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
            if os.name != "nt" or process.poll() is None:
                terminate_tree(process)
        if monitor and not monitor():
            problem = problem or "size_limit"
        if os.fstat(stdout.fileno()).st_size > max_output or os.fstat(stderr.fileno()).st_size > max_output:
            problem = problem or "output_limit"
        stdout.seek(0)
        stderr.seek(0)
        return ProcessResult(process.returncode, b"" if problem else stdout.read(max_output),
                             stderr.read(min(max_output, 65536)), problem)


def _exited(process):
    if sys.platform == "linux":
        # Keep the leader unreaped until its process group is stopped.
        return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    return process.poll() is not None
