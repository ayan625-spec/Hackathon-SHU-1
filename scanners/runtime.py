import json
import time
from subprocess import SubprocessError

from utils.process_runner import run_process


class ScannerIssue(Exception):
    def __init__(self, status, message, exit_code=None, stderr_present=False):
        super().__init__(message)
        self.status = status
        self.exit_code = exit_code
        self.stderr_present = stderr_present


def read_report(command, timeout, *, cwd, accepted=(0,), env=None, input_data=None):
    result = run_process(command, timeout, cwd=cwd, env=env, input_data=input_data)
    diagnostic = result.stderr.lower()
    unavailable = result.problem == "unavailable" or any(
        word in diagnostic for word in (b"winerror 4551", b"winerror 1260", b"winerror 577",
                                        b"native executable launch denied", b"native executable was not found",
                                        b"application control policy", b"no module named", b"exec format error"))
    if unavailable:
        message = ("Windows Application Control blocked the executable."
                   if b"application control" in diagnostic or b"winerror 4551" in diagnostic
                   else "The scanner executable or runtime could not start. Check installation and application policy.")
        raise ScannerIssue("unavailable", message, result.exit_code, bool(diagnostic))
    if result.problem or result.exit_code not in accepted:
        if result.problem == "timeout":
            status, message = "timeout", f"The scanner exceeded {timeout} seconds."
        elif result.problem == "output_limit":
            status, message = "failed", "The scanner exceeded its report size limit."
        elif any(term in diagnostic for term in (b"api.osv.dev", b"failed to query", b"connection", b"lookup ")):
            status, message = "failed", "The scanner could not reach its advisory service."
        elif result.exit_code == 128:
            status, message = "failed", "The scanner found no resolvable package versions."
        else:
            status, message = "failed", "The scanner exited before producing a valid report."
        raise ScannerIssue(status, message, result.exit_code, bool(diagnostic))
    try:
        payload = json.loads(result.stdout) if result.stdout.strip() else None
    except (UnicodeError, ValueError) as error:
        raise ScannerIssue("failed", "The scanner returned malformed JSON.", result.exit_code,
                           bool(diagnostic)) from error
    if payload is None:
        raise ScannerIssue("failed", "The scanner returned no JSON report.", result.exit_code, bool(diagnostic))
    return payload, result.exit_code, bool(diagnostic)


def execute_scanner(name, scanner, root, paths, parser):
    started = time.monotonic()
    status = {"scanner": name, "status": "success", "required": True, "duration": 0,
              "exit_code": None, "stderr_present": False, "finding_count": 0,
              "targets": len(paths), "message": ""}
    findings = []
    try:
        payload, code, stderr, warning = scanner.scan(root, paths)
        status.update(exit_code=code, stderr_present=stderr)
        status["engine"] = payload.get("engine", name) if isinstance(payload, dict) else name
        findings = parser.parse(payload)
        if code in scanner.finding_exit_codes and not findings:
            status.update(status="failed", message="The exit code signaled findings, but the report contained none.")
        elif warning:
            status.update(status="partial", message=warning)
        else:
            status["message"] = (payload.get("execution_note", "Analysis completed.")
                                 if isinstance(payload, dict) else "Analysis completed.")
    except ScannerIssue as error:
        status.update(status=error.status, message=str(error), exit_code=error.exit_code,
                      stderr_present=error.stderr_present)
    except (AttributeError, KeyError, TypeError, ValueError):
        status.update(status="failed", message="The scanner output did not match its report schema.")
    except (OSError, SubprocessError, RecursionError):
        status.update(status="failed", message="The scanner could not finish reading or processing its inputs.")
    status.update(duration=round(time.monotonic() - started, 3), finding_count=len(findings))
    return status, findings


def normalized_path(value, root):
    from pathlib import Path
    if not isinstance(value, str) or not value or value == "-":
        return None
    path = Path(value.replace("\\", "/"))
    try:
        if path.is_absolute():
            candidate = path
        elif len(path.parts) > 1 and path.parts[0] == root.name and (root.parent / path).is_file():
            candidate = root.parent / path
        else:
            candidate = root / path
        return candidate.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return None
