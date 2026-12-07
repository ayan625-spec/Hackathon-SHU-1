import os
from importlib.util import find_spec
from pathlib import Path

from scanners.runtime import ScannerIssue, normalized_path, read_report
from utils.process_runner import PROJECT_ROOT, native_command, python_tool, resolve_tool, run_process, scanner_environment


def semgrep_core():
    package = find_spec("semgrep")
    if not package or not package.origin:
        raise ScannerIssue("unavailable", "Semgrep is missing from the application environment.")
    filename = "semgrep-core.exe" if os.name == "nt" else "semgrep-core"
    path = Path(package.origin).parent / "bin" / filename
    if not path.is_file():
        raise ScannerIssue("unavailable", "The Semgrep native core is missing from the application environment.")
    return native_command(str(path))


def semgrep_version_command():
    if os.getenv("SEMGREP_PATH"):
        return [*semgrep_launch(), "--version"]
    return [*semgrep_core(), "-version"]


def semgrep_launch():
    if os.getenv("SEMGREP_PATH"):
        executable = resolve_tool("semgrep")
        if not executable:
            raise ScannerIssue("unavailable", "SEMGREP_PATH does not identify an executable.")
        return native_command(executable)
    core = semgrep_core()
    if os.name == "nt":
        probe = run_process([*core, "-version"], 12)
        if probe.problem == "timeout":
            raise ScannerIssue("timeout", "Windows did not finish starting the Semgrep native core within 12 seconds.",
                               probe.exit_code, bool(probe.stderr))
        if probe.problem or probe.exit_code != 0:
            raise ScannerIssue("unavailable", "The Semgrep native core could not start. Check Windows Application Control and the installation.",
                               probe.exit_code, bool(probe.stderr))
    entry_point = (
        "from importlib.metadata import distribution; "
        "next(ep for ep in distribution('semgrep').entry_points "
        "if ep.group == 'console_scripts' and ep.name == 'semgrep').load()()"
    )
    command = python_tool("semgrep", entry_point=entry_point)
    if os.getenv("DEVFLOW_VERCEL") == "1":
        # The native CLI delegates these scan flags to pysemgrep, whose console script Vercel omits.
        command.append("--legacy")
    return command


class SemgrepScanner:
    finding_exit_codes = set()

    def scan(self, root, paths):
        jobs = "1" if os.getenv("DEVFLOW_VERCEL") == "1" else "2"
        env = scanner_environment()
        env.update(XDG_CONFIG_HOME=str(root.parent), SEMGREP_LOG_FILE=str(root.parent / "semgrep.log"),
                   SEMGREP_SEND_METRICS="off", SEMGREP_SETTINGS_FILE=str(root.parent / "semgrep-settings.yml"),
                   SEMGREP_ENABLE_VERSION_CHECK="0")
        report, code, stderr = read_report(
            [*semgrep_launch(), "scan", "--config", str(PROJECT_ROOT / "scanners" / "semgrep-rules.yml"),
             "--json", "--quiet", "--metrics=off", "--disable-version-check", "--disable-nosem",
             "--no-git-ignore", "--x-ignore-semgrepignore-files", "--no-rewrite-rule-ids", "--timeout=10", "--timeout-threshold=1",
             "--max-target-bytes=4194304", f"--jobs={jobs}", root.name],
            150, cwd=root.parent, env=env,
        )
        if not isinstance(report["results"], list) or not isinstance(report["errors"], list):
            raise ValueError("Unexpected Semgrep report")
        scanned = {normalized_path(path, root) for path in report["paths"]["scanned"]}
        missed = set(paths) - scanned
        warning = ""
        if report["errors"]:
            warning = "Semgrep reported parsing errors or per-file timeouts. Coverage is incomplete."
        elif missed:
            warning = f"Semgrep did not report scanning {len(missed)} applicable file(s)."
        return report, code, stderr, warning
