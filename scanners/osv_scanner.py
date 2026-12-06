import os

from scanners.osv_api import scan_osv_api
from scanners.runtime import ScannerIssue, normalized_path, read_report
from utils.process_runner import PROJECT_ROOT, native_command, resolve_tool, run_process


class OSVScanner:
    finding_exit_codes = {1}

    def scan(self, root, paths):
        executable = resolve_tool("osv-scanner")
        if not executable:
            return scan_osv_api(root, paths)
        if os.name == "nt":
            probe = run_process(native_command(executable, "--version"), 12, cwd=root.parent)
            if probe.problem or probe.exit_code != 0:
                return scan_osv_api(root, paths)
        try:
            report, code, stderr = read_report(
                native_command(executable, "scan", "source", "--recursive", "--no-ignore", "--no-resolve",
                               "--config", str(PROJECT_ROOT / "scanners" / "osv-scanner.toml"),
                               "--no-call-analysis=go", "--all-packages", "--format=json", root.name),
                110, cwd=root.parent, accepted=(0, 1),
            )
        except ScannerIssue as error:
            if error.status != "unavailable":
                raise
            return scan_osv_api(root, paths)
        if not isinstance(report["results"], list):
            raise ValueError("Unexpected OSV report")
        covered = {normalized_path(item["source"]["path"], root)
                   for item in report["results"] if item.get("packages")}
        warning = ""
        if set(paths) - covered:
            warning = f"OSV did not resolve packages in {len(set(paths) - covered)} dependency file(s)."
        return report, code, stderr, warning
