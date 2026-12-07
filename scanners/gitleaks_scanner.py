from scanners.runtime import ScannerIssue, read_report
from utils.process_runner import PROJECT_ROOT, resolve_tool


class GitLeaksScanner:
    finding_exit_codes = {23}

    def scan(self, root, paths):
        executable = resolve_tool("gitleaks")
        if not executable:
            raise ScannerIssue("unavailable", "Gitleaks was not found. Install it or set GITLEAKS_PATH.")
        report, code, stderr = read_report(
            [executable, "dir", "--config", str(PROJECT_ROOT / "scanners" / "gitleaks.toml"),
             "--gitleaks-ignore-path", str(PROJECT_ROOT / "scanners" / "gitleaks.ignore"),
             "--ignore-gitleaks-allow", "--redact=100", "--no-banner", "--exit-code=23",
             "--report-format=json", "--report-path=-", "--max-archive-depth=0", root.name],
            90, cwd=root.parent, accepted=(0, 23),
        )
        if not isinstance(report, list):
            raise ValueError("Unexpected Gitleaks report")
        return report, code, stderr, ""
