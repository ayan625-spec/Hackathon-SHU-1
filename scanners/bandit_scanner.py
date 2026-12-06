from scanners.runtime import normalized_path, read_report
from utils.process_runner import python_tool


class BanditScanner:
    finding_exit_codes = {1}

    def scan(self, root, paths):
        report, code, stderr = read_report(
            [*python_tool("bandit"), "-r", root.name, "-f", "json", "-q", "--ignore-nosec"],
            90, cwd=root.parent, accepted=(0, 1),
        )
        if not isinstance(report["results"], list) or not isinstance(report["errors"], list):
            raise ValueError("Unexpected Bandit report")
        total = report["metrics"]["_totals"]["loc"]
        scanned = {normalized_path(path, root) for path in report["metrics"] if path != "_totals"}
        warning = "Bandit could not parse one or more Python files." if report["errors"] else ""
        if set(paths) - scanned and not warning:
            warning = "Bandit did not report scanning one or more applicable Python files."
        if total <= 0 and not warning:
            warning = "Bandit did not analyze any Python source lines."
        return report, code, stderr, warning
