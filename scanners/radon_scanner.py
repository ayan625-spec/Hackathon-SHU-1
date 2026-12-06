from scanners.runtime import normalized_path, read_report
from utils.process_runner import python_tool


class RadonScanner:
    finding_exit_codes = set()

    def scan(self, root, paths):
        cc, code, cc_stderr = read_report([*python_tool("radon"), "cc", root.name, "-j", "-s"], 45, cwd=root.parent)
        mi, code, mi_stderr = read_report([*python_tool("radon"), "mi", root.name, "-j", "-s"], 45, cwd=root.parent)
        covered = {normalized_path(path, root) for path, value in mi.items()
                   if isinstance(value, dict) and "mi" in value}
        warning = "Radon could not measure one or more Python files." if set(paths) - covered else ""
        return {"cc": cc, "mi": mi}, code, cc_stderr or mi_stderr, warning
