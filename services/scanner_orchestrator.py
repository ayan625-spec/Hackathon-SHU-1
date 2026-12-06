import hashlib
import json
import os
import re
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextvars import copy_context
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from parsers.bandit_parser import BanditParser
from parsers.gitleaks_parser import GitLeaksParser
from parsers.osv_parser import OSVParser
from parsers.radon_parser import RadonParser
from parsers.semgrep_parser import SemgrepParser
from scanners.bandit_scanner import BanditScanner
from scanners.gitleaks_scanner import GitLeaksScanner
from scanners.osv_scanner import OSVScanner
from scanners.radon_scanner import RadonScanner
from scanners.runtime import execute_scanner, normalized_path
from scanners.semgrep_scanner import SemgrepScanner
from scanners.web_static_scanner import WEB_LANGUAGES, WebStaticParser, WebStaticScanner
from services.scan_control import check_scan
from utils.repo_utils import CONTROL_FILES, SAST_LANGUAGES, detect_language, is_lockfile, unlocked_ecosystems
from utils.severity_classifier import SEVERITIES

_TOKEN = re.compile(
    r"(?i)(?:\b(?:gh[pousr]_[a-z0-9]{16,}|github_pat_[a-z0-9_]{16,}|AKIA[A-Z0-9]{16}|"
    r"AIza[a-z0-9_-]{20,}|sk_(?:live|test)_[a-z0-9]{12,}|xox[baprs]-[a-z0-9-]{12,})\b"
    r"|(?<=://)[^/\s:@]+:[^/\s@]+@)"
)
_HASH_OPTION = re.compile(r"\s+--hash(?:=|\s+)(?:sha256|sha384|sha512):[0-9a-fA-F]+(?=\s|$)")

SCANNERS = {
    "semgrep": (SemgrepScanner, SemgrepParser),
    "bandit": (BanditScanner, BanditParser),
    "web-static": (WebStaticScanner, WebStaticParser),
    "gitleaks": (GitLeaksScanner, GitLeaksParser),
    "radon": (RadonScanner, RadonParser),
    "osv-scanner": (OSVScanner, OSVParser),
}
_GENERIC_LANGUAGES = {"CSS", "JSON", "TOML"}


def redact(value, limit=2000):
    value = _TOKEN.sub("[REDACTED]", str(value))
    return "".join(character for character in value if character.isprintable() or character in "\n\t")[:limit]


def _skip(name, message, required=False):
    return {"scanner": name, "status": "skipped", "required": required, "duration": 0, "finding_count": 0,
            "targets": 0, "exit_code": None, "stderr_present": False, "message": message}


def _stage(root, target, paths):
    target.mkdir()
    for relative in paths:
        check_scan()
        source, destination = root / relative, target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)


def _stage_dependencies(root, target, paths):
    _stage(root, target, paths)
    incomplete = 0
    for relative in paths:
        if not Path(relative).name.lower().startswith("requirements"):
            continue
        destination = target / relative
        rows = destination.read_text(encoding="utf-8", errors="replace").splitlines()
        # Strip options and includes so only pinned, local requirement data reaches OSV.
        pinned, unsupported = _pinned_requirements(rows)
        incomplete += unsupported
        destination.write_text("\n".join(pinned) + "\n", encoding="utf-8")
    return incomplete


def _pinned_requirements(rows):
    pinned = []
    pending = []
    unsupported = False
    for row in rows:
        text = re.split(r"\s+#", row.strip(), maxsplit=1)[0]
        if not text or text.startswith("#"):
            continue
        pending.append(text.removesuffix("\\").strip())
        if text.endswith("\\"):
            continue
        requirement = _HASH_OPTION.sub("", " ".join(pending)).strip()
        pending.clear()
        try:
            parsed = Requirement(requirement)
            specifiers = list(parsed.specifier)
            if not parsed.url and len(specifiers) == 1 and specifiers[0].operator == "==" and not specifiers[0].version.endswith(".*"):
                # Pass only a normalized pinned declaration, never an option, include or reference.
                pinned.append(f"{parsed.name}=={specifiers[0].version}")
                continue
        except InvalidRequirement:
            pass
        unsupported = True
    return pinned, unsupported or bool(pending)


def _normalize(findings, root, paths):
    clean = []
    for finding in findings:
        relative = normalized_path(finding.get("file_path"), root)
        if relative not in paths:
            relative = None
        finding["file_path"] = redact(relative, 500) if relative else None
        for key in ("title", "description", "remediation", "rule_id", "cwe", "package", "version"):
            if finding.get(key) is not None:
                finding[key] = redact(finding[key])
        for coordinate in ("line_number", "column_number", "end_line_number", "end_column_number"):
            value = finding.get(coordinate)
            finding[coordinate] = value if type(value) is int and value > 0 else None
        if "fixed_versions" in finding:
            finding["fixed_versions"] = [redact(version, 200) for version in finding["fixed_versions"]]
        finding["sources"] = [finding["scanner"]]
        finding["rule_ids"] = [redact(rule) for rule in finding.get("rule_ids", [])]
        if not finding["rule_ids"] and finding.get("rule_id"):
            finding["rule_ids"] = [finding["rule_id"]]
        clean.append(finding)
    return clean


def deduplicate(findings):
    groups = {}
    merged = []
    for finding in sorted(findings, key=lambda item: SEVERITIES.index(item["severity"])):
        category = finding["category"]
        rule = finding.get("rule_id")
        identity = (finding.get("cwe") or rule) if category == "security" else rule
        key = (category, finding.get("file_path"), finding.get("line_number"), identity,
               finding.get("package"), finding.get("version"))
        candidates = groups.setdefault(key, [])
        matches = [item for item in candidates if finding.get("file_path") and _same_occurrence(item, finding)]
        if len(matches) == 1:
            previous = matches[0]
            previous["sources"] = sorted(set(previous["sources"] + finding["sources"]))
            previous["rule_ids"] = sorted(set(previous["rule_ids"] + finding["rule_ids"]))
            confidence = ("unknown", "low", "medium", "high")
            previous["confidence"] = max(previous["confidence"], finding["confidence"],
                                         key=lambda value: confidence.index(value) if value in confidence else 0)
        else:
            signature = (*key, finding["scanner"], rule, finding.get("column_number"),
                         finding.get("end_line_number"), finding.get("end_column_number"))
            finding["fingerprint"] = hashlib.sha256(json.dumps(signature).encode()).hexdigest()
            candidates.append(finding)
            merged.append(finding)
    for index, item in enumerate(merged, 1):
        item["id"] = str(index)
    return merged


def _same_occurrence(previous, finding):
    column = finding.get("column_number")
    start = previous.get("column_number")
    if finding["category"] != "security" or finding["scanner"] in previous["sources"]:
        return column == start and finding.get("rule_id") == previous.get("rule_id")
    if column is None or start is None:
        return column == start
    line = finding.get("line_number")
    end = previous.get("end_column_number") if previous.get("end_line_number") == line else None
    other_end = finding.get("end_column_number") if finding.get("end_line_number") == line else None
    return max(start, column) < min(end or start + 1, other_end or column + 1)


class ScannerOrchestrator:
    def __init__(self, repo_path):
        self.repo_path = Path(repo_path).resolve()

    def run_all(self, inventory, on_scanner=lambda status: None):
        all_paths = inventory["paths"]
        python_paths = [path for path in all_paths if detect_language(path) == "Python"]
        sast_paths = [path for path in all_paths if detect_language(path) in SAST_LANGUAGES]
        web_paths = [path for path in sast_paths if detect_language(path) in WEB_LANGUAGES]
        unsupported = sorted(set(inventory["languages"]) - SAST_LANGUAGES - _GENERIC_LANGUAGES)
        manifests = [path for path in all_paths if is_lockfile(path)]
        unlocked = unlocked_ecosystems(all_paths, manifests)
        statuses = {}
        findings = {}
        with tempfile.TemporaryDirectory(prefix="devflow_analysis_") as temporary:
            staging = Path(temporary).resolve()
            source = staging / "analysis"
            dependencies = staging / "dependencies"
            # Separate scanner inputs from repository-supplied ignore policies and the launch directory.
            _stage(self.repo_path, source, [path for path in all_paths
                                           if Path(path).name.lower() not in CONTROL_FILES
                                           and detect_language(path) in SAST_LANGUAGES])
            dependency_gaps = _stage_dependencies(self.repo_path, dependencies, manifests) if manifests else 0
            assignments = {
                "semgrep": (source, sast_paths, "No files matched the configured static analysis languages."),
                "bandit": (source, python_paths, "No Python files."),
                "web-static": (source, web_paths, "No JavaScript, TypeScript, HTML, YAML or CSS files."),
                "gitleaks": (self.repo_path, all_paths, "The snapshot contains no regular files."),
                "radon": (source, python_paths, "No Python files."),
                "osv-scanner": (dependencies, manifests, "No supported dependency lockfile or SBOM is present."),
            }
            worker_count = 2 if os.getenv("DEVFLOW_VERCEL") == "1" else len(SCANNERS)
            with ThreadPoolExecutor(max_workers=worker_count) as workers:
                pending = {}
                for name, (path, targets, skip_message) in assignments.items():
                    if not targets:
                        required = name == "osv-scanner" and bool(unlocked)
                        if required:
                            ecosystems = ", ".join(sorted({ecosystem for _, ecosystem in unlocked}))
                            skip_message += f" Dependency declarations were found for {ecosystems}."
                        statuses[name] = _skip(name, skip_message, required)
                        on_scanner(statuses[name])
                        continue
                    scanner, parser = SCANNERS[name]
                    future = workers.submit(copy_context().run, execute_scanner, name, scanner(), path, targets, parser())
                    pending[future] = name, path, targets
                for future in as_completed(pending):
                    name, path, targets = pending[future]
                    status, parsed = future.result()
                    if name == "web-static":
                        status["required"] = False
                    if name == "osv-scanner" and (unlocked or dependency_gaps):
                        ecosystems = ", ".join(sorted({ecosystem for _, ecosystem in unlocked}))
                        gap = (f"No matching lockfile was found for {ecosystems} declarations in at least one directory."
                               if unlocked else "")
                        if dependency_gaps:
                            gap = (gap + f" {dependency_gaps} requirements file(s) contained inputs beyond pinned versions.").strip()
                        status["message"] = f"{status['message']} {gap}".strip()
                        if status["status"] == "success":
                            status["status"] = "partial"
                    if (name == "osv-scanner" and status["status"] == "success" and status.get("engine") == "osv-api"
                            and os.getenv("DEVFLOW_MODE") == "production"):
                        status.update(status="partial", message=status["message"] + " Production requires native coverage.")
                    statuses[name] = status
                    on_scanner(status)
                    findings[name] = _normalize(parsed, path, set(targets))
        ordered = (item for name in SCANNERS for item in findings.get(name, ()))
        return {"scanners": [statuses[name] for name in SCANNERS], "findings": deduplicate(ordered),
                "has_source": bool(sast_paths), "unsupported_languages": unsupported}
