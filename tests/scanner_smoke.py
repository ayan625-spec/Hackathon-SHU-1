"""Exercise each available scanner against inert fixtures. Requires OSV connectivity."""
import argparse
import json
import tempfile
from pathlib import Path

from scanners.gitleaks_scanner import GitLeaksScanner
from services.scanner_orchestrator import ScannerOrchestrator
from services.health_score_engine import HealthScoreEngine
from tests.fixtures import FAKE_PASSWORD, FAKE_TOKEN, write_fixture
from utils.repo_utils import describe_repository


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-native", action="store_true",
                        help="Require a working native Semgrep and native OSV-Scanner.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="devflow_scanner_smoke_") as temporary:
        root = Path(temporary)
        fixture = root / "fixture"
        write_fixture(fixture)
        (fixture / ".semgrepignore").write_text("*\n", encoding="utf-8")
        report = ScannerOrchestrator(fixture).run_all(describe_repository(fixture))
        clean = root / "clean"
        clean.mkdir()
        (clean / "note.txt").write_text("This fixture has no credentials.", encoding="utf-8")
        (clean / "sample.py").write_text("def identity(value):\n    return value\n", encoding="utf-8")
        clean_result, clean_exit, _, _ = GitLeaksScanner().scan(clean, ["note.txt"])
        clean_report = ScannerOrchestrator(clean).run_all(describe_repository(clean))
        clean_health = HealthScoreEngine.calculate_score(clean_report["findings"], clean_report["scanners"],
                                                         has_source=clean_report["has_source"])
    status = {item["scanner"]: item for item in report["scanners"]}
    detections = {(item["file_path"], item["line_number"], rule)
                  for item in report["findings"] for rule in item["rule_ids"]}
    for scanner in ("bandit", "radon", "gitleaks", "osv-scanner", "web-static"):
        assert status[scanner]["status"] == "success", status[scanner]
    required = {
        ("sample.py", 2, "B608"), ("widget.ts", 2, "web-dom-html-sink"),
        ("worker.js", 3, "web-dynamic-sql"), ("worker.js", 5, "node-shell-command"),
        ("widget.html", 2, "html-insecure-script"), ("widget.html", 4, "web-dom-html-sink"),
        ("configuration.yaml", 2, "config-privileged-container"), ("credential.txt", 1, "github-pat"),
        ("widget.tsx", 2, "react-dynamic-html"),
        ("styles.css", 2, "css-insecure-import"),
    }
    assert required <= detections, required - detections
    assert any(finding["category"] == "complexity" for finding in report["findings"])
    advisory = next(finding for finding in report["findings"] if finding["rule_id"] == "CVE-2024-27351")
    assert advisory["file_path"] == "requirements.txt" and advisory["version"] == "3.2.24"
    assert "3.2.25" in advisory["fixed_versions"]
    assert clean_exit == 0 and clean_result == [] and not clean_report["findings"], clean_report
    assert all(finding["file_path"] != "safe.js" for finding in report["findings"])
    assert ("styles.css", 1, "css-insecure-import") not in detections
    assert FAKE_TOKEN not in json.dumps(report) and FAKE_PASSWORD not in json.dumps(report)
    if args.require_native:
        assert status["semgrep"]["status"] == "success", status["semgrep"]
        assert status["osv-scanner"]["engine"] == "osv-scanner", status["osv-scanner"]
        assert ("sample.py", 2, "python-dynamic-sql") in detections
        assert any("semgrep" in finding["sources"] and "python-dynamic-sql" in finding["rule_ids"]
                   for finding in report["findings"])
        assert clean_health["grade"] == "A" and clean_health["score"] == 100, clean_health
    health = HealthScoreEngine.calculate_score(report["findings"], report["scanners"], has_source=report["has_source"])
    print(json.dumps({"scanners": status, "coverage": health["coverage"], "expected_file_rules": len(required),
                      "advisory_check": {key: advisory[key] for key in ("rule_id", "version", "file_path", "fixed_versions")},
                      "unsafe_patterns_in_safe_file": 0, "clean_gitleaks_findings": len(clean_result),
                      "clean_pipeline_findings": len(clean_report["findings"]), "clean_grade": clean_health["grade"],
                      "findings": len(report["findings"])}, ensure_ascii=True))


if __name__ == "__main__":
    main()
