from .base_parser import BaseParser
from utils.severity_classifier import SeverityClassifier


class SemgrepParser(BaseParser):
    def parse(self, raw_output):
        findings = []
        for result in raw_output.get("results", []):
            extra = result.get("extra", {})
            metadata = extra.get("metadata", {})
            message = extra.get("message") or "Semgrep finding"
            confidence = str(metadata.get("confidence", "")).lower()
            findings.append({
                "scanner": "semgrep",
                "severity": SeverityClassifier.classify(extra.get("severity")),
                "category": "security",
                "title": message.splitlines()[0],
                "description": message,
                "file_path": result.get("path"),
                "line_number": result.get("start", {}).get("line"),
                "column_number": result.get("start", {}).get("col"),
                "end_line_number": result.get("end", {}).get("line"),
                "end_column_number": result.get("end", {}).get("col"),
                "rule_id": result.get("check_id"),
                "remediation": metadata.get("remediation_guidance") or
                               "Review the flagged operation and use the safer API recommended by the rule.",
                "confidence": confidence if confidence in {"low", "medium", "high"} else "unknown",
                "cwe": metadata.get("cwe"),
            })
        return findings
