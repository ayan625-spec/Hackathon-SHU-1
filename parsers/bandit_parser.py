from .base_parser import BaseParser
from utils.severity_classifier import SeverityClassifier

REMEDIATION = {
    "B608": "Bind parameters using the database driver. Avoid building SQL with string formatting or concatenation.",
    "B602": "Pass arguments as a list and disable shell processing. Validate the allowed commands and arguments.",
    "B605": "Replace shell execution with subprocess.run using an argument list and shell disabled.",
    "B201": "Disable application debug mode in deployed configurations.",
    "B105": "Move credentials into a secret manager and rotate any exposed values.",
    "B106": "Load the value from a secret manager and rotate any exposed credentials.",
    "B107": "Remove the hardcoded default from the function and rotate any exposed credentials.",
}


class BanditParser(BaseParser):
    def parse(self, raw_output):
        findings = []
        for issue in raw_output["results"]:
            rule = issue["test_id"]
            cwe_id = issue.get("issue_cwe", {}).get("id")
            column = issue.get("col_offset")
            end_column = issue.get("end_col_offset")
            message = ("Possible hardcoded password" if rule in {"B105", "B106", "B107"}
                       else issue["issue_text"])
            findings.append({
                "scanner": "bandit",
                "severity": SeverityClassifier.classify(issue.get("issue_severity")),
                "category": "security",
                "title": message,
                "description": message,
                "file_path": issue["filename"],
                "line_number": issue.get("line_number"),
                "column_number": column + 1 if isinstance(column, int) and column >= 0 else None,
                "end_line_number": max(issue.get("line_range") or [], default=None),
                "end_column_number": end_column + 1 if isinstance(end_column, int) and end_column >= 0 else None,
                "rule_id": rule,
                "remediation": REMEDIATION.get(rule, "Review the flagged use and follow the Bandit rule guidance."),
                "confidence": issue.get("issue_confidence", "unknown").lower(),
                "cwe": f"CWE-{cwe_id}" if cwe_id else None,
            })
        return findings
