from .base_parser import BaseParser


class GitLeaksParser(BaseParser):
    def parse(self, raw_output):
        return [{
            "scanner": "gitleaks",
            "severity": "critical",
            "category": "secrets",
            "title": leak.get("Description") or "Potential credential",
            "description": "A credential pattern matched. Verify the match without copying the value.",
            "file_path": leak["File"],
            "line_number": leak.get("StartLine"),
            "column_number": leak.get("StartColumn"),
            "end_line_number": leak.get("EndLine"),
            "end_column_number": leak.get("EndColumn"),
            "rule_id": leak["RuleID"],
            "remediation": "If confirmed, revoke and rotate the credential. Remove the value and use a secret manager.",
            "confidence": "medium",
            "cwe": "CWE-798",
        } for leak in raw_output]
