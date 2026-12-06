import unittest

from parsers.semgrep_parser import SemgrepParser
from services.health_score_engine import HealthScoreEngine


class SemgrepParserTests(unittest.TestCase):
    def test_normalizes_legacy_and_explicit_semgrep_severity(self):
        raw = {"results": [{"extra": {"severity": level, "message": "Finding"}}
                           for level in ["ERROR", "WARNING", "INFO", "CRITICAL", "INFORMATIONAL"]]}
        findings = SemgrepParser().parse(raw)

        self.assertEqual([finding["severity"] for finding in findings],
                         ["high", "medium", "low", "critical", "informational"])
        health = HealthScoreEngine.calculate_score(findings)
        self.assertEqual(health["counts"],
                         {"critical": 1, "high": 1, "medium": 1, "low": 1, "informational": 1, "secrets": 0})
        self.assertIsNone(health["grade"])
