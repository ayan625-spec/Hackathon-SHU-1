import math
from collections import Counter

from utils.severity_classifier import SEVERITIES

PENALTIES = {"critical": (15, 60), "high": (5, 30), "medium": (2, 20), "low": (.5, 10)}
CONFIDENCE_WEIGHT = {"low": .5, "medium": .8}
SCORING_EXPLANATION = (
    "The score starts at 100. Deductions per finding are 15 for critical (cap 60), 5 for high (cap 30), "
    "2 for medium (cap 20), 0.5 for low (cap 10), and 20 for each secret (cap 40). "
    "Static security findings use 50% of the severity deduction for low confidence and 80% for medium "
    "confidence. High and unknown confidence use the full deduction. Secrets receive one deduction each. "
    "Code quality and informational findings carry no deduction. "
    "A score describes the observed snapshot and enabled rules."
)


class HealthScoreEngine:
    @staticmethod
    def calculate_score(findings, scanners=(), *, omitted_files=0, has_source=False, unsupported_languages=()):
        tally = Counter(finding["severity"] for finding in findings)
        secrets = sum(finding["category"] == "secrets" for finding in findings)
        counts = {severity: tally[severity] for severity in SEVERITIES}
        counts["secrets"] = secrets
        required = [entry for entry in scanners if entry["required"]]
        successful = sum(entry["status"] == "success" for entry in required)
        coverage = {"successful": successful, "required": len(required),
                    "percent": round(100 * successful / len(required)) if required else 0}
        reasons = []
        if not required or successful != len(required):
            reasons.append("One or more required scanners did not complete.")
        if not has_source:
            reasons.append("No source files matched the configured static analysis rules.")
        if omitted_files:
            reasons.append(f"{omitted_files} tracked entries were outside snapshot limits or unsupported.")
        if unsupported_languages:
            reasons.append(f"Static analysis rules do not cover {', '.join(unsupported_languages)}.")
        unrated = sum(finding["category"] == "dependency" and finding["severity"] == "informational"
                      for finding in findings)
        if unrated:
            reasons.append(f"{unrated} dependency advisories lack a risk rating.")
        score = grade = None
        if not reasons:
            security = Counter()
            for finding in findings:
                if finding["category"] == "security":
                    security[finding["severity"]] += CONFIDENCE_WEIGHT.get(finding.get("confidence"), 1)
                elif finding["category"] == "dependency":
                    security[finding["severity"]] += 1
            deduction = min(secrets * 20, 40)
            deduction += sum(min(security[level] * weight, cap)
                             for level, (weight, cap) in PENALTIES.items())
            score = max(0, math.floor(100 - deduction))
            grade = next(letter for minimum, letter in [(90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")]
                         if score >= minimum)
        return {"score": score, "grade": grade, "counts": counts, "coverage": coverage,
                "scoring_reasons": reasons, "scoring_explanation": SCORING_EXPLANATION}
