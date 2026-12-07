SEVERITIES = ("critical", "high", "medium", "low", "informational")


class SeverityClassifier:
    @staticmethod
    def classify(value):
        level = str(value or "").strip().lower()
        return {"error": "high", "warning": "medium", "info": "low",
                "moderate": "medium", "note": "informational",
                "unknown": "informational"}.get(level, level if level in SEVERITIES else "informational")

    @staticmethod
    def cvss(score):
        if score >= 9:
            return "critical"
        if score >= 7:
            return "high"
        if score >= 4:
            return "medium"
        return "low" if score > 0 else "informational"
