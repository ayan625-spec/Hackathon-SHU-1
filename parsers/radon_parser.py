from .base_parser import BaseParser


class RadonParser(BaseParser):
    def parse(self, raw_output):
        findings = []
        for file_path, blocks in raw_output["cc"].items():
            if not isinstance(blocks, list):
                continue
            for block in blocks:
                complexity = block["complexity"]
                if complexity <= 10:
                    continue
                findings.append({
                    "scanner": "radon", "severity": "high" if complexity > 20 else "medium",
                    "category": "complexity", "title": "High cyclomatic complexity",
                    "description": f"This block has a cyclomatic complexity of {complexity}.",
                    "file_path": file_path, "line_number": block.get("lineno"), "rule_id": "radon-cc",
                    "remediation": "Split this block into smaller units and cover branches with tests.",
                    "confidence": "high",
                })
        for file_path, metrics in raw_output["mi"].items():
            if isinstance(metrics, dict) and "mi" in metrics and metrics["mi"] < 20:
                findings.append({
                    "scanner": "radon", "severity": "medium", "category": "complexity",
                    "title": "Low maintainability index",
                    "description": f"This file has a maintainability index of {metrics['mi']:.1f}/100.",
                    "file_path": file_path, "line_number": None, "rule_id": "radon-mi",
                    "remediation": "Reduce complexity and module size. Add focused tests before refactoring.",
                    "confidence": "high",
                })
        return findings
