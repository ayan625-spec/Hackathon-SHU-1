import math
import re

from parsers.base_parser import BaseParser
from utils.severity_classifier import SEVERITIES, SeverityClassifier

_CVSS3 = {
    "AV": dict(N=.85, A=.62, L=.55, P=.2), "AC": dict(L=.77, H=.44),
    "UI": dict(N=.85, R=.62),
    "C": dict(H=.56, L=.22, N=0), "I": dict(H=.56, L=.22, N=0), "A": dict(H=.56, L=.22, N=0),
}


def _vector_score(value):
    if not isinstance(value, str) or not value.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return 0
    try:
        metrics = dict(term.split(":", 1) for term in value.split("/")[1:])
        weights = {key: lookup[metrics[key]] for key, lookup in _CVSS3.items()}
        if metrics["S"] not in {"U", "C"}:
            return 0
        changed = metrics["S"] == "C"
        privileges = (dict(N=.85, L=.68, H=.5) if changed else dict(N=.85, L=.62, H=.27))[metrics["PR"]]
        base = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
        if not base:
            return 0
        impact = 7.52 * (base - .029) - 3.25 * (base - .02) ** 15 if changed else 6.42 * base
        exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
        total = min(10, (1.08 if changed else 1) * (impact + exploitability))
        return math.ceil(round(total * 100_000) / 10_000) / 10
    except (KeyError, ValueError):
        return 0


def _severity(advisory, group):
    levels = [SeverityClassifier.classify(advisory.get("database_specific", {}).get("severity"))]
    group_score = group.get("max_severity")
    try:
        levels.append(SeverityClassifier.cvss(float(group_score)))
    except (TypeError, ValueError):
        levels.append(SeverityClassifier.classify(group_score))
    for severity in advisory.get("severity", []):
        levels.append(SeverityClassifier.cvss(_vector_score(severity.get("score"))))
    return min(levels, key=SEVERITIES.index)


def _advisory_groups(advisories, native_groups):
    links = {}

    def root(identifier):
        links.setdefault(identifier, identifier)
        while links[identifier] != identifier:
            identifier = links[identifier]
        return identifier

    def connect(identifiers):
        identifiers = [value for value in identifiers
                       if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", value)]
        if identifiers:
            anchor = root(identifiers[0])
            for identifier in identifiers[1:]:
                links[root(identifier)] = anchor

    for identifier, advisory in advisories.items():
        connect([identifier, *(advisory.get("aliases") or [])])
    for group in native_groups:
        connect([*(group.get("ids") or []), *(group.get("aliases") or [])])

    identifiers_by_root = {}
    for identifier in links:
        identifiers_by_root.setdefault(root(identifier), set()).add(identifier)
    metadata = {}
    for group in native_groups:
        for identifier in group.get("ids") or []:
            if identifier in links:
                metadata.setdefault(root(identifier), []).append(group)
                break
    for identifier, identifiers in identifiers_by_root.items():
        related = [advisories[item] for item in sorted(identifiers) if item in advisories]
        if related:
            yield identifiers, related, metadata.get(identifier, [{}])


class OSVParser(BaseParser):
    def parse(self, raw_output):
        findings = []
        for source in raw_output["results"]:
            for package in source.get("packages", []):
                dependency = package["package"]
                advisories = {item["id"]: item for item in package.get("vulnerabilities", [])}
                for identifiers, related, groups in _advisory_groups(advisories, package.get("groups") or []):
                    ids = sorted(identifiers, key=lambda item: (not item.startswith("CVE-"),
                                                               not item.startswith("GHSA-"), item))
                    severity = min((_severity(advisory, group) for advisory in related for group in groups),
                                   key=SEVERITIES.index)
                    if any(identifier.startswith("MAL-") for identifier in identifiers):
                        severity = "critical"
                    name, version = dependency["name"], dependency["version"]
                    fixes = sorted({event["fixed"] for advisory in related for affected in advisory.get("affected", [])
                                    if affected.get("package", {}).get("name", name) == name
                                    and affected.get("package", {}).get("ecosystem", dependency.get("ecosystem"))
                                    == dependency.get("ecosystem")
                                    for version_range in affected.get("ranges", [])
                                    for event in version_range.get("events", []) if event.get("fixed")})
                    guidance = ("Review fixed releases listed by OSV: " + ", ".join(fixes[:8]) + "."
                                if fixes else "Check OSV for patched releases or replace the affected dependency.")
                    findings.append({
                        "scanner": "osv-scanner", "severity": severity, "category": "dependency",
                        "title": f"{name} {version} · {ids[0]}",
                        "description": f"OSV matched an advisory to a pinned package version in this dependency file. "
                                       f"Advisories: {', '.join(ids)}.",
                        "file_path": source["source"].get("path"), "line_number": None, "rule_id": ids[0],
                        "rule_ids": ids,
                        "remediation": guidance, "confidence": "high", "package": name, "version": version,
                        "fixed_versions": fixes[:8],
                    })
        return findings
