import re
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

import httpx
from services.scan_control import check_scan
from packaging.version import InvalidVersion, Version

from scanners.runtime import ScannerIssue

MAX_PACKAGES = 3000
DETAIL_LIMIT = 80
QUERY_BATCH = 200
OSV_API = "https://api.osv.dev/v1"
_PACKAGE = re.compile(r"[A-Za-z0-9@_./+:-]{1,240}")
_VERSION = re.compile(r"[A-Za-z0-9_.+!-]{1,160}")
_SEMVER = re.compile(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_REQUIREMENT = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*([A-Za-z0-9+.!\-]+)")


def _pairs(path):
    name = path.name.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return [("PyPI", *match.groups()) for row in path.read_text(encoding="utf-8").splitlines()
                if (match := _REQUIREMENT.match(row))]
    if name in {"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "cargo.lock"}:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
        ecosystem = "crates.io" if name == "cargo.lock" else "PyPI"
        entries = document.get("package", document.get("packages", []))
        dependencies = []
        for entry in entries:
            source = entry.get("source")
            if name == "uv.lock" and (not isinstance(source, dict) or "registry" not in source):
                if isinstance(source, dict) and not set(source) & {"editable", "virtual", "directory", "path"}:
                    dependencies.append((ecosystem, entry["name"], None))
                continue
            if name == "cargo.lock" and not (isinstance(source, str) and source.startswith("registry+")):
                if source:
                    dependencies.append((ecosystem, entry["name"], None))
                continue
            dependencies.append((ecosystem, entry["name"], str(entry["version"])))
        return dependencies
    if name in {"package-lock.json", "npm-shrinkwrap.json", "pipfile.lock", "composer.lock"}:
        import json
        document = json.loads(path.read_bytes())
        if name == "pipfile.lock":
            return [("PyPI", dependency, str(details.get("version", ""))[2:]
                     if str(details.get("version", "")).startswith("==") else None)
                    for group in ("default", "develop") for dependency, details in document.get(group, {}).items()]
        if name == "composer.lock":
            return [("Packagist", item["name"], item["version"])
                    for group in ("packages", "packages-dev") for item in document.get(group, [])]
        if "packages" in document:
            return [("npm", item.get("name") or location.rsplit("node_modules/", 1)[-1], item.get("version"))
                    for location, item in document["packages"].items()
                    if "node_modules/" in location and not item.get("link")]
        pairs = []
        pending = [document.get("dependencies", {})]
        while pending:
            for dependency, item in pending.pop().items():
                pairs.append(("npm", dependency, item.get("version")))
                pending.append(item.get("dependencies", {}))
        return pairs
    return []


def _exact_version(ecosystem, value):
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        return False
    if ecosystem == "PyPI":
        try:
            Version(value)
        except InvalidVersion:
            return False
    if ecosystem in {"npm", "crates.io"}:
        return _SEMVER.fullmatch(value) is not None
    return any(character.isdecimal() for character in value)


def _details(client, identifier):
    try:
        response = client.get(f"/vulns/{quote(identifier, safe='')}", timeout=4)
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError):
        return {"id": identifier}


def scan_osv_api(root, paths):
    deadline = time.monotonic() + 45
    sources = {}
    partial = set()
    for relative in paths:
        check_scan()
        try:
            pairs = _pairs(root / Path(relative))
            valid = {(ecosystem, name, version) for ecosystem, name, version in pairs
                     if isinstance(name, str) and _PACKAGE.fullmatch(name) and _exact_version(ecosystem, version)}
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            continue
        if valid:
            sources[relative] = valid
            if set(pairs) != valid:
                partial.add(relative)
    unique = sorted(set().union(*sources.values()))
    if not unique:
        raise ScannerIssue("unavailable", "The native OSV executable is unavailable, and the API fallback found no supported pinned versions.")
    if len(unique) > MAX_PACKAGES:
        raise ScannerIssue("failed", f"The OSV API fallback is limited to {MAX_PACKAGES} unique package versions.")
    matches = {}
    advisory_ids = set()
    overflow = False
    try:
        with httpx.Client(base_url=OSV_API, timeout=8, follow_redirects=False, trust_env=False) as client:
            for offset in range(0, len(unique), QUERY_BATCH):
                check_scan()
                if time.monotonic() >= deadline:
                    raise ScannerIssue("timeout", "The OSV advisory query reached its time budget.")
                subset = unique[offset:offset + QUERY_BATCH]
                queries = [{"package": {"ecosystem": ecosystem, "name": name}, "version": version}
                           for ecosystem, name, version in subset]
                response = client.post("/querybatch", json={"queries": queries})
                response.raise_for_status()
                results = response.json()["results"]
                if len(results) != len(subset):
                    raise ValueError("OSV response length mismatch")
                for key, result in zip(subset, results):
                    ids = {item["id"] for item in result.get("vulns", [])}
                    matches[key] = ids
                    advisory_ids.update(ids)
                    overflow |= bool(result.get("next_page_token"))
            remaining = max(0, deadline - time.monotonic())
            detail_count = min(DETAIL_LIMIT, int(remaining / 4) * 12)
            ids_to_enrich = sorted(advisory_ids)[:detail_count]
            with ThreadPoolExecutor(max_workers=12) as workers:
                enriched = dict(zip(ids_to_enrich, workers.map(lambda identifier: _details(client, identifier),
                                                               ids_to_enrich)))
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        raise ScannerIssue("failed", "The native OSV executable is unavailable and the OSV advisory API could not be queried.") from error
    report = {"results": [], "engine": "osv-api",
              "execution_note": "Native OSV-Scanner unavailable. OSV advisory API fallback completed."}
    for relative, packages in sources.items():
        entries = []
        for ecosystem, name, version in sorted(packages):
            advisories = [enriched.get(identifier, {"id": identifier}) for identifier in sorted(matches[(ecosystem, name, version)])]
            entries.append({"package": {"ecosystem": ecosystem, "name": name, "version": version},
                            "vulnerabilities": advisories})
        report["results"].append({"source": {"path": relative}, "packages": entries})
    missing = len(set(paths) - sources.keys())
    warning_parts = []
    if missing:
        warning_parts.append(f"The API fallback could not resolve packages in {missing} dependency file(s).")
    if partial:
        warning_parts.append(f"{len(partial)} dependency file(s) include packages without supported exact versions.")
    if overflow:
        warning_parts.append("The OSV response was paginated and some advisory matches were omitted.")
    if len(advisory_ids) > len(enriched) or any(len(item) == 1 for item in enriched.values()):
        warning_parts.append("Some advisory severity details were unavailable.")
    warning = "Native OSV-Scanner unavailable. " + " ".join(warning_parts) if warning_parts else ""
    return report, None, False, warning
