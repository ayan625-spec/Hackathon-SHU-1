import json
import os
import re
from html.parser import HTMLParser
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from scanners.runtime import ScannerIssue, read_report
from services.scan_control import check_scan
from utils.process_runner import PROJECT_ROOT, resolve_tool
from utils.repo_utils import detect_language

WEB_LANGUAGES = {"JavaScript", "TypeScript", "HTML", "YAML", "CSS"}
_CSS_TOKEN = re.compile(r"""/\*[\s\S]*?(?:\*/|$)|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|@import(?![\w-])""", re.I)
_CSS_INSECURE = re.compile(r"""\s*(?:url\(\s*)?["']?http://""", re.I)
_JS_TYPES = {"", "module", "text/javascript", "application/javascript", "text/ecmascript",
             "application/ecmascript"}
_RULES = {
    "react-dynamic-html": ("medium", "CWE-79", "A React element receives dynamically constructed HTML.",
                           "Render untrusted content as text, or sanitize it before setting dangerouslySetInnerHTML."),
    "css-insecure-import": ("medium", "CWE-319", "A stylesheet imports a resource over plain HTTP.",
                            "Use HTTPS for external resources or serve the stylesheet locally."),
    "web-dom-html-sink": ("medium", "CWE-79", "A dynamic value is written to an HTML rendering sink.",
                          "Prefer textContent. Sanitize intentionally rendered HTML before inserting it."),
    "web-dynamic-sql": ("high", "CWE-89", "A database statement includes a dynamically constructed SQL string.",
                        "Bind query parameters using the database driver."),
    "node-shell-command": ("medium", "CWE-78", "A Node child-process function can invoke a shell.",
                           "Pass arguments separately and leave shell processing disabled."),
    "html-insecure-script": ("medium", "CWE-319", "A script is loaded over plain HTTP.",
                             "Load scripts over HTTPS. Use subresource integrity for fixed external assets where appropriate."),
    "config-privileged-container": ("medium", "CWE-250", "Configuration explicitly grants elevated workload privileges.",
                                    "Remove privileged mode and grant only the workload's required capabilities."),
    "config-workflow-write-all": ("medium", "CWE-250", "A GitHub workflow grants write access to all available token scopes.",
                                  "Give the workflow token only the specific permissions needed for each job."),
}
_MAX_FINDINGS = 4000


class HTMLFindings(HTMLParser):
    def __init__(self, relative):
        super().__init__(convert_charrefs=False)
        self.relative = relative
        self.findings = []
        self.documents = []
        self.script = False

    def handle_starttag(self, tag, attrs):
        if tag != "script":
            return
        fields = dict(attrs)
        source = (fields.get("src") or "").strip()
        if source.lower().startswith("http://"):
            line, column = self.getpos()
            self.findings.append({"path": self.relative, "line": line, "column": column + 1,
                                  "rule": "html-insecure-script"})
        self.script = "src" not in fields and (fields.get("type") or "").strip().lower() in _JS_TYPES

    def handle_data(self, data):
        if self.script and data.strip():
            line, column = self.getpos()
            self.documents.append({"path": self.relative, "text": data, "line": line, "column": column,
                                   "inline": True})

    def handle_endtag(self, tag):
        if tag == "script":
            self.script = False


def _yaml_findings(relative, text):
    workflow = relative.lower().startswith(".github/workflows/")
    findings = []
    visited = set()
    for document in yaml.compose_all(text, Loader=yaml.SafeLoader):
        pending = [document]
        while pending:
            node = pending.pop()
            if node in visited:
                continue
            visited.add(node)
            if isinstance(node, SequenceNode):
                pending.extend(node.value)
            if not isinstance(node, MappingNode):
                continue
            for key, value in node.value:
                pending.append(value)
                if not isinstance(key, ScalarNode) or not isinstance(value, ScalarNode):
                    continue
                rule = None
                if key.value in {"privileged", "allowPrivilegeEscalation"} and value.tag.endswith(":bool") \
                        and value.value.lower() == "true":
                    rule = "config-privileged-container"
                if workflow and key.value == "permissions" and value.value == "write-all":
                    rule = "config-workflow-write-all"
                if rule:
                    findings.append({"path": relative, "line": key.start_mark.line + 1,
                                     "column": key.start_mark.column + 1, "rule": rule})
    return findings


def _css_findings(relative, text):
    findings = []
    previous = line = line_start = 0
    for token in _CSS_TOKEN.finditer(text):
        if token.group().lower() != "@import":
            continue
        start = token.start()
        line += text.count("\n", previous, start)
        newline = text.rfind("\n", previous, start)
        if newline >= 0:
            line_start = newline + 1
        if _CSS_INSECURE.match(text, token.end()):
            findings.append({"path": relative, "line": line + 1, "column": start - line_start + 1,
                             "rule": "css-insecure-import"})
            if len(findings) > _MAX_FINDINGS:
                break
        previous = start
    return findings


def web_ast_tool():
    node = resolve_tool("node")
    override = os.getenv("DEVFLOW_TYPESCRIPT_PATH")
    module = (Path(override) if override else
              PROJECT_ROOT / ".devflow-tools" / "node_modules" / "typescript" / "lib" / "typescript.js")
    if not node or not module.is_absolute() or not module.is_file():
        raise ScannerIssue("unavailable", "JavaScript and TypeScript analysis requires Node.js and the pinned TypeScript parser.")
    return [node, "--max-old-space-size=256", str(PROJECT_ROOT / "scanners" / "web_ast.cjs"), str(module)]


class WebStaticScanner:
    finding_exit_codes = set()

    def scan(self, root, paths):
        findings = []
        documents = []
        unreadable = set()
        for relative in paths:
            check_scan()
            try:
                text = (root / relative).read_text(encoding="utf-8-sig", newline="")
                language = detect_language(relative)
                if language == "YAML":
                    findings.extend(_yaml_findings(relative, text))
                elif language == "CSS":
                    findings.extend(_css_findings(relative, text))
                elif language == "HTML":
                    parser = HTMLFindings(relative)
                    parser.feed(text)
                    parser.close()
                    findings.extend(parser.findings)
                    documents.extend(parser.documents)
                else:
                    documents.append({"path": relative, "text": text, "line": 1, "column": 0, "inline": False})
            except (OSError, UnicodeError, ValueError, yaml.YAMLError, RecursionError):
                unreadable.add(relative)
        code = None
        stderr = False
        warning = []
        if documents:
            try:
                payload, code, stderr = read_report(
                    web_ast_tool(), 45, cwd=PROJECT_ROOT, input_data=json.dumps(documents, ensure_ascii=False).encode(),
                )
                if not isinstance(payload["findings"], list) or not isinstance(payload["errors"], list):
                    raise ValueError("Unexpected Web Static report")
                findings.extend(payload["findings"])
                unreadable.update(payload["errors"])
            except ScannerIssue as error:
                if all(detect_language(path) in {"JavaScript", "TypeScript"} for path in paths):
                    raise
                warning.append(str(error))
                code, stderr = error.exit_code, error.stderr_present
        if unreadable:
            warning.append(f"Web Static could not parse {len(unreadable)} input file(s).")
        if len(findings) > _MAX_FINDINGS:
            warning.append(f"The Web Static report was limited to {_MAX_FINDINGS} findings.")
        return {"findings": findings[:_MAX_FINDINGS]}, code, stderr, " ".join(warning)


class WebStaticParser:
    def parse(self, report):
        findings = []
        for issue in report["findings"]:
            rule = issue["rule"]
            severity, cwe, explanation, remediation = _RULES[rule]
            findings.append({
                "scanner": "web-static", "severity": severity, "category": "security", "title": explanation,
                "description": explanation, "file_path": issue["path"], "line_number": issue["line"],
                "column_number": issue["column"], "rule_id": rule, "remediation": remediation,
                "confidence": "high" if rule in {"html-insecure-script", "config-workflow-write-all"} else "medium",
                "cwe": cwe,
            })
        return findings
