import contextlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app_db.database import AppwriteDatabase, ScanDatabase
from backend import main as api
from parsers.bandit_parser import BanditParser
from parsers.gitleaks_parser import GitLeaksParser
from parsers.osv_parser import OSVParser
from scanners.osv_api import scan_osv_api
from scanners.runtime import ScannerIssue, read_report
from services.ai_insight_service import AIInsightService
from services.github_service import GitHubService, RepositoryError, validate_github_url
from services.health_score_engine import HealthScoreEngine
from services.scan_service import ScanService
from services.scanner_orchestrator import ScannerOrchestrator, _normalize, _pinned_requirements, deduplicate
from services.tool_diagnostics import ToolDiagnostics
from tests.fixtures import FAKE_PASSWORD, FAKE_TOKEN, write_fixture
from utils.process_runner import ProcessResult, python_tool, run_process
from utils.repo_utils import describe_repository, unlocked_ecosystems


class URLTests(unittest.TestCase):
    def test_accepted_url(self):
        self.assertEqual(validate_github_url(" https://GitHub.com/Octo-Cat/Repo.git/ "),
                         "https://github.com/octo-cat/repo")

    def test_rejects_unsafe_urls(self):
        invalid = ["http://github.com/a/b", "https://github.com:443/a/b", "https://github.com.evil/a/b",
                   "https://github.com@localhost/a/b", "https://name:password@github.com/a/b",
                   "https://github.com/a/..", "https://github.com/a/.git", "https://github.com/a/b?x=1",
                   "https://github.com/a/b#x", "https://github.com/a/b/tree/main",
                   "https://github.com/a/%2e%2e", "https://github.com/a/b\nx", "file:///C:/repo"]
        for url in invalid:
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_github_url(url)

    @patch("services.github_service.resolve_tool", return_value="git")
    @patch("services.github_service.run_process")
    def test_clone_uses_safe_options_and_surfaces_failure(self, runner, _):
        runner.return_value = ProcessResult(128, stderr=b"fatal: Could not resolve host")
        with self.assertRaises(RepositoryError) as error, GitHubService.snapshot("https://github.com/a/b"):
            self.fail("Unexpected checkout")
        self.assertEqual(error.exception.status, 502)
        command = runner.call_args.args[0]
        self.assertIn("http.followRedirects=false", command)
        self.assertIn("--bare", command)
        self.assertEqual(runner.call_args.kwargs["env"]["GIT_ALLOW_PROTOCOL"], "https")

    @patch("services.github_service.run_process")
    def test_extraction_omits_symlinks_and_scanner_index_and_materializes_regular_files(self, runner):
        oid = b"a" * 40
        runner.side_effect = [
            ProcessResult(0, b"100644 blob " + oid + b" 3\tfolder/note.txt\0"
                          b"120000 blob " + b"b" * 40 + b" 6\tlink\0"
                          b"100644 blob " + b"c" * 40 + b" 0\t.gitleaksignore\0"),
            ProcessResult(0, oid + b" blob 3\nhey\n"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            self.assertEqual(GitHubService._materialize("git", target, target, {}), (3, 2))
            self.assertEqual((target / "folder/note.txt").read_bytes(), b"hey")
            self.assertFalse((target / "link").exists())
            self.assertFalse((target / ".gitleaksignore").exists())

    @patch("services.github_service.run_process")
    def test_git_lfs_pointer_counts_as_unavailable_source(self, runner):
        oid = b"a" * 40
        data = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"b" * 64 + b"\nsize 4000\n"
        runner.side_effect = [
            ProcessResult(0,b"100644 blob " + oid + b" " + str(len(data)).encode() + b"\tfixture.py\0"),
            ProcessResult(0,oid + b" blob " + str(len(data)).encode() + b"\n" + data + b"\n"),
        ]
        with tempfile.TemporaryDirectory() as location:
            target = Path(location)
            self.assertEqual(GitHubService._materialize("git",target,target,{}),(1,1))
            self.assertFalse((target / "fixture.py").exists())


class ProcessTests(unittest.TestCase):
    @patch("backend.main.run_process", return_value=ProcessResult(0, b"semgrep-core version: 1.188.0\n"))
    @patch("backend.main.semgrep_version_command", return_value=["semgrep-core", "-version"])
    def test_semgrep_diagnostics_report_native_core_version(self, version_command, runner):
        from backend.main import _probe

        self.assertEqual(_probe("semgrep")["status"], "success")
        self.assertEqual(runner.call_args.args[0], version_command.return_value)
        self.assertEqual(runner.call_args.kwargs["env"]["SEMGREP_ENABLE_VERSION_CHECK"], "0")

    def test_timeout_kills_real_process(self):
        result = run_process([python_tool("unused")[0], "-I", "-c", "import time; time.sleep(25)"], .3)
        self.assertEqual(result.problem, "timeout")
        self.assertIsNotNone(result.exit_code)

    def test_timeout_cleans_up_child_process(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release = root / "release"
            marker = root / "orphan"
            child = (
                "import sys, time\nfrom pathlib import Path\n"
                f"release = Path({str(release)!r})\n"
                "print('child started', file=sys.stderr, flush=True)\n"
                "deadline = time.monotonic() + 15\n"
                "while time.monotonic() < deadline:\n"
                "    if release.exists():\n"
                f"        Path({str(marker)!r}).touch()\n"
                "        break\n"
                "    time.sleep(.05)\n"
            )
            parent = ("import subprocess, sys, time; "
                      f"subprocess.Popen([sys.executable, '-I', '-c', {child!r}]); time.sleep(20)")
            result = run_process([sys.executable, "-I", "-c", parent], 5)
            self.assertEqual(result.problem, "timeout")
            self.assertIn(b"child started", result.stderr)
            release.touch()
            time.sleep(2.1)
            self.assertFalse(marker.exists())

    @patch("scanners.runtime.run_process")
    def test_missing_and_failed_launches(self, runner):
        for reply, state in [(ProcessResult(problem="unavailable"), "unavailable"),
                             (ProcessResult(2, b"{}"), "failed"),
                             (ProcessResult(0, b""), "failed"),
                             (ProcessResult(0, b"broken"), "failed"),
                             (ProcessResult(-1, problem="timeout"), "timeout")]:
            runner.return_value = reply
            with self.subTest(reply=reply), self.assertRaises(ScannerIssue) as caught:
                read_report(["scanner"], 1, cwd=Path.cwd())
            self.assertEqual(caught.exception.status, state)
        runner.return_value = ProcessResult(23, b"[{}]", b"warning")
        self.assertEqual(read_report(["scanner"], 1, cwd=Path.cwd(), accepted=(0,23)), ([{}],23,True))

    def test_tool_check_returns_partial_results_then_reuses_completed_probe(self):
        released = threading.Event()
        calls = []

        def probe(scanner):
            calls.append(scanner)
            if scanner == "slow":
                released.wait(2)
            return {"scanner":scanner,"status":"success","message":"Version command completed."}

        diagnostics = ToolDiagnostics(("fast","slow"),probe,wait_seconds=.2)
        try:
            first = diagnostics.read()
            self.assertEqual([item["status"] for item in first],["success","timeout"])
            released.set()
            second = diagnostics.read()
            self.assertEqual([item["status"] for item in second],["success","success"])
            self.assertCountEqual(calls,["fast","slow"])
        finally:
            released.set()
            diagnostics.executor.shutdown(wait=True)


class ScoringTests(unittest.TestCase):
    def test_scoring_weights_static_confidence_without_discounting_dependency_advisories(self):
        findings = [{"category": "security", "severity": "high", "confidence": "low"},
                    {"category": "security", "severity": "high", "confidence": "medium"},
                    {"category": "dependency", "severity": "high", "confidence": "low"}]
        scanners = [{"required": True, "status": "success"}]
        result = HealthScoreEngine.calculate_score(findings, scanners, has_source=True)
        self.assertEqual(result["score"], 88)
        self.assertEqual(result["grade"], "B")

    def test_partial_scans_cannot_get_a_grade(self):
        for status in ["unavailable", "failed", "skipped", "timeout"]:
            with self.subTest(status=status):
                health = HealthScoreEngine.calculate_score(
                    [], [{"required":True,"status":"success"},{"required":True,"status":status}], has_source=True)
                self.assertEqual(health["coverage"]["percent"], 50)
                self.assertIsNone(health["score"])
                self.assertIsNone(health["grade"])

    def test_clean_complete_coverage_and_secret_single_penalty(self):
        scanners = [{"status":"success","required":True},{"status":"skipped","required":False}]
        clean = HealthScoreEngine.calculate_score([], scanners, has_source=True)
        self.assertEqual((clean["score"], clean["grade"]), (100, "A"))
        findings = [{"severity":"critical","category":"secrets"}, {"severity":"high","category":"complexity"}]
        health = HealthScoreEngine.calculate_score(findings, scanners, has_source=True)
        self.assertEqual((health["score"],health["counts"]["critical"]), (80,1))
        self.assertIsNone(HealthScoreEngine.calculate_score([], scanners, has_source=False)["grade"])
        self.assertIsNone(HealthScoreEngine.calculate_score([], scanners, has_source=True, omitted_files=1)["grade"])
        self.assertIsNone(HealthScoreEngine.calculate_score([], scanners, has_source=True,
                                                           unsupported_languages=["Rust"])["grade"])

    def test_unrated_dependency_advisory_cannot_yield_a_clean_grade(self):
        health = HealthScoreEngine.calculate_score(
            [{"category":"dependency","severity":"informational"}],
            [{"required":True,"status":"success"}], has_source=True,
        )
        self.assertEqual(health["coverage"]["percent"],100)
        self.assertIn("lack a risk rating",health["scoring_reasons"][0])
        self.assertIsNone(health["grade"])

    def test_lockfiles_cannot_cover_unrelated_ecosystems(self):
        roots = ["requirements.txt","pyproject.toml","package.json","component/package.json","component/npm-shrinkwrap.json"]
        self.assertEqual(unlocked_ecosystems(roots,["requirements.txt","component/npm-shrinkwrap.json"]),
                         {(Path("."),"npm")})

    def test_hashed_requirements_preserve_pins_and_flag_unresolved_inputs(self):
        rows = ["valid-name[extra]==1.2.3 ; python_version > '3.9' \\", "  --hash=sha256:abcdef",
                "-r external.txt", "unresolved==1.*"]
        self.assertEqual(_pinned_requirements(rows),(["valid-name==1.2.3"],True))


class ParserTests(unittest.TestCase):
    def test_cvss_base_rounding_with_changed_scope(self):
        from parsers.osv_parser import _vector_score

        metrics = "AV:N/AC:H/PR:H/UI:N/S:C/C:L/I:L/A:H"
        for version in ("3.0", "3.1"):
            self.assertEqual(_vector_score(f"CVSS:{version}/{metrics}"), 7.2)
        self.assertEqual(_vector_score(f"CVSS:3.1/{metrics.replace('S:C', 'S:Z')}"), 0)

    def test_no_secret_or_source_payload_survives_parsing(self):
        bandit = BanditParser().parse({"results":[{"test_id":"B105","filename":"file.py",
                                                 "issue_text":FAKE_PASSWORD,"issue_severity":"LOW"}]})
        gitleaks = GitLeaksParser().parse([{"RuleID":"github-pat","File":"config.txt","StartLine":3,
                                          "Secret":FAKE_TOKEN,"Match":FAKE_TOKEN}])
        self.assertNotIn(FAKE_PASSWORD, json.dumps(bandit))
        self.assertNotIn(FAKE_TOKEN, json.dumps(gitleaks))
        self.assertEqual(gitleaks[0]["line_number"], 3)

    def test_paths_deduplicate_cross_scanner_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = {"file_path":str(root/"web.py"),"line_number":4,"category":"security",
                    "severity":"high","confidence":"medium","cwe":"CWE-89"}
            findings = _normalize([{**data,"scanner":"semgrep","rule_id":"s"},
                                   {**data,"scanner":"bandit","rule_id":"b","confidence":"high"}], root, {"web.py"})
        result = deduplicate(findings)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["file_path"], "web.py")
        self.assertEqual(result[0]["sources"], ["bandit","semgrep"])
        self.assertEqual(result[0]["confidence"], "high")

    def test_distinct_same_line_finding_locations_have_distinct_fingerprints(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shared = {"file_path": "web.py", "line_number": 4, "end_line_number": 4, "category": "security",
                      "severity": "high", "confidence": "medium", "cwe": "CWE-89"}
            rows = [
                {**shared, "scanner": "semgrep", "rule_id": "s", "column_number": 5, "end_column_number": 20},
                {**shared, "scanner": "semgrep", "rule_id": "s", "column_number": 30, "end_column_number": 45},
                {**shared, "scanner": "bandit", "rule_id": "b", "column_number": 7, "end_column_number": 14},
            ]
            def normalized():
                return deduplicate(_normalize([row.copy() for row in rows], root, {"web.py"}))

            result = normalized()
            self.assertEqual(len(result), 2)
            self.assertEqual(result[0]["sources"], ["bandit", "semgrep"])
            self.assertEqual(result[1]["sources"], ["semgrep"])
            fingerprints = [item["fingerprint"] for item in result]
            self.assertEqual(len(set(fingerprints)), 2)
            self.assertEqual(fingerprints, [item["fingerprint"] for item in normalized()])

    def test_api_fallback_queries_an_exact_pinned_version(self):
        calls = []
        def handler(request):
            calls.append(request)
            if request.method == "POST":
                return httpx.Response(200, json={"results":[{"vulns":[{"id":"OSV-TEST"}]}]})
            return httpx.Response(200, json={"id":"OSV-TEST","database_specific":{"severity":"HIGH"}})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/"requirements.txt").write_text("example-package==1.0\n", encoding="utf-8")
            client = httpx.Client(base_url="https://api.osv.dev/v1", transport=httpx.MockTransport(handler))
            with patch("scanners.osv_api.httpx.Client", return_value=client):
                report, code, _, warning = scan_osv_api(root,["requirements.txt"])
        self.assertIsNone(code)
        self.assertEqual(warning,"")
        self.assertEqual(json.loads(calls[0].content)["queries"][0]["version"],"1.0")
        self.assertEqual(OSVParser().parse(report)[0]["severity"],"high")

    def test_osv_deduplicates_advisories_with_shared_aliases(self):
        report = {"results":[{"source":{"path":"requirements.txt"},"packages":[{
            "package":{"name":"example-package","version":"1.0"},"vulnerabilities":[
                {"id":"OSV-TEST","aliases":["CVE-2000-0001"]},
                {"id":"GHSA-TEST","aliases":["CVE-2000-0001"],"database_specific":{"severity":"HIGH"}},
            ],
        }]}]}
        findings = OSVParser().parse(report)
        self.assertEqual(len(findings),1)
        self.assertEqual(findings[0]["rule_ids"],["CVE-2000-0001","GHSA-TEST","OSV-TEST"])
        self.assertEqual(findings[0]["severity"],"high")

    def test_osv_fallback_marks_partial_manifests_and_queries_only_pinned_versions(self):
        calls = []

        def handler(request):
            calls.append(json.loads(request.content))
            return httpx.Response(200,json={"results":[{}]})

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = root / "package-lock.json"
            lock.write_text(json.dumps({"packages":{"node_modules/example":{"version":"1.2.3"},
                                                    "node_modules/other":{"version":"file:bundle"}}}),
                            encoding="utf-8")
            client = httpx.Client(base_url="https://api.osv.dev/v1",transport=httpx.MockTransport(handler))
            with patch("scanners.osv_api.httpx.Client",return_value=client):
                result, _, _, warning = scan_osv_api(root,["package-lock.json"])
        self.assertEqual(result["engine"],"osv-api")
        self.assertEqual(calls[0]["queries"],[{"package":{"ecosystem":"npm","name":"example"},"version":"1.2.3"}])
        self.assertIn("without supported exact versions",warning)


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.fixture = cls.root / "fixture"
        write_fixture(cls.fixture)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_real_bandit_and_radon_detection(self):
        with patch("scanners.osv_scanner.scan_osv_api", side_effect=ScannerIssue("unavailable", "Offline test.")), \
             patch("scanners.osv_scanner.resolve_tool", return_value=None):
            report = ScannerOrchestrator(self.fixture).run_all(describe_repository(self.fixture))
        statuses = {status["scanner"]:status["status"] for status in report["scanners"]}
        self.assertEqual(statuses["bandit"],"success")
        self.assertEqual(statuses["radon"],"success")
        self.assertTrue(any("B608" in finding["rule_ids"] and "bandit" in finding["sources"]
                            for finding in report["findings"]))
        self.assertTrue(any("radon-cc" in finding["rule_ids"] and "radon" in finding["sources"]
                            for finding in report["findings"]))
        self.assertNotIn(FAKE_PASSWORD,json.dumps(report))

    def test_optional_appwrite_surfaces_permission_failure(self):
        with patch.dict(os.environ,{"APPWRITE_ENDPOINT":"https://example.invalid/v1","APPWRITE_DATABASE_ID":"test",
                                    "APPWRITE_PROJECT_ID":"test","APPWRITE_API_KEY":"fixture-placeholder",
                                    "APPWRITE_SCANS_COLLECTION_ID":"scans"}):
            mirror = AppwriteDatabase()
        self.assertTrue(mirror.configured)
        report = {"id":"test","user_id":"test","repo_url":"https://github.com/test/test","repo_name":"test",
                  "scanned_at":"2026-12-05T12:00:00Z","health_score":None,"grade":None,"findings":[],
                  "ai_summary":"Local guidance","duration":1,"counts":dict.fromkeys(["critical","high","medium","low"],0)}
        with patch("app_db.database.httpx.post",return_value=httpx.Response(403)) as request:
            status, detail = mirror.save_scan(report)
        self.assertEqual(status,"failed")
        self.assertIn("403",detail)
        self.assertNotIn("fixture-placeholder",detail)
        self.assertFalse(request.call_args.kwargs["follow_redirects"])

    def test_gemini_failure_retains_local_guidance(self):
        with patch.dict(os.environ,{"GEMINI_API_KEY":"fixture-placeholder","GEMINI_MODEL":"test-model"}):
            ai = AIInsightService()
        with patch("services.ai_insight_service.genai.Client",side_effect=RuntimeError("fixture-placeholder")):
            guidance, status, message = ai.generate_remediation(
                {"category":"security","severity":"high","remediation":"Use bound SQL parameters."})
        self.assertEqual(guidance,"Use bound SQL parameters.")
        self.assertEqual(status,"failed")
        self.assertNotIn("fixture-placeholder",message)

    def test_gemini_html_error_reports_transport_without_returning_body(self):
        from google.genai.errors import ClientError

        fake_body = "PRIVATE_FIXTURE_VALUE"
        response = httpx.Response(400, headers={"Content-Type": "text/html; charset=UTF-8"}, text=fake_body)
        with patch.dict(os.environ, {"GEMINI_API_KEY": "fixture-placeholder", "GEMINI_MODEL": "test-model"}):
            ai = AIInsightService()
        with patch("services.ai_insight_service.genai.Client", side_effect=ClientError(400, {}, response)):
            guidance, status, message = ai.generate_remediation(
                {"category": "security", "severity": "low", "remediation": "Apply the reviewed fix."})
        self.assertEqual((guidance, status), ("Apply the reviewed fix.", "failed"))
        self.assertIn("HTTP 400 with an HTML response", message)
        self.assertNotIn(fake_body, message)

    def test_gemini_receives_only_normalized_context(self):
        from google.genai.types import Candidate, Content, GenerateContentResponse, Part

        with patch.dict(os.environ, {"GEMINI_API_KEY": "fixture-placeholder", "GEMINI_MODEL": "test-model"}):
            ai = AIInsightService()
        with patch("services.ai_insight_service.genai.Client") as client:
            generate = client.return_value.__enter__.return_value.models.generate_content
            generate.return_value = GenerateContentResponse(candidates=[
                Candidate(finish_reason="STOP", content=Content(parts=[Part(text="Review the rule and add a test.")]))
            ])
            _, status, _ = ai.generate_remediation({"category": "security", "severity": "high",
                                                     "remediation": FAKE_PASSWORD, "file_path": FAKE_TOKEN})
        self.assertEqual(status, "success")
        self.assertNotIn(FAKE_PASSWORD, generate.call_args.kwargs["contents"])
        self.assertNotIn(FAKE_TOKEN, generate.call_args.kwargs["contents"])
        self.assertEqual(ai.status()["status"], "success")

    def test_api_job_history_report_remediation_exports_and_static_assets(self):
        @contextlib.contextmanager
        def snapshot(_):
            yield self.fixture, "fixture", {"commit":"0"*40,"tracked_entries":6,"omitted_files":0}

        database = ScanDatabase(self.root / "test-history.sqlite3")
        with patch.dict(os.environ,{"GEMINI_API_KEY":"","GEMINI_MODEL":"","APPWRITE_API_KEY":""}):
            ai, mirror = AIInsightService(), AppwriteDatabase()
        service = ScanService(database,mirror,ai)
        try:
            with patch.multiple(api,database=database,scan_service=service,ai=ai,appwrite=mirror), \
                 patch("services.scan_service.GitHubService.snapshot",snapshot), \
                 patch("scanners.osv_scanner.scan_osv_api",side_effect=ScannerIssue("unavailable","Offline test.")), \
                 patch("scanners.osv_scanner.resolve_tool",return_value=None), TestClient(api.app) as client:
                self.assertEqual(client.get("/health").status_code,200)
                self.assertIn("Content-Security-Policy",client.get("/").headers)
                self.assertIn("Security Overview",client.get("/").text)
                self.assertIn("findingTable",client.get("/assets/console.js").text)
                self.assertEqual(client.get("/assets/app.py").status_code,404)
                invalid = client.post("/api/scans",json={"repo_url":"https://secret:example@github.com/test/test"})
                self.assertEqual(invalid.status_code,422)
                self.assertNotIn("secret:example",invalid.text)

                queued = client.post("/api/scans",json={"repo_url":"https://github.com/example/fixture"})
                self.assertEqual(queued.status_code,202)
                scan_id = queued.json()["id"]
                service.executor.shutdown(wait=True)
                self.assertEqual(client.get(f"/api/scans/{scan_id}/status").json()["state"],"finished")
                report = client.get(f"/api/scans/{scan_id}").json()
                self.assertEqual(report["status"],"incomplete")
                self.assertIsNone(report["grade"])
                self.assertTrue(report["findings"])
                self.assertEqual(report["ai_status"],"disabled")
                self.assertEqual(report["persistence"]["local"],"saved")
                self.assertEqual(client.get("/api/scans").json()[0]["id"],scan_id)
                self.assertEqual(client.get(f"/api/scans/{scan_id}/export/json").json()["id"],scan_id)
                self.assertIn("attachment",client.get(f"/api/scans/{scan_id}/export/csv").headers["Content-Disposition"])
                guidance = client.post("/api/remediate",json={"scan_id":scan_id,"finding_id":report["findings"][0]["id"]})
                self.assertEqual(guidance.json()["status"],"disabled")
                self.assertNotIn(FAKE_TOKEN,json.dumps(report))
                self.assertEqual(api._csv_cell(" =1+1"),"' =1+1")
        finally:
            service.executor.shutdown(wait=True)
