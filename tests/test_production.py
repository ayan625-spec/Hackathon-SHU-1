import contextlib
import gzip
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from backend.accounts import AccountSessions, SESSION_COOKIE


ORIGIN = "https://console.example.invalid"
OWNER = "maintainer"
TOKENS = {OWNER: "m" * 43, "reviewer": "r" * 43}


def production_api(origin=ORIGIN, **extra_config):
    config = {
        "DEVFLOW_MODE": "production", "ALLOWED_ORIGINS": origin,
        "DEVFLOW_ACCESS_KEYS": json.dumps({
            name: hashlib.sha256(token.encode()).hexdigest() for name, token in TOKENS.items()
        }),
        "APPWRITE_ENDPOINT": "https://database.example.invalid/v1", "APPWRITE_PROJECT_ID": "project",
        "APPWRITE_DATABASE_ID": "db", "APPWRITE_SCANS_TABLE_ID": "scans", "APPWRITE_REPORTS_BUCKET_ID": "reports",
        "APPWRITE_API_KEY": "mock-provider-key", "GEMINI_API_KEY": "", "GEMINI_MODEL": "", "DEVFLOW_SCAN_WORKERS": "1",
        **extra_config,
    }
    spec = importlib.util.spec_from_file_location("production_verification_api", Path("backend/main.py"))
    module = importlib.util.module_from_spec(spec)
    with patch.dict("os.environ", config):
        spec.loader.exec_module(module)
    return module


class AppwriteMock:
    def __init__(self):
        self.rows = {}
        self.files = {}
        self.downloads = 0
        self.drop_publication_response = False
        self.dropped_publications = 0

    def __call__(self, request):
        path = request.url.path
        if path.endswith("/rows"):
            if request.method == "POST":
                body = json.loads(request.content)
                scan_id = body["rowId"]
                self.rows[scan_id] = {"$id": scan_id, **body["data"]}
                return httpx.Response(201)
            conditions = [json.loads(query) for query in request.url.params.get_list("queries[]")]
            owner = next(query["values"][0] for query in conditions if query.get("attribute") == "owner")
            rows = [row for row in self.rows.values()
                    if row["owner"] == owner and row["status"] in {"complete", "incomplete"}]
            return httpx.Response(200, json={"rows": rows})
        if "/rows/" in path:
            scan_id = path.rsplit("/", 1)[-1]
            if scan_id not in self.rows:
                return httpx.Response(404)
            if request.method == "PATCH":
                data = json.loads(request.content)["data"]
                self.rows[scan_id].update(data)
                if self.drop_publication_response and data.get("status") in {"complete", "incomplete"}:
                    self.dropped_publications += 1
                    raise httpx.ReadTimeout("Simulated lost publication response.", request=request)
                return httpx.Response(200)
            return httpx.Response(200, json=self.rows[scan_id])
        if path.endswith("/files") and request.method == "POST":
            header, file = request.content.split(b'Content-Type: application/gzip\r\n\r\n', 1)
            scan_id = header.split(b'name="fileId"\r\n\r\n', 1)[1][:32].decode()
            self.files[scan_id] = file.rsplit(b"\r\n--", 1)[0]
            return httpx.Response(201)
        if path.endswith("/download"):
            self.downloads += 1
            return httpx.Response(200, content=self.files[path.split("/")[-2]])
        raise AssertionError(path)


class ProductionTests(unittest.TestCase):
    def setUp(self):
        self.api = production_api()
        self.appwrite = AppwriteMock()
        self.api.database.client.close()
        provider = httpx.Client(base_url="https://database.example.invalid/v1",
                                transport=httpx.MockTransport(self.appwrite))
        self.addCleanup(provider.close)
        self.api.database.client = provider
        self.owner = {"Authorization": "Bearer " + TOKENS[OWNER], "Origin": ORIGIN}
        self.other = {"Authorization": "Bearer " + TOKENS["reviewer"], "Origin": ORIGIN}

    def test_owner_scoped_job_and_report_survive_loss_of_in_memory_state(self):
        self.appwrite.drop_publication_response = True
        scan_request = {"repo_url": "https://github.com/example/fixture", "user_id": "reviewer",
                        "commit": "a" * 40}
        scanned = {"findings": [], "scanners": [], "has_source": False, "unsupported_languages": []}
        with tempfile.TemporaryDirectory() as root:
            @contextlib.contextmanager
            def snapshot(url, commit):
                self.assertEqual(url, scan_request["repo_url"])
                self.assertEqual(commit, scan_request["commit"])
                yield Path(root), "fixture", {"commit": commit, "omitted_files": 0, "tracked_entries": 0}

            with TestClient(self.api.app) as client, \
                 patch("services.scan_service.GitHubService.snapshot", snapshot), \
                 patch("services.scan_service.ScannerOrchestrator.run_all", return_value=scanned):
                queued = client.post("/api/scans", json=scan_request, headers=self.owner)
                self.assertEqual(queued.status_code, 202, queued.text)
                scan_id = queued.json()["id"]
                path = f"/api/scans/{scan_id}"
                self.api.scan_service.executor.shutdown(wait=True)
                self.assertEqual(self.appwrite.dropped_publications, 1)
                self.api.scan_service.jobs.clear()
                self.assertEqual(client.get(path + "/status", headers=self.owner).json()["state"], "finished")
                self.assertEqual(client.get(path + "/status", headers=self.other).status_code, 404)
                for suffix in ("", "/export/json", "/export/csv"):
                    self.assertEqual(client.get(path + suffix, headers=self.other).status_code, 404)
                denied = client.post("/api/remediate", headers=self.other, json={"scan_id":scan_id,"finding_id":"1"})
                self.assertEqual(denied.status_code, 404)
                self.assertEqual(self.appwrite.downloads, 0)
                self.assertEqual(client.get("/api/scans", headers=self.other).json(), [])
                self.assertEqual(client.get("/api/scans", headers=self.owner).json()[0]["id"], scan_id)
                report = client.get(path, headers=self.owner).json()
                self.assertEqual(report["user_id"], OWNER)
                self.assertEqual(report["repository"]["commit"], "a" * 40)
                self.assertEqual(report["persistence"]["appwrite"], "success")
                self.assertIsNone(report["grade"])
                self.assertEqual(client.get(path + "/export/json", headers=self.owner).json(), report)
                self.assertIn("attachment", client.get(path + "/export/csv", headers=self.owner).headers["content-disposition"])
                original = self.appwrite.files[scan_id]
                self.appwrite.files[scan_id] = gzip.compress(json.dumps({**report, "ai_summary": "Modified"}).encode())
                self.assertEqual(client.get(path, headers=self.owner).status_code, 503)
                self.appwrite.files[scan_id] = original
                del self.appwrite.rows[scan_id]["report_sha256"]
                self.assertEqual(client.get(path, headers=self.owner).json(), report)
                self.appwrite.files[scan_id] = gzip.compress(json.dumps({**report, "user_id": "reviewer"}).encode())
                self.assertEqual(client.get(path, headers=self.owner).status_code, 503)

    def test_closed_access_cors_body_limits_and_rate_limits(self):
        preflight = {"Origin": ORIGIN, "Access-Control-Request-Method": "POST",
                     "Access-Control-Request-Headers": "authorization,content-type"}
        with TestClient(self.api.app) as client:
            self.assertEqual(client.get("/health").status_code, 200)
            self.assertEqual(client.get("/docs").status_code, 404)
            denied = client.get("/api/settings", headers={"Origin": ORIGIN})
            self.assertEqual(denied.status_code, 401)
            self.assertEqual(denied.headers["access-control-allow-origin"], ORIGIN)
            self.assertEqual(client.options("/api/scans", headers=preflight).status_code, 200)
            preflight["Origin"] = "https://outside.example.invalid"
            self.assertEqual(client.options("/api/scans", headers=preflight).status_code, 400)
            self.assertEqual(client.post("/api/scans", headers=self.owner, content=b" " * 8193).status_code, 413)
            valid = {"repo_url": "https://github.com/example/fixture"}
            self.assertEqual(client.post("/api/scan", headers=self.owner, json=valid).status_code, 410)
            for _ in range(7):
                self.assertEqual(client.post("/api/scans", headers=self.owner, json={}).status_code, 422)
            limited = client.post("/api/scans", headers=self.owner, json=valid)
            self.assertEqual(limited.status_code, 429)
            self.assertIn("retry-after", limited.headers)
            self.assertEqual(client.post("/api/scans", headers=self.other, json={}).status_code, 422)

    def test_visitor_cookie_is_origin_bound_and_isolated_from_the_bearer_owner(self):
        api = production_api(DEVFLOW_VERCEL="1", DEVFLOW_ACCOUNT_ORIGIN=ORIGIN)
        api.database.client.close()
        row_id = "a" * 32
        self.appwrite.rows[row_id] = {"$id": row_id, "owner": OWNER, "status": "complete",
                                      "scanned_at": "2026-12-07T00:00:00.000+00:00"}
        api.database.client = self.api.database.client
        session = "a" * 48
        account = {"$id": "dv-" + "1" * 32, "email": "visitor@accounts.devflow-sentinel.invalid",
                   "registration": "2026-12-07T00:00:00.000+00:00"}
        credentials = {"username": "Visitor", "password": "long-demo-password"}

        async def provider(_provider, method, path, **kwargs):
            if (method, path) == ("POST", "/account/sessions/email"):
                return httpx.Response(201, headers={"Set-Cookie": f"a_session_project={session}"},
                                      request=httpx.Request(method, "https://database.example.invalid/v1" + path))
            self.assertEqual(kwargs["session"], session)
            if method == "DELETE":
                return httpx.Response(204)
            self.assertEqual((method, path), ("GET", "/account"))
            return httpx.Response(200, json=account)

        with TestClient(api.app, base_url=ORIGIN) as client, patch.object(AccountSessions, "request", provider):
            self.assertEqual(client.get("/api/auth/methods").json(), {"accounts": True})
            self.assertEqual(client.post("/api/auth/login", json=credentials).status_code, 403)
            response = client.post("/api/auth/login", json=credentials, headers={"Origin": ORIGIN})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {"signed_in": True})
            cookie = response.headers["set-cookie"].lower()
            for attribute in ("secure", "httponly", "samesite=lax", "path=/"):
                self.assertIn(attribute, cookie)
            self.assertEqual(client.cookies.get(SESSION_COOKIE), session)
            self.assertEqual(client.get("/api/scans").json(), [])
            self.assertEqual(client.get(f"/api/scans/{row_id}/status").status_code, 404)
            self.assertEqual(client.get("/api/scans", headers=self.owner).json()[0]["id"], row_id)
            self.assertEqual(client.get("/api/scans", headers={"Authorization": "Bearer invalid"}).status_code, 401)
            self.assertEqual(client.post("/api/scans", json={}).status_code, 403)
            response = client.post("/api/auth/logout", headers={"Origin": ORIGIN})
            self.assertEqual(response.status_code, 200)
            self.assertNotIn(SESSION_COOKIE, client.cookies)
            self.assertEqual(client.get("/api/scans").status_code, 401)

    def test_report_upload_uses_appwrite_chunk_offsets_and_file_id(self):
        from app_db.cloud import CHUNK_SIZE

        file_id = "a" * 32
        with patch.object(self.api.database, "_request", return_value=httpx.Response(201, json={"$id": file_id})) as send:
            self.api.database._upload(file_id, b"0" * (CHUNK_SIZE + 2))
        first, last = send.call_args_list
        self.assertEqual(first.kwargs["headers"], {"Content-Range": f"bytes 0-{CHUNK_SIZE - 1}/{CHUNK_SIZE + 2}"})
        self.assertEqual(last.kwargs["headers"], {"Content-Range": f"bytes {CHUNK_SIZE}-{CHUNK_SIZE + 1}/{CHUNK_SIZE + 2}",
                                                  "X-Appwrite-ID": file_id})
