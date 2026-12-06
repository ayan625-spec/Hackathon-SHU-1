import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

import httpx
import yaml

from app_db.cloud import CloudStorageError
from app_db.database import ScanDatabase
from app_db.provision import AppwriteProvisioner
from app_db.verify_staging import StagingVerificationError, _cleanup, staging_settings
from backend.models.scan_models import ScanRequest
from services.github_service import RepositoryError
from services.scan_control import active_scan, check_scan
from services.scan_service import ScanService
from tests.test_production import production_api
from utils.process_runner import PROJECT_ROOT


class ReleaseTests(unittest.TestCase):
    def test_semgrep_filename_rules_use_simple_globs(self):
        # Keep the trusted rules clear of the affected wildcard forms in CVE-2026-132276.
        rules = yaml.safe_load((PROJECT_ROOT / "scanners" / "semgrep-rules.yml").read_text(encoding="utf-8"))
        patterns = [pattern for rule in rules["rules"] for entries in rule.get("paths", {}).values()
                    for pattern in entries]
        self.assertTrue(patterns)
        for pattern in patterns:
            self.assertRegex(pattern, r"^[A-Za-z0-9._*-]+$")
            self.assertLessEqual(pattern.count("*"), 1, pattern)

    def test_staging_configuration_does_not_read_appwrite_secrets_from_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.staging"
            path.write_text("APPWRITE_PROJECT_ID=staging\n", encoding="utf-8")
            with patch.dict(os.environ, {"APPWRITE_API_KEY": "inherited-key"}):
                with self.assertRaisesRegex(StagingVerificationError, "APPWRITE_API_KEY"):
                    staging_settings(path)

    def test_staging_cleanup_requires_matching_record_ownership(self):
        database = Mock(rows="/rows", files="/files")
        scan_id = "a" * 32
        database._json.return_value = {"$id": scan_id, "owner": "another-user"}
        with self.assertRaisesRegex(StagingVerificationError, "ownership"):
            _cleanup(database, scan_id, "verifier")
        database._request.assert_called_once_with("GET", f"/rows/{scan_id}", missing=True)

    def test_queue_limit_and_cancellation_release_slots(self):
        service = ScanService(None, None, None, workers=1, queue_size=1)
        entered, release = Event(), Event()
        request = ScanRequest(repo_url="https://github.com/example/fixture")

        def snapshot(_):
            entered.set()
            if not release.wait(10):
                raise AssertionError("Test did not release the scan.")
            check_scan()
            raise AssertionError("Cancelled scan proceeded.")

        try:
            with patch("services.scan_service.GitHubService.snapshot", snapshot):
                running, active = service.start(request)
                self.assertTrue(entered.wait(5))
                queued, pending = service.start(request)
                with self.assertRaisesRegex(RepositoryError, "queue is full"):
                    service.start(request)
                with self.assertRaisesRegex(RepositoryError, "could not be found"):
                    service.cancel(running["id"], "different-owner")
                service.cancel(queued["id"])
                self.assertTrue(pending.cancelled())
                self.assertEqual(service.status(queued["id"])["state"], "failed")
                service.cancel(running["id"])
                release.set()
                with self.assertRaisesRegex(RepositoryError, "cancelled"):
                    active.result(timeout=5)
                self.assertEqual(service.status(running["id"])["error_status"], 409)
        finally:
            release.set()
            service.executor.shutdown(wait=True, cancel_futures=True)

    def test_sqlite_reopens_and_replaces_same_report_id(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scan.db"
            database = ScanDatabase(path)
            row = {"id": "a" * 32, "scanned_at": "2026-12-06T00:00:00Z", "findings": []}
            database.save(row)
            changed = {**row, "findings": [{"id": "1"}]}
            database.save(changed)
            self.assertEqual(ScanDatabase(path).get(row["id"]), changed)
            self.assertEqual(len(ScanDatabase(path).history()), 1)
            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(connection.execute("PRAGMA quick_check").fetchone(), ("ok",))

    def test_shutdown_cancels_inflight_and_queued_jobs(self):
        service = ScanService(None, None, None, workers=1, queue_size=1)
        entered = Event()
        request = ScanRequest(repo_url="https://github.com/example/fixture")

        def snapshot(_):
            entered.set()
            self.assertTrue(active_scan.get().cancelled.wait(5))
            check_scan()
            self.fail("Shutdown should interrupt the scan.")

        with patch("services.scan_service.GitHubService.snapshot", side_effect=snapshot) as fetch:
            _, running = service.start(request)
            self.assertTrue(entered.wait(5))
            _, queued = service.start(request)
            service.close()
            for future in (running, queued):
                with self.assertRaisesRegex(RepositoryError, "cancelled"):
                    future.result(timeout=5)
            self.assertEqual(fetch.call_count, 1)
            with self.assertRaisesRegex(RepositoryError, "shutting down"):
                service.start(request)

    def test_sqlite_migrates_existing_rows_and_handles_parallel_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"
            existing = {"id": "legacy", "scanned_at": "2026-12-05T00:00:00Z", "findings": []}
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute("CREATE TABLE scans (id TEXT PRIMARY KEY, scanned_at TEXT NOT NULL, payload TEXT NOT NULL)")
                connection.execute("INSERT INTO scans VALUES (?, ?, ?)",
                                   (existing["id"], existing["scanned_at"], json.dumps(existing)))

            database = ScanDatabase(path)
            with ThreadPoolExecutor(max_workers=4) as workers:
                list(workers.map(lambda index: database.save({**existing, "id": str(index)}), range(20)))
            self.assertEqual(database.get("legacy"), existing)
            self.assertEqual(len(database.history()), 21)
            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (1,))
                self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone(), ("wal",))

    def test_schema_provisioning_is_private_idempotent_and_detects_drift(self):
        api = production_api()
        db = api.database
        db.client.close()
        state = {}
        writes = []

        def appwrite(request):
            path = request.url.path.removeprefix("/v1")
            if request.method == "GET":
                return httpx.Response(200, json=state[path]) if path in state else httpx.Response(404)
            self.assertEqual(request.method, "POST")
            data = json.loads(request.content)
            if "/columns/" in path:
                parent, kind = path.rsplit("/", 1)
                path = f"{parent}/{data['key']}"
                data.update(type=kind, array=False, status="available")
            elif path.endswith("/indexes"):
                path += "/" + data["key"]
                data["status"] = "available"
            else:
                key = next(name for name in ("databaseId", "tableId", "bucketId") if name in data)
                path += "/" + data[key]
                data["enabled"] = True
                data["$permissions"] = data.pop("permissions", [])
            writes.append(path)
            state[path] = data
            return httpx.Response(201, json=data)

        with httpx.Client(base_url="https://database.example.invalid/v1", transport=httpx.MockTransport(appwrite)) as client:
            db.client = client
            with self.assertRaisesRegex(CloudStorageError, "missing"):
                AppwriteProvisioner(db).run()
            self.assertEqual(writes, [])
            AppwriteProvisioner(db, apply=True).run()
            self.assertEqual(len(writes), 16)
            AppwriteProvisioner(db, apply=True).run()
            self.assertEqual(len(writes), 16)
            state[db.bucket_path]["$permissions"] = ["public read"]
            with self.assertRaisesRegex(CloudStorageError, "incompatible"):
                AppwriteProvisioner(db, apply=True).run()
            self.assertEqual(len(writes), 16)
