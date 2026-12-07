import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from threading import Lock

import httpx

from utils.process_runner import PROJECT_ROOT


_schema_lock = Lock()


class ScanDatabase:
    def __init__(self, path=None):
        self.path = Path(path or os.getenv("DEVFLOW_DB_PATH") or PROJECT_ROOT / "data" / "scans.sqlite3")

    def _open(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=5)
        try:
            version, = connection.execute("PRAGMA user_version").fetchone()
            if version not in (0, 1):
                raise sqlite3.DatabaseError("The scan history schema is newer than this application supports.")
            if version == 0:
                self._migrate(connection)
        except sqlite3.Error:
            connection.close()
            raise
        return connection

    @staticmethod
    def _migrate(connection):
        with _schema_lock:
            if connection.execute("PRAGMA user_version").fetchone() == (1,):
                return
            connection.execute("PRAGMA journal_mode = WAL").fetchone()
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS scans "
                    "(id TEXT PRIMARY KEY, scanned_at TEXT NOT NULL, payload TEXT NOT NULL)"
                )
                connection.execute("CREATE INDEX IF NOT EXISTS scans_date ON scans (scanned_at DESC)")
                connection.execute("PRAGMA user_version = 1")

    def save(self, result):
        with closing(self._open()) as connection, connection:
            connection.execute("INSERT INTO scans (id, scanned_at, payload) VALUES (?, ?, ?) "
                               "ON CONFLICT(id) DO UPDATE SET scanned_at=excluded.scanned_at, payload=excluded.payload",
                               (result["id"], result["scanned_at"], json.dumps(result, ensure_ascii=False)))

    def get(self, scan_id):
        with closing(self._open()) as connection:
            row = connection.execute("SELECT payload FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def history(self):
        with closing(self._open()) as connection:
            rows = connection.execute(
                """SELECT id, scanned_at, json_extract(payload, '$.repo_url'), json_extract(payload, '$.repo_name'),
                   json_extract(payload, '$.status'), json_extract(payload, '$.health_score'),
                   json_extract(payload, '$.grade'), json_extract(payload, '$.coverage.percent'),
                   json_array_length(payload, '$.findings') FROM scans ORDER BY scanned_at DESC LIMIT 100"""
            ).fetchall()
        keys = ("id", "scanned_at", "repo_url", "repo_name", "status", "health_score", "grade",
                "coverage_percent", "finding_count")
        return [dict(zip(keys, row)) for row in rows]


class AppwriteDatabase:
    def __init__(self):
        self.endpoint = os.getenv("APPWRITE_ENDPOINT", "").rstrip("/")
        self.project_id = os.getenv("APPWRITE_PROJECT_ID")
        self.api_key = os.getenv("APPWRITE_API_KEY")
        self.database_id = os.getenv("APPWRITE_DATABASE_ID")
        self.collection_id = os.getenv("APPWRITE_SCANS_COLLECTION_ID")

    @property
    def configured(self):
        return all((self.endpoint, self.project_id, self.api_key, self.database_id, self.collection_id))

    def save_scan(self, result):
        if not self.configured:
            return "disabled", "Appwrite is optional. Scan history is stored in local SQLite."
        from urllib.parse import quote, urlsplit
        try:
            endpoint = urlsplit(self.endpoint)
            if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.query or endpoint.fragment:
                return "failed", "Appwrite requires a configured HTTPS API endpoint."
            database = quote(self.database_id, safe="")
            collection = quote(self.collection_id, safe="")
            document = {
                "scan_id": result["id"], "user_id": result["user_id"], "repo_url": result["repo_url"],
                "repo_name": result["repo_name"], "scanned_at": result["scanned_at"],
                "health_score": result["health_score"], "grade": result["grade"],
                "total_findings": len(result["findings"]), "findings_json": json.dumps(result["findings"]),
                "ai_summary": result["ai_summary"], "scan_duration": int(result["duration"]),
            }
            for level in ("critical", "high", "medium", "low"):
                document[f"{level}_count"] = result["counts"][level]
            response = httpx.post(
                f"{self.endpoint}/databases/{database}/collections/{collection}/documents",
                headers={"X-Appwrite-Project": self.project_id, "X-Appwrite-Key": self.api_key},
                json={"documentId": result["id"], "data": document, "permissions": []},
                timeout=8, follow_redirects=False, trust_env=False,
            )
            if response.status_code not in {200, 201}:
                return "failed", f"Appwrite rejected the mirror request (HTTP {response.status_code})."
        except (ValueError, httpx.HTTPError):
            return "failed", "Appwrite could not be reached or its settings are invalid."
        return "success", "Scan mirrored to Appwrite."
