import gzip
import hashlib
import io
import json
import os
import re
import zlib
from urllib.parse import urlsplit

import httpx


CHUNK_SIZE = 5 * 1024 * 1024  # Appwrite's SDK upload chunk size.
MAX_COMPRESSED = 64 * 1024 * 1024
MAX_REPORT = 192 * 1024 * 1024
APPWRITE_RESOURCE_SETTINGS = ("APPWRITE_ENDPOINT", "APPWRITE_PROJECT_ID", "APPWRITE_DATABASE_ID",
                              "APPWRITE_SCANS_TABLE_ID", "APPWRITE_REPORTS_BUCKET_ID")
HISTORY_FIELDS = ("scanned_at", "repo_url", "repo_name", "status", "health_score",
                  "grade", "coverage_percent", "finding_count")


class CloudStorageError(Exception):
    pass


class CloudPublicationError(CloudStorageError):
    """The report file was uploaded and the outcome of the index update is uncertain."""


def query(method, attribute=None, values=None):
    fields = {"method": method}
    if attribute:
        fields["attribute"] = attribute
    if values is not None:
        fields["values"] = values
    return ("queries[]", json.dumps(fields, separators=(",", ":")))


class AppwriteReportDatabase:
    """Keep an owner-scoped index in Appwrite TablesDB and full reports in Storage."""

    compressed_limit = MAX_COMPRESSED
    terminal_fields = {}

    def __init__(self, *, key_variable="APPWRITE_API_KEY"):
        endpoint = os.getenv("APPWRITE_ENDPOINT", "").rstrip("/")
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.path != "/v1" or endpoint != f"https://{parsed.netloc}/v1"):
            raise RuntimeError("APPWRITE_ENDPOINT requires an HTTPS URL ending in /v1.")
        if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,35}", os.getenv(name, ""))
               for name in APPWRITE_RESOURCE_SETTINGS[1:]):
            raise RuntimeError("Configure the Appwrite project, database, table and reports bucket IDs.")
        if not (key := os.getenv(key_variable)):
            raise RuntimeError(f"Set {key_variable} for the requested Appwrite operation.")
        if len(key) < 2 or not key.isascii() or any(character.isspace() for character in key):
            raise RuntimeError(f"{key_variable} must contain the complete Appwrite key with no whitespace.")
        self.database_id = os.environ["APPWRITE_DATABASE_ID"]
        self.table_id = os.environ["APPWRITE_SCANS_TABLE_ID"]
        self.bucket_id = os.environ["APPWRITE_REPORTS_BUCKET_ID"]
        self.database_path = f"/tablesdb/{self.database_id}"
        self.table_path = f"{self.database_path}/tables/{self.table_id}"
        self.bucket_path = f"/storage/buckets/{self.bucket_id}"
        self.rows = f"{self.table_path}/rows"
        self.files = f"{self.bucket_path}/files"
        self.client = httpx.Client(base_url=endpoint, timeout=8, follow_redirects=False, trust_env=False,
                                   headers={"X-Appwrite-Project": os.environ["APPWRITE_PROJECT_ID"],
                                            "X-Appwrite-Key": key},
                                   limits=httpx.Limits(max_connections=12, max_keepalive_connections=6))

    def _request(self, method, path, *, missing=False, **kwargs):
        try:
            response = self.client.request(method, path, **kwargs)
            if missing and response.status_code == 404:
                return None
            response.raise_for_status()
            return response
        except httpx.HTTPError:
            raise CloudStorageError("Appwrite storage could not complete the request.") from None

    @staticmethod
    def _json(response):
        try:
            data = response.json()
        except ValueError:
            raise CloudStorageError("Appwrite returned an invalid response.") from None
        if not isinstance(data, dict):
            raise CloudStorageError("Appwrite returned an invalid response.")
        return data

    def _upload(self, scan_id, compressed):
        size = len(compressed)
        for start in range(0, size, CHUNK_SIZE):
            end = min(start + CHUNK_SIZE, size)
            headers = {}
            if size > CHUNK_SIZE:
                headers["Content-Range"] = f"bytes {start}-{end - 1}/{size}"
                if start:
                    headers["X-Appwrite-ID"] = scan_id
            response = self._request("POST", self.files, headers=headers, data={"fileId": scan_id},
                                     files={"file": (f"{scan_id}.gz", compressed[start:end], "application/gzip")})
            if size > CHUNK_SIZE and not start and self._json(response).get("$id") != scan_id:
                raise CloudStorageError("Appwrite did not confirm the expected file ID.")

    def start_job(self, scan_id, owner, repo_url, scanned_at):
        row = {"owner": owner, "repo_url": repo_url, "repo_name": repo_url.rsplit("/", 1)[-1],
               "scanned_at": scanned_at, "status": "queued"}
        self._request("POST", self.rows, json={"rowId": scan_id, "data": row, "permissions": []})

    def fail_job(self, scan_id, message, status):
        self._request("PATCH", f"{self.rows}/{scan_id}", json={"data": {
            "status": "failed", "error_message": message, "error_status": status, **self.terminal_fields,
        }})

    def save(self, report):
        scan_id = report["id"]
        payload = json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(payload) > MAX_REPORT:
            raise CloudStorageError("The report exceeds the configured storage limit.")
        compressed = gzip.compress(payload, compresslevel=3)
        if len(compressed) > self.compressed_limit:
            raise CloudStorageError("The compressed report exceeds the configured storage limit.")
        try:
            self._upload(scan_id, compressed)
        except CloudStorageError:
            try:
                self._request("DELETE", f"{self.files}/{scan_id}", missing=True)
            except CloudStorageError:
                pass
            raise
        row = {field: report[field] for field in HISTORY_FIELDS[:6]}
        row.update(owner=report["user_id"], coverage_percent=report["coverage"]["percent"],
                   finding_count=len(report["findings"]), report_sha256=hashlib.sha256(payload).hexdigest())
        row.update(self.terminal_fields)
        # Keep the private file if the index request's response is lost after Appwrite writes it.
        try:
            self._request("PATCH", f"{self.rows}/{scan_id}", json={"data": row})
        except CloudStorageError as error:
            raise CloudPublicationError("Appwrite did not confirm the report index update.") from error

    def _owned_row(self, scan_id, owner):
        response = self._request("GET", f"{self.rows}/{scan_id}", missing=True)
        row = self._json(response) if response is not None else None
        return row if row and row.get("owner") == owner else None

    def state(self, scan_id, owner):
        row = self._owned_row(scan_id, owner)
        if row is None:
            return None
        if row.get("status") in {"complete", "incomplete"}:
            return {"id": scan_id, "state": "finished", "message": "The scan report is ready."}
        return {"id": scan_id, "state": "failed", "error_status": row.get("error_status") or 503,
                "message": row.get("error_message") or "The scan was interrupted by a backend restart. Start a new scan."}

    def get(self, scan_id, owner):
        row = self._owned_row(scan_id, owner)
        if row is None or row.get("status") not in {"complete", "incomplete"}:
            return None
        try:
            with self.client.stream("GET", f"{self.files}/{scan_id}/download") as response:
                response.raise_for_status()
                compressed = io.BytesIO()
                for chunk in response.iter_bytes(65536):
                    if compressed.tell() + len(chunk) > self.compressed_limit:
                        raise CloudStorageError("The stored report exceeds the configured storage limit.")
                    compressed.write(chunk)
            compressed.seek(0)
            with gzip.GzipFile(fileobj=compressed) as stream:
                payload = stream.read(MAX_REPORT + 1)
            if len(payload) > MAX_REPORT:
                raise CloudStorageError("The stored report exceeds the configured storage limit.")
            digest = row.get("report_sha256")
            if digest is not None and digest != hashlib.sha256(payload).hexdigest():
                raise CloudStorageError("The stored report does not match its integrity checksum.")
            report = json.loads(payload)
            if not isinstance(report, dict) or report.get("id") != scan_id or report.get("user_id") != owner:
                raise CloudStorageError("The stored report does not match its owner and index.")
            return report
        except (httpx.HTTPError, OSError, EOFError, ValueError, zlib.error) as error:
            raise CloudStorageError("Appwrite could not read the stored report.") from error

    def history(self, owner):
        response = self._request("GET", self.rows, params=[
            query("equal", "owner", [owner]), query("equal", "status", ["complete", "incomplete"]),
            query("orderDesc", "scanned_at"), query("limit", values=[100]),
        ])
        rows = self._json(response).get("rows")
        if not isinstance(rows, list):
            raise CloudStorageError("Appwrite returned an invalid history response.")
        return [{"id": row["$id"], **{field: row.get(field) for field in HISTORY_FIELDS}}
                for row in rows if isinstance(row, dict) and row.get("owner") == owner and "$id" in row]
