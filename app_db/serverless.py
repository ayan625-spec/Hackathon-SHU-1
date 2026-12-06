"""Limit free hosting to one durable scan across Vercel function instances."""

import json
from datetime import UTC, datetime, timedelta

import httpx

from app_db.cloud import AppwriteReportDatabase, CloudStorageError, query


FREE_FILE_BYTES = 50_000_000
MAX_RETAINED_JOBS = 32
MAX_MONTHLY_JOBS = 16
LEASE_SECONDS = 360
ACTIVE_STATES = {"queued", "cloning", "scanning", "reporting"}


class FreeTierLimit(CloudStorageError):
    pass


class ServerlessScanDatabase(AppwriteReportDatabase):
    compressed_limit = FREE_FILE_BYTES
    terminal_fields = {"active_slot": None}

    def _rows(self, *queries):
        data = self._json(self._request("GET", self.rows, params=queries)).get("rows")
        if not isinstance(data, list):
            raise CloudStorageError("Appwrite returned an invalid job list.")
        return data

    def start_job(self, scan_id, owner, repo_url, scanned_at):
        now = datetime.now(UTC)
        active = self._rows(query("equal", "active_slot", [True]), query("limit", values=[1]))
        if active:
            row = active[0]
            if datetime.fromisoformat(row["scanned_at"]) + timedelta(seconds=LEASE_SECONDS) > now:
                raise FreeTierLimit("A scan is already running. Wait for it to finish.")
            self.fail_job(row["$id"], "The hosting invocation ended before the report was saved.", 504)
        if len(self._rows(query("limit", values=[MAX_RETAINED_JOBS]))) >= MAX_RETAINED_JOBS:
            raise FreeTierLimit("Free storage is reserved for existing reports. Ask the operator to archive old scans.")
        cutoff = (now - timedelta(days=30)).isoformat()
        if len(self._rows(query("greaterThanEqual", "scanned_at", [cutoff]),
                          query("limit", values=[MAX_MONTHLY_JOBS]))) >= MAX_MONTHLY_JOBS:
            raise FreeTierLimit("The free hosting scan allowance is exhausted. Try again after the oldest scan ages out.")
        row = {"owner": owner, "repo_url": repo_url, "repo_name": repo_url.rsplit("/", 1)[-1],
               "scanned_at": scanned_at, "status": "queued", "active_slot": True}
        try:
            response = self.client.post(self.rows, json={"rowId": scan_id, "data": row, "permissions": []})
            if response.status_code == 409:
                raise FreeTierLimit("A scan is already running. Wait for it to finish.")
            response.raise_for_status()
        except httpx.HTTPError:
            raise CloudStorageError("Appwrite could not reserve a scan slot.") from None

    def update_progress(self, scan_id, changes):
        data = {}
        if changes.get("state") in ACTIVE_STATES:
            data.update(status=changes["state"], error_message=changes["message"])
        if "scanners" in changes:
            data["scanner_progress"] = json.dumps(changes["scanners"], separators=(",", ":"))
        if data:
            self._request("PATCH", f"{self.rows}/{scan_id}", json={"data": data})

    def request_cancel(self, scan_id, owner):
        row = self._owned_row(scan_id, owner)
        if row is None or row["status"] not in (ACTIVE_STATES - {"reporting"}):
            return False
        self._request("PATCH", f"{self.rows}/{scan_id}", json={"data": {"cancel_requested": True}})
        return True

    def cancellation_requested(self, scan_id, owner):
        row = self._owned_row(scan_id, owner)
        return row is None or bool(row.get("cancel_requested"))

    def state(self, scan_id, owner):
        row = self._owned_row(scan_id, owner)
        if row is None:
            return None
        status = row["status"]
        if status in {"complete", "incomplete"}:
            return {"id": scan_id, "state": "finished", "message": "The scan report is ready."}
        if status == "failed":
            return {"id": scan_id, "state": "failed", "error_status": row.get("error_status") or 503,
                    "message": row.get("error_message") or "The scan stopped before the report was saved."}
        if datetime.fromisoformat(row["scanned_at"]) + timedelta(seconds=LEASE_SECONDS) <= datetime.now(UTC):
            return {"id": scan_id, "state": "failed", "error_status": 504,
                    "message": "The hosting invocation ended before the report was saved."}
        if row.get("cancel_requested") and status in ACTIVE_STATES - {"reporting"}:
            status = "cancelling"
        return {"id": scan_id, "state": status, "message": row.get("error_message") or "Waiting for scan execution.",
                "scanners": json.loads(row.get("scanner_progress") or "[]")}
