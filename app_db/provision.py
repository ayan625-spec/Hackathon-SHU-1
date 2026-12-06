"""Check Appwrite schema drift, or create missing private resources with --apply."""
import argparse
import os
import time

import httpx
from dotenv import dotenv_values, load_dotenv

from app_db.cloud import APPWRITE_RESOURCE_SETTINGS, MAX_COMPRESSED, AppwriteReportDatabase, CloudStorageError
from app_db.serverless import FREE_FILE_BYTES
from utils.process_runner import PROJECT_ROOT


COLUMNS = (
    ("owner", "varchar", True, {"size": 80}),
    ("repo_url", "varchar", True, {"size": 200}),
    ("repo_name", "varchar", True, {"size": 100}),
    ("scanned_at", "datetime", True, {}),
    ("status", "varchar", True, {"size": 16}),
    ("health_score", "integer", False, {"min": 0, "max": 100}),
    ("grade", "varchar", False, {"size": 1}),
    ("coverage_percent", "integer", False, {"min": 0, "max": 100}),
    ("finding_count", "integer", False, {"min": 0}),
    ("error_message", "varchar", False, {"size": 512}),
    ("error_status", "integer", False, {"min": 400, "max": 599}),
    ("report_sha256", "varchar", False, {"size": 64}),
)
INDEX = {"key": "owner_status_date", "type": "key", "columns": ["owner", "status", "scanned_at"],
         "orders": ["ASC", "ASC", "DESC"]}
SERVERLESS_COLUMNS = (
    ("active_slot", "boolean", False, {}),
    ("cancel_requested", "boolean", False, {}),
    ("scanner_progress", "varchar", False, {"size": 8192}),
)
SERVERLESS_INDEXES = (
    {"key": "one_scan_at_a_time", "type": "unique", "columns": ["active_slot"], "orders": ["ASC"]},
    {"key": "scan_quota_date", "type": "key", "columns": ["scanned_at"], "orders": ["ASC"]},
)


class AppwriteProvisioner:
    def __init__(self, database, *, apply=False, bucket_file_limit=MAX_COMPRESSED, serverless=False):
        self.database = database
        self.apply = apply
        self.bucket_file_limit = bucket_file_limit
        self.serverless = serverless

    def _call(self, method, path, *, data=None):
        try:
            response = self.database.client.request(method, path, json=data)
        except httpx.HTTPError:
            raise CloudStorageError(f"Appwrite could not complete {method} {path}.") from None
        if (method == "GET" and response.status_code == 404) or (method == "POST" and response.status_code == 409):
            return None
        if not response.is_success:
            raise CloudStorageError(f"Appwrite rejected {method} {path} (HTTP {response.status_code}).")
        return self.database._json(response)

    def _ensure(self, path, parent, data, validate, *, async_resource=False):
        item = self._call("GET", path)
        if item is None:
            if not self.apply:
                raise CloudStorageError(f"Required resource is missing at {path}. Use --apply to create it.")
            self._call("POST", parent, data=data)
        deadline = time.monotonic() + 45
        while True:
            if item is not None and (not async_resource or item.get("status") == "available"):
                if not validate(item):
                    raise CloudStorageError(f"Existing resource has incompatible settings at {path}.")
                return
            if item is not None and item.get("status") in {"failed", "stuck", "deleting"}:
                raise CloudStorageError(f"Appwrite could not provision the resource at {path}.")
            if time.monotonic() >= deadline:
                raise CloudStorageError(f"Timed out waiting for {path} to become available.")
            time.sleep(0.5)
            item = self._call("GET", path)

    def run(self):
        db = self.database
        self._ensure(db.database_path, "/tablesdb", {"databaseId": db.database_id, "name": "DevFlow Sentinel"},
                     lambda item: item.get("enabled") is True)
        self._ensure(db.table_path, f"{db.database_path}/tables",
                     {"tableId": db.table_id, "name": "Scan reports", "permissions": [], "rowSecurity": False},
                     lambda item: item.get("$permissions") == [] and item.get("rowSecurity") is False
                     and item.get("enabled") is True)
        columns = (*COLUMNS, *SERVERLESS_COLUMNS) if self.serverless else COLUMNS
        for column, kind, required, options in columns:
            data = {"key": column, "required": required, **options}
            self._ensure(f"{db.table_path}/columns/{column}", f"{db.table_path}/columns/{kind}", data,
                         lambda item: item.get("type") in ({"varchar", "string"} if kind == "varchar" else {kind})
                         and item.get("required") == required and item.get("array") is False
                         and all(item.get(key) == value for key, value in options.items()), async_resource=True)
        indexes = (INDEX, *SERVERLESS_INDEXES) if self.serverless else (INDEX,)
        for index in indexes:
            self._ensure(f"{db.table_path}/indexes/{index['key']}", f"{db.table_path}/indexes", index,
                         lambda item: all(item.get(key) == index[key] for key in ("type", "columns", "orders")),
                         async_resource=True)
        self._ensure(db.bucket_path, "/storage/buckets",
                     {"bucketId": db.bucket_id, "name": "Scan reports", "permissions": [], "fileSecurity": False,
                      "maximumFileSize": self.bucket_file_limit, "allowedFileExtensions": ["gz"], "compression": "none",
                      "encryption": True},
                     lambda item: item.get("$permissions") == [] and item.get("fileSecurity") is False
                     and item.get("enabled") is True and item.get("allowedFileExtensions") == ["gz"]
                     and item.get("encryption") is True
                     and (item.get("maximumFileSize") == self.bucket_file_limit if self.serverless
                          else item.get("maximumFileSize", 0) >= self.bucket_file_limit))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--env-file", help="Use only the Appwrite settings from this private file.")
    parser.add_argument("--bucket-file-limit", type=int, default=MAX_COMPRESSED,
                        help="Minimum bucket file size limit in bytes. Default: 64 MiB.")
    parser.add_argument("--serverless", action="store_true", help="Provision durable scan locks and the exact Free bucket limit.")
    args = parser.parse_args()
    if args.serverless:
        args.bucket_file_limit = FREE_FILE_BYTES
    if not 1 <= args.bucket_file_limit <= MAX_COMPRESSED:
        parser.error("--bucket-file-limit must be between 1 byte and 64 MiB.")
    if args.env_file:
        values = dotenv_values(args.env_file, interpolate=False)
        for name in (*APPWRITE_RESOURCE_SETTINGS, "APPWRITE_SCHEMA_API_KEY"):
            os.environ[name] = (values.get(name) or "").strip()
    else:
        load_dotenv(PROJECT_ROOT / ".env.appwrite-admin", interpolate=False)
    try:
        database = AppwriteReportDatabase(key_variable="APPWRITE_SCHEMA_API_KEY")
        with database.client:
            AppwriteProvisioner(database, apply=args.apply, bucket_file_limit=args.bucket_file_limit,
                                serverless=args.serverless).run()
    except (CloudStorageError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    print("Verified private Appwrite database, scan table, columns, history index and report bucket.")


if __name__ == "__main__":
    main()
