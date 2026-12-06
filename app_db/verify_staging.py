"""Verify a live Appwrite staging project through the production API on loopback."""
import argparse
import csv
import hashlib
import io
import json
import multiprocessing
import os
import re
import secrets
import socket
import time
from contextlib import contextmanager
from pathlib import Path
from threading import Thread

import httpx
from dotenv import dotenv_values

from app_db.cloud import APPWRITE_RESOURCE_SETTINGS, AppwriteReportDatabase, CloudStorageError
from utils.process_runner import PROJECT_ROOT


APPWRITE_SETTINGS = (*APPWRITE_RESOURCE_SETTINGS, "APPWRITE_API_KEY")
ORIGIN = "https://devflow-staging.example.invalid"
PINNED_SAMPLE = {
    "repo_url": "https://github.com/pypa/sampleproject",
    "commit": "621e4974ca25ce531773def586ba3ed8e736b3fc",
}
PINNED_AI_SAMPLE = {
    "repo_url": "https://github.com/nextjs/saas-starter",
    "commit": "6e33e58b1e553a41fe22e6b941a7229a002de361",
}
PINNED_SERVERLESS_SAMPLE = {
    "repo_url": "https://github.com/pallets/werkzeug",
    "commit": "0f43c6ebd426039e4b99ec22535c2c8a2ec2f69f",
}


class StagingVerificationError(RuntimeError):
    pass


def staging_settings(path):
    if not path.is_file():
        raise StagingVerificationError("The private staging environment file is missing.")
    values = dotenv_values(path, interpolate=False)
    settings = {name: (values.get(name) or "").strip() for name in APPWRITE_SETTINGS}
    missing = [name for name, value in settings.items() if not value]
    if missing:
        raise StagingVerificationError("Set these staging variables: " + ", ".join(missing))
    return settings


def _serve(listener, settings, stop):
    import asyncio
    import uvicorn

    os.environ.update(settings)
    from backend.main import app
    if settings.get("DEVFLOW_VERCEL") == "1":
        # Local harness only. The Vercel entry point supplies its invocation hook.
        app.state.keep_scan_alive = asyncio.create_task

    server = uvicorn.Server(uvicorn.Config(app, workers=1, proxy_headers=False, access_log=False,
                                           timeout_graceful_shutdown=20, log_level="critical"))

    def finish_on_request():
        stop.wait()
        server.should_exit = True

    Thread(target=finish_on_request, daemon=True).start()
    server.run(sockets=[listener])


@contextmanager
def _running_api(settings):
    context = multiprocessing.get_context("spawn")
    stop = context.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        worker = context.Process(target=_serve, args=(listener, settings, stop))
        worker.start()
        try:
            with httpx.Client(base_url=url, timeout=8, follow_redirects=False, trust_env=False) as client:
                deadline = time.monotonic() + 60
                while worker.is_alive() and time.monotonic() < deadline:
                    try:
                        if client.get("/health", timeout=1).status_code == 200:
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(.25)
                else:
                    status = f"exit {worker.exitcode}" if worker.exitcode is not None else "startup timeout"
                    raise StagingVerificationError(f"The staging API did not become healthy ({status}).")
                yield client
        finally:
            stop.set()
            worker.join(25)
            if worker.is_alive():
                worker.kill()
                worker.join(5)
                raise StagingVerificationError("The staging API did not stop cleanly.")
            worker.close()


def _expect(response, status, operation):
    if response.status_code != status:
        raise StagingVerificationError(f"{operation} returned HTTP {response.status_code}; expected HTTP {status}.")
    return response


def _wait_for_report(client, path, headers):
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        job = _expect(client.get(path + "/status", headers=headers), 200, "Scan status").json()
        if job.get("state") == "finished":
            return
        if job.get("state") == "failed":
            raise StagingVerificationError("The staging scan failed before the report became available.")
        time.sleep(2)
    raise StagingVerificationError("The staging scan did not finish within five minutes.")


def _check_reports(client, path, scan_id, owner, commit, headers, other_headers):
    report = _expect(client.get(path, headers=headers), 200, "Owner report retrieval").json()
    if (report.get("user_id") != owner or report.get("persistence", {}).get("appwrite") != "success"
            or report.get("repository", {}).get("commit") != commit):
        raise StagingVerificationError("The retrieved report has the wrong owner, storage status or revision.")
    job = _expect(client.get(path + "/status", headers=headers), 200, "Owner scan status").json()
    if job.get("id") != scan_id or job.get("state") != "finished":
        raise StagingVerificationError("The staging scan could not be retrieved as a finished job.")
    for suffix in ("", "/status", "/export/json", "/export/csv"):
        _expect(client.get(path + suffix, headers=other_headers), 404, "Other-account report restriction")
    for auth, should_include in ((headers, True), (other_headers, False)):
        rows = _expect(client.get("/api/scans", headers=auth), 200, "Scan history").json()
        if any(row["id"] == scan_id for row in rows) != should_include:
            raise StagingVerificationError("Scan history returned an unexpected owner result.")
    json_report = _expect(client.get(path + "/export/json", headers=headers), 200, "JSON export").json()
    csv_report = _expect(client.get(path + "/export/csv", headers=headers), 200, "CSV export").text
    if json_report != report or len(list(csv.DictReader(io.StringIO(csv_report)))) != len(report["findings"]):
        raise StagingVerificationError("An export differs from the retrieved report.")
    return report


def _check_gemini(client, report, headers, other_headers):
    if report.get("ai_status") != "success" or not report.get("ai_summary", "").strip():
        raise StagingVerificationError("The application did not save a Gemini-generated summary.")
    if not report["findings"]:
        raise StagingVerificationError("The staging scan yielded no finding for Gemini remediation.")
    payload = {"scan_id": report["id"], "finding_id": report["findings"][0]["id"]}
    _expect(client.post("/api/remediate", json=payload, headers=other_headers), 404, "Remediation ownership")
    guidance = _expect(client.post("/api/remediate", json=payload, headers=headers), 200, "Gemini remediation").json()
    if guidance.get("status") != "success" or not guidance.get("remediation", "").strip():
        raise StagingVerificationError("The application did not return Gemini-generated remediation.")


def _check_private_storage(database, scan_id, project):
    with httpx.Client(base_url=database.client.base_url, headers={"X-Appwrite-Project": project},
                      timeout=8, follow_redirects=False, trust_env=False) as unauthenticated:
        for path in (f"{database.rows}/{scan_id}", f"{database.files}/{scan_id}/download"):
            with unauthenticated.stream("GET", path) as response:
                if response.status_code not in {401, 403, 404}:
                    raise StagingVerificationError(
                        f"Direct credential-free Appwrite access returned unexpected HTTP {response.status_code}."
                    )


def _cleanup(database, scan_id, owner):
    row_path, file_path = f"{database.rows}/{scan_id}", f"{database.files}/{scan_id}"
    row = database._request("GET", row_path, missing=True)
    if row is None:
        if database._request("GET", file_path, missing=True) is None:
            return
        raise StagingVerificationError(f"Verifier file {scan_id} requires review because its owner row is absent.")
    metadata = database._json(row)
    if metadata.get("$id") != scan_id or metadata.get("owner") != owner:
        raise StagingVerificationError("The verifier could not confirm ownership of its staging record.")
    database._request("DELETE", file_path, missing=True)
    database._request("DELETE", row_path, missing=True)
    if any(database._request("GET", path, missing=True) is not None for path in (row_path, file_path)):
        raise StagingVerificationError("Appwrite still returns data for the deleted verifier record.")


def verify_staging(settings, *, gemini=None, serverless=False):
    owner = f"release-check-{secrets.token_hex(10)}"
    owner_token, other_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    sample = PINNED_SERVERLESS_SAMPLE if serverless else (PINNED_AI_SAMPLE if gemini else PINNED_SAMPLE)
    api_settings = {**settings, "APPWRITE_SCHEMA_API_KEY": "", "DEVFLOW_MODE": "production",
                    "DEVFLOW_VERCEL": "1" if serverless else "0",
                    "DEVFLOW_SCAN_WORKERS": "1",
                    "ALLOWED_ORIGINS": ORIGIN, "GEMINI_API_KEY": "", "GEMINI_MODEL": "",
                    **(gemini or {}),
                    "DEVFLOW_ACCESS_KEYS": json.dumps({
                        owner: hashlib.sha256(owner_token.encode()).hexdigest(),
                        owner + "-other": hashlib.sha256(other_token.encode()).hexdigest(),
                    })}
    headers = {"Authorization": f"Bearer {owner_token}", "Origin": ORIGIN}
    other_headers = {"Authorization": f"Bearer {other_token}", "Origin": ORIGIN}
    scan_id = None
    os.environ.update(settings)
    database = AppwriteReportDatabase()
    with database.client:
        try:
            with _running_api(api_settings) as client:
                _expect(client.get("/api/settings"), 401, "Anonymous API restriction")
                signed = _expect(client.get("/api/settings", headers=headers), 200, "Bearer authentication")
                allowed_origin = None if serverless else ORIGIN
                if signed.json().get("persistence") != "Appwrite" or signed.headers.get("access-control-allow-origin") != allowed_origin:
                    raise StagingVerificationError("Appwrite production mode or the expected origin policy is missing.")
                created = _expect(client.post("/api/scans", json=sample, headers=headers), 202, "Scan creation").json()
                candidate = created.get("id", "")
                if not isinstance(candidate, str) or not re.fullmatch(r"[a-f0-9]{32}", candidate):
                    raise StagingVerificationError("The API did not return a valid verifier report ID.")
                scan_id = candidate
                path = f"/api/scans/{scan_id}"
                if serverless:
                    with _running_api(api_settings) as competing:
                        _expect(competing.get(path + "/status", headers=headers), 200, "Durable job status across processes")
                        _expect(competing.post("/api/scans", json=sample, headers=other_headers), 429,
                                "Global scan limit across processes")
                _wait_for_report(client, path, headers)
                first = _check_reports(client, path, scan_id, owner, sample["commit"], headers, other_headers)
                if serverless and (first["coverage"]["successful"] != 5 or first["coverage"]["required"] != 5
                                   or len(first["scanners"]) != 6
                                   or any(result["status"] != "success" for result in first["scanners"])):
                    raise StagingVerificationError("The serverless reference scan did not reach full scanner coverage.")
                _check_private_storage(database, scan_id, settings["APPWRITE_PROJECT_ID"])
            with _running_api(api_settings) as client:
                if _check_reports(client, path, scan_id, owner, sample["commit"], headers, other_headers) != first:
                    raise StagingVerificationError("The report changed after the backend restarted.")
                if gemini:
                    _check_gemini(client, first, headers, other_headers)
        finally:
            if scan_id is not None:
                _cleanup(database, scan_id, owner)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=PROJECT_ROOT / ".env.staging")
    parser.add_argument("--verify-gemini", action="store_true", help="Verify a persisted AI summary and remediation.")
    parser.add_argument("--serverless", action="store_true", help="Exercise durable Appwrite jobs in the loopback harness.")
    args = parser.parse_args()
    try:
        settings = staging_settings(args.env_file)
        gemini = None
        if args.verify_gemini:
            values = dotenv_values(args.env_file, interpolate=False)
            gemini = {name: (values.get(name) or "").strip() for name in ("GEMINI_API_KEY", "GEMINI_MODEL")}
            if not all(gemini.values()) or len(gemini["GEMINI_API_KEY"]) < 2:
                raise StagingVerificationError("Set the complete Gemini key and a verified model in the staging file.")
        verify_staging(settings, gemini=gemini, serverless=args.serverless)
    except (StagingVerificationError, CloudStorageError) as error:
        parser.exit(1, f"Appwrite staging verification failed: {error}\n")
    except (httpx.HTTPError, OSError, ValueError, KeyError, RuntimeError) as error:
        parser.exit(1, f"Appwrite staging verification failed ({type(error).__name__}).\n")
    print("Live Appwrite verification passed for bearer access, ownership, report creation, exports, restart persistence and cleanup.")
    if args.verify_gemini:
        print("Live Gemini verification passed for the stored summary and the authenticated remediation endpoint.")


if __name__ == "__main__":
    main()
