import asyncio
import csv
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app_db.database import AppwriteDatabase, ScanDatabase
from app_db.cloud import AppwriteReportDatabase, CloudStorageError
from app_db.serverless import ServerlessScanDatabase
from backend.accounts import AccountSessions
from backend.access import ProductionAccess, access_keys, allowed_origins, production_mode
from backend.models.scan_models import ScanRequest, ScanResult
from scanners.runtime import ScannerIssue
from scanners.semgrep_scanner import semgrep_version_command
from scanners.web_static_scanner import web_ast_tool
from services.ai_insight_service import AIInsightService
from services.github_service import RepositoryError
from services.scan_service import ScanService
from services.tool_diagnostics import ToolDiagnostics
from utils.process_runner import (
    PROJECT_ROOT, native_command, python_tool, resolve_tool, run_process, scanner_environment, shutdown_requested,
)

load_dotenv(PROJECT_ROOT / ".env")

production = production_mode()
serverless = production and os.getenv("DEVFLOW_VERCEL") == "1"
docs = {} if not production else {"docs_url": None, "redoc_url": None, "openapi_url": None}


@asynccontextmanager
async def lifespan(_):
    shutdown_requested.clear()
    try:
        yield
    finally:
        shutdown_requested.set()
        try:
            await asyncio.gather(
                asyncio.to_thread(scan_service.close),
                asyncio.to_thread(tool_diagnostics.executor.shutdown, wait=True, cancel_futures=True),
            )
        finally:
            shutdown_requested.clear()


app = FastAPI(title="DevFlow Sentinel API", version="2.1.0", redirect_slashes=False, lifespan=lifespan, **docs)
database = (ServerlessScanDatabase() if serverless else AppwriteReportDatabase()) if production else ScanDatabase()
ai = AIInsightService()
appwrite = None if production else AppwriteDatabase()
workers = int(os.getenv("DEVFLOW_SCAN_WORKERS", "1" if production else "2"))
if workers not in {1, 2}:
    raise RuntimeError("DEVFLOW_SCAN_WORKERS must be 1 or 2.")
queue_size = int(os.getenv("DEVFLOW_QUEUE_SIZE", "2"))
if not 0 <= queue_size <= 4:
    raise RuntimeError("DEVFLOW_QUEUE_SIZE must be between 0 and 4.")
scan_service = ScanService(database, appwrite, ai, workers=1 if serverless else workers, cloud=production,
                           queue_size=0 if serverless else queue_size, deadline=240 if serverless else 300,
                           durable_progress=serverless)
frontend = PROJECT_ROOT / "frontend" / "static"
if not production or serverless:
    app.mount("/assets", StaticFiles(directory=frontend), name="assets")
SCANNER_PROBES = ("git", "semgrep", "bandit", "web-static", "gitleaks", "radon", "osv-scanner")


@app.middleware("http")
async def response_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if request.url.path in {"/", "/assets/index.html"}:
        frame_sources = "'none'" if serverless else "'self' http://127.0.0.1:8501 http://localhost:8501"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; "
            f"frame-ancestors {frame_sources}; object-src 'none'; base-uri 'none'; form-action 'self'"
        )
    return response


if production:
    accounts = None
    if serverless and (account_origin := os.getenv("DEVFLOW_ACCOUNT_ORIGIN")):
        accounts = AccountSessions(str(database.client.base_url).rstrip("/"),
                                   os.environ["APPWRITE_PROJECT_ID"], account_origin)
        app.include_router(accounts.routes())
    app.add_middleware(ProductionAccess, keys=access_keys(), accounts=accounts)
app.add_middleware(CORSMiddleware, allow_origins=[] if serverless else allowed_origins(production), allow_methods=["GET", "POST"],
                   allow_headers=["Authorization", "Content-Type"], expose_headers=["Retry-After", "Content-Disposition"])


@app.exception_handler(RequestValidationError)
async def validation_error(_, error):
    # Pydantic input values may contain credentials pasted into an invalid URL.
    issues = [{"loc": issue["loc"], "msg": issue["msg"], "type": issue["type"]} for issue in error.errors()]
    return JSONResponse({"detail": issues}, status_code=422)


@app.get("/", include_in_schema=False)
def console():
    if production and not serverless:
        return {"service": "DevFlow Sentinel API"}
    return FileResponse(frontend / "index.html")


@app.get("/health")
def health():
    return {"status": "healthy", "timestamp": datetime.now(UTC).isoformat()}


def _probe(name):
    executable = resolve_tool(name)
    probe_env = None
    if name in {"bandit", "radon"}:
        arguments = [*python_tool(name), "--version"]
    elif name == "web-static":
        try:
            node, _, _, parser = web_ast_tool()
            arguments = [node, "-e", "process.stdout.write(require(process.argv[1]).version)", parser]
        except ScannerIssue as error:
            return {"scanner": name, "status": error.status, "message": str(error) + " HTML and YAML checks remain available."}
    elif name == "semgrep":
        try:
            arguments = semgrep_version_command()
        except ScannerIssue as error:
            return {"scanner": name, "status": error.status, "message": str(error)}
        probe_env = scanner_environment()
        probe_env.update(SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
    elif executable:
        arguments = native_command(executable, "version" if name == "gitleaks" else "--version")
    else:
        return {"scanner": name, "status": "unavailable", "message": "Executable was not found."}
    result = run_process(arguments, 12 if name == "semgrep" else 10, env=probe_env)
    if result.exit_code == 0 and not result.problem:
        version = result.stdout.decode("utf-8", errors="replace").splitlines()
        version_text = version[0][:100] if version else ""
        message = f"Version command completed ({version_text})." if version_text else "Version command completed."
        return {"scanner": name, "status": "success", "message": message}
    diagnostic = result.stderr.lower()
    blocked = b"launch denied" in diagnostic or b"application control" in diagnostic or result.problem == "unavailable"
    return {"scanner": name, "status": "timeout" if result.problem == "timeout" else "unavailable",
            "message": "Executable could not start under current permissions." if blocked
            else "Version command did not complete."}


tool_diagnostics = ToolDiagnostics(SCANNER_PROBES, _probe, wait_seconds=15 if serverless else 12)


@app.get("/api/settings")
def settings():
    return {"gemini": ai.status(),
            "appwrite": {"configured": production or appwrite.configured},
            "persistence": "Appwrite" if production else "Local SQLite",
            "scan_scope": "Public GitHub repositories, default branch or an exact commit"}


@app.get("/api/tools")
def tools_status():
    return tool_diagnostics.read()


@app.post("/api/scan", response_model=ScanResult)
def scan_repository(request: ScanRequest):
    if production:
        raise HTTPException(410, "Submit production scans to POST /api/scans and poll the status URL.")
    try:
        _, future = scan_service.start(request)
        return future.result()
    except RepositoryError as error:
        raise HTTPException(error.status, str(error)) from None


async def _await_scan(future):
    try:
        await asyncio.wrap_future(future)
    except RepositoryError:
        pass  # The worker persists the failure for the status endpoint.


@app.post("/api/scans", status_code=202)
async def create_scan(request: ScanRequest, http_request: Request):
    if production:
        request = request.model_copy(update={"user_id": http_request.state.owner})
    if serverless and shutil.disk_usage(tempfile.gettempdir()).free < 200_000_000:
        raise HTTPException(503, "The scanner has insufficient temporary space. Try a fresh invocation shortly.")
    try:
        job, future = await asyncio.to_thread(scan_service.start, request)
        if serverless:
            app.state.keep_scan_alive(_await_scan(future))
        return {key: value for key, value in job.items() if key not in {"owner", "result"}}
    except RepositoryError as error:
        raise HTTPException(error.status, str(error), headers={"Retry-After": "15"} if error.status == 429 else None) from None


@app.get("/api/scans")
def history(request: Request):
    try:
        return database.history(request.state.owner) if production else database.history()
    except (sqlite3.Error, OSError, CloudStorageError):
        raise HTTPException(503, "Scan history is unavailable.") from None


@app.get("/api/scans/{scan_id}/status")
def scan_status(scan_id: UUID, request: Request):
    owner = request.state.owner if production else None
    if not serverless and (job := scan_service.status(scan_id.hex, owner)):
        return {key: value for key, value in job.items() if key not in {"result", "owner"}}
    if production:
        try:
            if stored := database.state(scan_id.hex, owner):
                return stored
        except CloudStorageError:
            raise HTTPException(503, "Scan status is unavailable.") from None
    elif _find_scan(scan_id.hex):
        return {"id": scan_id.hex, "state": "finished", "message": "The scan report is ready."}
    raise HTTPException(404, "This scan could not be found.")


@app.post("/api/scans/{scan_id}/cancel", status_code=202)
def cancel_scan(scan_id: UUID, request: Request):
    try:
        if serverless:
            if not database.request_cancel(scan_id.hex, request.state.owner):
                raise RepositoryError("This scan could not be found or cancelled.", 404)
        else:
            scan_service.cancel(scan_id.hex, request.state.owner if production else None)
    except CloudStorageError:
        raise HTTPException(503, "The scan could not be cancelled right now.") from None
    except RepositoryError as error:
        raise HTTPException(error.status, str(error)) from None
    return {"id": scan_id.hex}


def _find_scan(scan_id, owner=None):
    if result := scan_service.recent_result(scan_id, owner):
        return result
    try:
        return database.get(scan_id, owner) if production else database.get(scan_id)
    except (sqlite3.Error, OSError, ValueError, CloudStorageError):
        raise HTTPException(503, "The scan report is unavailable.") from None


def _require_scan(scan_id, request):
    if result := _find_scan(scan_id, request.state.owner if production else None):
        return result
    raise HTTPException(404, "This scan report could not be found.")


@app.get("/api/scans/{scan_id}", response_model=ScanResult)
def get_scan(scan_id: UUID, request: Request):
    result = _require_scan(scan_id.hex, request)
    if serverless:
        return _json_report(result)
    return result


def _json_report(result, headers=None):
    data = ScanResult.model_validate(result).model_dump(mode="json")
    if serverless:
        return StreamingResponse(_json_chunks(data), media_type="application/json", headers=headers)
    return JSONResponse(data, headers=headers)


def _json_chunks(value):
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"))
    buffered = bytearray()
    for part in encoder.iterencode(value):
        buffered.extend(part.encode("utf-8"))
        if len(buffered) >= 65536:
            yield bytes(buffered)
            buffered.clear()
    if buffered:
        yield bytes(buffered)


def _csv_cell(value):
    text = "" if value is None else str(value)
    stripped = text.lstrip()
    if text.startswith(("\t", "\r", "\n")) or stripped.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@app.get("/api/scans/{scan_id}/export/{format}")
def export(scan_id: UUID, format: str, request: Request):
    if format not in {"json", "csv"}:
        raise HTTPException(404, "Select JSON or CSV.")
    result = _require_scan(scan_id.hex, request)
    headers = {"Content-Disposition": f'attachment; filename="devflow-{scan_id.hex}.{format}"'}
    if format == "json":
        return _json_report(result, headers)
    file = io.StringIO(newline="")
    columns = ("severity", "category", "title", "file_path", "line_number", "column_number", "rule_id",
               "sources", "confidence", "description", "remediation", "package", "version",
               "end_line_number", "end_column_number", "fingerprint", "fixed_versions")
    writer = csv.writer(file)
    writer.writerow(columns)
    for finding in result["findings"]:
        writer.writerow(_csv_cell(", ".join(finding.get(key, [])) if key in {"sources", "fixed_versions"} else finding.get(key))
                        for key in columns)
    content = file.getvalue()
    if serverless:
        return StreamingResponse((content[index:index + 65536] for index in range(0, len(content), 65536)),
                                 media_type="text/csv", headers=headers)
    return Response(content, media_type="text/csv", headers=headers)


class RemediationRequest(BaseModel):
    scan_id: UUID | None = None
    finding_id: str | None = None
    finding: dict | None = None


@app.post("/api/remediate")
def remediate_finding(payload: RemediationRequest, request: Request):
    if payload.scan_id and payload.finding_id:
        result = _require_scan(payload.scan_id.hex, request)
        finding = next((item for item in result["findings"] if item["id"] == payload.finding_id), None)
        if finding is None:
            raise HTTPException(404, "This finding could not be found.")
        guidance, status, message = ai.generate_remediation(finding)
        return {"remediation": guidance, "status": status, "message": message}
    if payload.finding is not None:
        return {"remediation": "Use the scanner's published rule guidance and verify the fix with a repeat scan.",
                "status": "local", "message": "Select a saved finding for specific guidance."}
    raise HTTPException(422, "Select a saved finding.")


if __name__ == "__main__":
    from main import serve

    serve(app)
