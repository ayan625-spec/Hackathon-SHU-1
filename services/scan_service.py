import logging
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from app_db.cloud import CloudPublicationError, CloudStorageError
from app_db.serverless import FreeTierLimit
from backend.models.scan_models import ScanResult
from services.github_service import GitHubService, RepositoryError
from services.health_score_engine import HealthScoreEngine
from services.scan_control import ScanControl, ScanInterrupted, active_scan
from services.scanner_orchestrator import ScannerOrchestrator
from utils.repo_utils import describe_repository

LOGGER = logging.getLogger(__name__)


class ScanService:
    def __init__(self, database, appwrite, ai, *, workers=2, cloud=False, queue_size=0, deadline=300,
                 durable_progress=False):
        self.database = database
        self.appwrite = appwrite
        self.ai = ai
        self.cloud = cloud
        self.executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="devflow-scan")
        self.slots = threading.BoundedSemaphore(workers + queue_size)
        self.deadline = deadline
        self.durable_progress = durable_progress
        self.lock = threading.Lock()
        self.jobs = {}
        self.tasks = {}
        self.closing = False

    def close(self):
        with self.lock:
            self.closing = True
            for scan_id, (control, _) in self.tasks.items():
                job = self.jobs.get(scan_id)
                if job and job["state"] in {"queued", "cloning", "scanning", "cancelling"}:
                    control.cancelled.set()
        self.executor.shutdown(wait=True)

    def _update(self, scan_id, **changes):
        with self.lock:
            if self.jobs[scan_id]["state"] == "cancelling" and changes.get("state") in {"cloning", "scanning", "reporting"}:
                raise ScanInterrupted("cancelled")
            self.jobs[scan_id].update(changes)
        if self.durable_progress:
            try:
                self.database.update_progress(scan_id, changes)
            except CloudStorageError:
                LOGGER.warning("Could not persist progress for scan %s", scan_id)

    def _remote_cancelled(self, scan_id, owner):
        try:
            return self.database.cancellation_requested(scan_id, owner)
        except CloudStorageError:
            return False

    def start(self, request):
        if not self.slots.acquire(blocking=False):
            raise RepositoryError("The scan queue is full. Try again after a scan finishes.", 429)
        scan_id = uuid.uuid4().hex
        owner = request.user_id
        try:
            with self.lock:
                if self.closing:
                    raise RepositoryError("The scan service is shutting down. Try again shortly.", 503)
                if self.cloud and any(
                    job["owner"] == owner and job["state"] not in {"finished", "failed"} for job in self.jobs.values()
                ):
                    raise RepositoryError("You already have a scan in progress.", 429)
                while len(self.jobs) >= 40:
                    old = next(key for key, job in self.jobs.items() if job["state"] in {"finished", "failed"})
                    del self.jobs[old]
                self.jobs[scan_id] = {"id": scan_id, "repo_url": request.repo_url, "owner": owner, "state": "queued",
                                      "message": "Waiting for a scan worker.", "scanners": []}
            if self.cloud:
                self.database.start_job(scan_id, owner, request.repo_url, datetime.now(UTC).isoformat())
            probe = (lambda: self._remote_cancelled(scan_id, owner)) if self.durable_progress else None
            control = ScanControl(self.deadline, cancellation_probe=probe)
            with self.lock:
                if self.closing:
                    raise RepositoryError("The scan service is shutting down. Try again shortly.", 503)
                future = self.executor.submit(self._run, scan_id, request, control)
                self.tasks[scan_id] = (control, future)
            future.add_done_callback(lambda completed: self._release(scan_id, completed))
        except (RepositoryError, CloudStorageError, RuntimeError) as error:
            with self.lock:
                self.jobs.pop(scan_id, None)
            self.slots.release()
            if isinstance(error, RepositoryError):
                raise
            if isinstance(error, FreeTierLimit):
                raise RepositoryError(str(error), 429) from None
            raise RepositoryError("Could not queue the scan. Try again shortly.", 503) from error
        return self.status(scan_id, owner if self.cloud else None), future

    def _release(self, scan_id, future):
        if future.cancelled():
            self._fail(scan_id, RepositoryError("The scan was cancelled before it started.", 409))
        with self.lock:
            self.tasks.pop(scan_id, None)
        self.slots.release()

    def cancel(self, scan_id, owner=None):
        with self.lock:
            job = self.jobs.get(scan_id)
            if not job or (owner is not None and job["owner"] != owner):
                raise RepositoryError("This scan could not be found.", 404)
            if job["state"] == "cancelling":
                return
            if job["state"] not in {"queued", "cloning", "scanning"}:
                raise RepositoryError("This scan can no longer be cancelled.", 409)
            control, future = self.tasks[scan_id]
            job.update(state="cancelling", message="Stopping the scan and cleaning up temporary files.")
            control.cancelled.set()
        future.cancel()

    def status(self, scan_id, owner=None):
        with self.lock:
            job = self.jobs.get(scan_id)
            return dict(job) if job and (owner is None or job["owner"] == owner) else None

    def recent_result(self, scan_id, owner=None):
        job = self.status(scan_id, owner)
        return job.get("result") if job else None

    def _fail(self, scan_id, error):
        self._update(scan_id, state="failed", message=str(error), error_status=error.status)
        if self.cloud:
            try:
                self.database.fail_job(scan_id, str(error), error.status)
            except CloudStorageError:
                LOGGER.warning("Could not persist failure for scan %s", scan_id)

    def _run(self, scan_id, request, control):
        start = time.monotonic()
        token = active_scan.set(control)
        try:
            control.begin()
            control.check()
            snapshot_name = "the pinned commit" if request.commit else "the default-branch snapshot"
            self._update(scan_id, state="cloning", message=f"Fetching {snapshot_name} from GitHub.")
            snapshot = (GitHubService.snapshot(request.repo_url, request.commit) if request.commit else
                        GitHubService.snapshot(request.repo_url))
            with snapshot as (root, repository_name, metadata):
                inventory = describe_repository(root)
                self._update(scan_id, state="scanning", message="Running applicable scanners.")
                finished = []

                def on_scanner(status):
                    finished.append(status)
                    self._update(scan_id, scanners=finished.copy())

                report = ScannerOrchestrator(root).run_all(inventory, on_scanner)
            control.check()
            self._update(scan_id, state="reporting", message="Scoring coverage and saving scan results.")
            health = HealthScoreEngine.calculate_score(
                report["findings"], report["scanners"], omitted_files=metadata["omitted_files"],
                has_source=report["has_source"], unsupported_languages=report["unsupported_languages"],
            )
            summary, ai_status, ai_message = self.ai.generate_executive_summary(health)
            result = {
                "id": scan_id, "repo_url": request.repo_url, "repo_name": repository_name,
                "user_id": request.user_id, "status": "complete" if health["grade"] else "incomplete",
                "health_score": health.pop("score"), "findings": report["findings"], "scanners": report["scanners"],
                "repository": {**metadata, "files": inventory["files"], "languages": inventory["languages"],
                               "unsupported_languages": report["unsupported_languages"]},
                "ai_summary": summary, "ai_status": ai_status, "ai_message": ai_message,
                "scanned_at": datetime.now(UTC).isoformat(), "duration": round(time.monotonic() - start, 3), **health,
            }
            if self.cloud:
                result["persistence"] = {"local": "disabled", "appwrite": "success", "message": "Saved to Appwrite."}
                result = ScanResult.model_validate(result).model_dump(mode="json")
                self.database.save(result)
                self._update(scan_id, state="finished", message="The scan report is ready.")
            else:
                mirror_status, mirror_message = self.appwrite.save_scan(result)
                result["persistence"] = {"local": "saved", "appwrite": mirror_status, "message": mirror_message}
                result = ScanResult.model_validate(result).model_dump(mode="json")
                try:
                    self.database.save(result)
                    self._update(scan_id, state="finished", message="The scan report is ready.")
                except (OSError, sqlite3.Error):
                    result["persistence"].update(local="failed")
                    LOGGER.warning("Local scan persistence unavailable")
                    self._update(scan_id, state="finished", message="The scan report is ready.", result=result)
            return result
        except ScanInterrupted as error:
            failure = (RepositoryError("The scan was cancelled.", 409) if error.reason == "cancelled" else
                       RepositoryError("The scan exceeded its execution deadline.", 504))
            self._fail(scan_id, failure)
            raise failure from error
        except RepositoryError as error:
            self._fail(scan_id, error)
            raise
        except CloudPublicationError as error:
            failure = RepositoryError("Appwrite could not confirm the report. Refresh history before retrying.", 503)
            # A lost response may follow a successful write. Preserve the completed index if it exists.
            try:
                stored = self.database.state(scan_id, request.user_id)
            except CloudStorageError:
                stored = None
            if stored and stored["state"] == "finished":
                self._update(scan_id, state="finished", message="The scan report is ready.")
                return result
            self._update(scan_id, state="failed", message=str(failure), error_status=failure.status)
            raise failure from error
        except CloudStorageError as error:
            failure = RepositoryError("The scan could not be saved in Appwrite. Check storage and retry.", 503)
            self._fail(scan_id, failure)
            raise failure from error
        except Exception as error:
            LOGGER.error("Scan %s stopped with %s", scan_id, type(error).__name__)
            failure = RepositoryError("An internal scan error occurred. Retry or check the API logs.", 500)
            self._fail(scan_id, failure)
            raise failure from error
        finally:
            active_scan.reset(token)
