from typing import Literal

from pydantic import BaseModel, Field, field_validator

from services.github_service import validate_github_url


class ScanRequest(BaseModel):
    repo_url: str = Field(max_length=200)
    user_id: str = Field(default="guest", max_length=80, pattern=r"^[a-zA-Z0-9_.-]+$")
    commit: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}$")

    @field_validator("repo_url")
    @classmethod
    def validate_url(cls, value):
        return validate_github_url(value)


class Finding(BaseModel):
    id: str
    scanner: str
    sources: list[str]
    severity: Literal["critical", "high", "medium", "low", "informational"]
    category: Literal["security", "secrets", "dependency", "complexity"]
    title: str
    description: str
    file_path: str | None = None
    line_number: int | None = None
    column_number: int | None = None
    end_line_number: int | None = None
    end_column_number: int | None = None
    rule_id: str | None = None
    rule_ids: list[str]
    fingerprint: str | None = None
    remediation: str | None = None
    confidence: str = "unknown"
    cwe: str | None = None
    package: str | None = None
    version: str | None = None
    fixed_versions: list[str] = Field(default_factory=list)


class ScannerStatus(BaseModel):
    scanner: str
    status: Literal["success", "partial", "failed", "skipped", "unavailable", "timeout"]
    required: bool
    duration: float
    finding_count: int
    targets: int
    exit_code: int | None
    stderr_present: bool
    message: str
    engine: str | None = None


class ScanResult(BaseModel):
    id: str
    status: Literal["complete", "incomplete"]
    repo_url: str
    repo_name: str
    user_id: str = "guest"
    health_score: int | None
    grade: str | None
    findings: list[Finding]
    counts: dict[str, int]
    scanners: list[ScannerStatus]
    coverage: dict[str, int]
    scoring_reasons: list[str]
    scoring_explanation: str
    repository: dict
    ai_summary: str
    ai_status: str
    ai_message: str
    persistence: dict[str, str]
    duration: float
    scanned_at: str
