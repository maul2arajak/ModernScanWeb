"""Skema validasi request dan response API (termasuk skor 0-100 & nilai A-F)."""

import json
from datetime import datetime, timezone
from typing import Annotated, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, PlainSerializer, computed_field, field_validator

from app.scoring import grade_from_score, score_from_counts


def _as_utc_iso(dt: datetime) -> str:
    """SQLite tidak menyimpan zona waktu. Tandai sebagai UTC supaya jam di browser benar."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


UTCDateTime = Annotated[datetime, PlainSerializer(_as_utc_iso, return_type=str, when_used="json")]


class ScanCreateRequest(BaseModel):
    target: str = Field(..., min_length=3, max_length=255)
    mode: Literal["fast", "web", "sqlmap", "full", "teliti"] = "fast"
    builtin_only: bool = False
    authorized: bool = False
    no_dns: bool = False


class FindingResponse(BaseModel):
    id: int
    severity: str
    module: str
    detail: str
    recommendation: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class ScanSummaryResponse(BaseModel):
    id: str
    target: str
    mode: str
    builtin_only: bool
    status: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    created_at: UTCDateTime
    started_at: Optional[UTCDateTime] = None
    finished_at: Optional[UTCDateTime] = None
    incomplete_modules: List[str] = []

    model_config = ConfigDict(from_attributes=True)

    @field_validator("incomplete_modules", mode="before")
    @classmethod
    def _decode_gaps(cls, value):
        if isinstance(value, list):
            return value
        try:
            return json.loads(value) if value else []
        except ValueError:
            return []

    @computed_field
    @property
    def score(self) -> Optional[int]:
        """Skor hanya berarti kalau scan selesai."""
        if self.status != "completed":
            return None
        return score_from_counts(self.critical_count, self.high_count, self.medium_count, self.low_count)

    @computed_field
    @property
    def grade(self) -> Optional[str]:
        return None if self.score is None else grade_from_score(self.score)


class ScanDetailResponse(ScanSummaryResponse):
    return_code: Optional[int] = None
    raw_output: str = ""
    error_output: str = ""
    has_html_report: bool = False
    has_json_report: bool = False
    findings: List[FindingResponse] = []


class DeleteResultResponse(BaseModel):
    deleted: int
    skipped_active: int = 0
