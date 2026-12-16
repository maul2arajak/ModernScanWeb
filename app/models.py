"""Struktur tabel database lokal (SQLite): riwayat scan dan daftar temuan."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(String(36), primary_key=True, index=True)
    target = Column(String(255), nullable=False)
    mode = Column(String(20), nullable=False, default="fast")
    builtin_only = Column(Boolean, nullable=False, default=False)
    status = Column(String(20), nullable=False, default="queued", index=True)
    return_code = Column(Integer, nullable=True)

    total_findings = Column(Integer, nullable=False, default=0)
    critical_count = Column(Integer, nullable=False, default=0)
    high_count = Column(Integer, nullable=False, default=0)
    medium_count = Column(Integer, nullable=False, default=0)
    low_count = Column(Integer, nullable=False, default=0)
    info_count = Column(Integer, nullable=False, default=0)

    raw_output = Column(Text, default="")
    incomplete_modules = Column(Text, default="")
    error_output = Column(Text, default="")
    report_json_path = Column(String(255), nullable=True)
    report_html_path = Column(String(255), nullable=True)

    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    findings = relationship("ScanFinding", back_populates="job", cascade="all, delete-orphan")


class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)
    module = Column(String(120), nullable=False)
    detail = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    job = relationship("ScanJob", back_populates="findings")
