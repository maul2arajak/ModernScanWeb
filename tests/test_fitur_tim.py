"""Uji skor 0-100, nilai A-F, perbandingan scan (diff), dan ekspor CSV aman."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import app.config as cfg
from app.database import SessionLocal
from app.main import app
from app.models import ScanFinding, ScanJob
from app.scoring import grade_from_score, score_from_counts


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "REPORTS_ROOT", tmp_path)
    with TestClient(app) as c:
        yield c


def _job(target, findings, minutes_ago, **counts):
    jid = str(uuid.uuid4())
    db = SessionLocal()
    try:
        db.add(ScanJob(
            id=jid, target=target, mode="fast", builtin_only=True,
            status="completed", total_findings=len(findings),
            created_at=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago), **counts,
        ))
        for sev, module, detail in findings:
            db.add(ScanFinding(job_id=jid, severity=sev, module=module, detail=detail))
        db.commit()
    finally:
        db.close()
    return jid


def test_skor_dan_nilai_huruf():
    assert score_from_counts(0, 0, 0, 0) == 100
    assert score_from_counts(1, 1, 1, 1) == 100 - 25 - 15 - 7 - 2
    assert score_from_counts(10, 0, 0, 0) == 0
    assert [grade_from_score(x) for x in (95, 85, 70, 55, 10)] == ["A", "B", "C", "D", "F"]


def test_api_mengirim_skor_hanya_untuk_scan_selesai(client):
    jid = _job("skor.example", [("MEDIUM", "Header", "a")], 5, medium_count=1)
    data = client.get(f"/api/scans/{jid}").json()
    assert data["score"] == 93 and data["grade"] == "A"

    db = SessionLocal()
    try:
        j = db.query(ScanJob).filter(ScanJob.id == jid).first()
        j.status = "failed"
        db.commit()
    finally:
        db.close()
    data = client.get(f"/api/scans/{jid}").json()
    assert data["score"] is None and data["grade"] is None


def test_perbandingan_dan_ekspor_csv(client):
    target = f"cmp-{uuid.uuid4().hex[:6]}.example"
    _job(target, [("HIGH", "TLS", "TLS 1.0 aktif"), ("MEDIUM", "Header", "CSP hilang")],
         30, high_count=1, medium_count=1)
    baru = _job(target, [("MEDIUM", "Header", "CSP hilang"), ("LOW", "CSV", "=cmd|' /C calc'!A0")],
                5, medium_count=1, low_count=1)

    cmp = client.get(f"/api/scans/{baru}/compare").json()
    assert cmp["has_previous"] is True
    assert len(cmp["fixed"]) == 1
    assert len(cmp["new"]) == 1
    assert cmp["score_delta"] > 0

    csv_resp = client.get(f"/api/scans/{baru}/export.csv")
    assert csv_resp.status_code == 200
    assert "'=cmd|" in csv_resp.text  # terlindungi dari CSV injection
