"""Uji API lokal (tanpa login): riwayat, hapus, ganti mode, format waktu UTC, job menggantung."""
import uuid

import pytest
from fastapi.testclient import TestClient

import app.config as cfg
from app.database import SessionLocal
from app.main import _mark_stale_jobs, app
from app.models import ScanFinding, ScanJob


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "REPORTS_ROOT", tmp_path / "reports")
    (tmp_path / "reports").mkdir()
    with TestClient(app) as c:
        yield c


def _make_job(status="completed", with_report=True):
    job_id = str(uuid.uuid4())
    db = SessionLocal()
    try:
        report_dir = cfg.REPORTS_ROOT / job_id
        report_dir.mkdir(parents=True, exist_ok=True)
        html = report_dir / "laporan.html"
        html.write_text("<html></html>")
        db.add(ScanJob(
            id=job_id, target="example.com", mode="fast", builtin_only=True,
            status=status, total_findings=1, medium_count=1,
            report_html_path=str(html) if with_report else None,
        ))
        db.add(ScanFinding(job_id=job_id, severity="MEDIUM", module="Header", detail="x"))
        db.commit()
    finally:
        db.close()
    return job_id


def test_config_endpoint_default_lokal(client):
    r = client.get("/api/config")
    assert r.status_code == 200
    body = r.json()
    assert body["safe_academic_mode"] is False
    assert body["allow_local_lab"] is True
    assert body["allow_mode_switch"] is True


def test_ganti_mode_langsung(client):
    r = client.post("/api/config/mode", json={"safe_academic_mode": True})
    assert r.status_code == 200 and r.json()["safe_academic_mode"] is True
    r2 = client.post("/api/config/mode", json={"safe_academic_mode": False})
    assert r2.status_code == 200 and r2.json()["safe_academic_mode"] is False


def test_hapus_satu_riwayat_beserta_laporan(client):
    job_id = _make_job()
    report_dir = cfg.REPORTS_ROOT / job_id
    assert report_dir.exists()

    r = client.delete(f"/api/scans/{job_id}")
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert not report_dir.exists()
    assert client.get(f"/api/scans/{job_id}").status_code == 404


def test_hapus_semua_melewati_yang_aktif(client):
    done_id = _make_job(status="completed")
    run_id = _make_job(status="running")
    r = client.delete("/api/scans")
    assert r.status_code == 200
    assert r.json()["deleted"] >= 1
    assert r.json()["skipped_active"] >= 1
    assert client.get(f"/api/scans/{done_id}").status_code == 404
    assert client.get(f"/api/scans/{run_id}").status_code == 200


def test_format_waktu_utc_dan_stale_job(client):
    jid = _make_job(status="running", with_report=False)
    detail = client.get(f"/api/scans/{jid}").json()
    assert detail["created_at"].endswith("Z")
    assert _mark_stale_jobs() >= 1
    detail2 = client.get(f"/api/scans/{jid}").json()
    assert detail2["status"] == "failed"
