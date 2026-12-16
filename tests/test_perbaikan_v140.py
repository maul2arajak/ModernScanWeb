"""Tes regresi untuk perbaikan 1.4.0."""
import json
import sqlite3
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

import app.config as cfg
import app.database as database
from app.main import app
from app.scanner import _coverage_gaps
from engine import http_client, runner


def test_target_mati_exit_2_tanpa_opsi_fail_on(tmp_path):
    with pytest.raises(SystemExit) as exc:
        runner.main(["https://127.0.0.1:1", "--builtin-only", "--no-dns", "--timeout", "1",
                     "-f", "all", "-o", str(tmp_path)])
    assert exc.value.code == 2
    html = next(tmp_path.glob("report_*.html")).read_text(encoding="utf-8")
    assert "BUKAN tanda aman" in html
    assert not (tmp_path / "partial.json").exists()


def test_hasil_sebagian_tersimpan(tmp_path):
    save = runner.partial_saver(str(tmp_path))
    save({"name": "a", "status": "OK", "findings": [{"severity": "LOW", "module": "a", "detail": "d"}]})
    data = json.loads((tmp_path / "partial.json").read_text(encoding="utf-8"))
    assert data["findings"][0]["detail"] == "d"


def test_daftar_pemeriksaan_tidak_lengkap(tmp_path):
    path = tmp_path / "report_x.json"
    path.write_text(json.dumps({"modules": [
        {"name": "nmap", "status": "SKIPPED"},
        {"name": "ssl", "status": "ERROR"},
        {"name": "http", "status": "OK", "http_status": 403},
        {"name": "ok", "status": "OK", "http_status": 200},
    ]}), encoding="utf-8")
    gaps = _coverage_gaps(path)
    assert len(gaps) == 3 and "HTTP 403" in gaps[2]


def test_perangkat_lain_wajib_token():
    with TestClient(app, base_url="http://192.168.1.5", client=("192.168.1.9", 4000)) as c:
        assert c.get("/api/scans").status_code == 401
        assert c.delete("/api/scans").status_code == 401
        assert c.get("/?token=salah").status_code == 401
        r = c.get("/?token=token-khusus-tes", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/"
        assert c.get("/api/scans").status_code == 200  # cookie tersimpan


def test_lokal_bebas_tapi_host_asing_dan_proxy_ditolak():
    with TestClient(app) as c:
        assert c.get("/api/config").status_code == 200
        assert c.get("/api/config", headers={"Host": "evil.example"}).status_code == 401
        assert c.get("/api/config", headers={"X-Forwarded-For": "8.8.8.8"}).status_code == 401


def test_redirect_ke_internal_diblokir(monkeypatch):
    monkeypatch.setenv("ALLOW_LOCAL_LAB", "false")
    handler = http_client._GuardRedirect()
    with pytest.raises(Exception, match="internal"):
        handler.redirect_request(None, None, 302, "", {}, "http://127.0.0.1/metadata")
    with patch.object(http_client, "_local_lab_allowed", return_value=True):
        http_client.guard_url("http://127.0.0.1/")


def test_database_lama_dimigrasi(tmp_path, monkeypatch):
    path = tmp_path / "lama.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE scan_jobs (id VARCHAR(36) PRIMARY KEY)")
    monkeypatch.setattr(database, "engine", create_engine(f"sqlite:///{path}"))
    database.init_db()
    database.init_db()
    with sqlite3.connect(path) as db:
        assert "incomplete_modules" in [r[1] for r in db.execute("PRAGMA table_info(scan_jobs)")]


def test_batas_waktu_default():
    assert cfg.SCAN_TIMEOUT_SECONDS >= 900


def test_pemeriksaan_tls_tidak_error_karena_import_hilang():
    from engine.checks import tls as cek_pasif

    assert callable(cek_pasif._insecure_ctx)
    assert cek_pasif._try_legacy_tls("127.0.0.1", 1, 1, cek_pasif.ssl.TLSVersion.TLSv1_2) is False
