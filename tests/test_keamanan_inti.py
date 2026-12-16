"""Tes modul keamanan inti: validasi target (SSRF), rate limit, kontrol akses token, skor."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import app.config as cfg
from app import security
from app.access import is_local_request
from app.main import app
from app.scoring import grade_from_score, score_from_counts

TOKEN = "token-khusus-tes"


def _addrinfo(*ips):
    return [(2, 1, 6, "", (ip, 0)) for ip in ips]


# ---- validate_target -------------------------------------------------------

@pytest.mark.parametrize("bad", ["", "   ", "-oN /tmp/x", "http://", "exa mple.com", "a" * 300, "ftp://x.com/;rm -rf"])
def test_target_format_salah_ditolak(bad):
    with pytest.raises(HTTPException) as exc:
        security.validate_target(bad)
    assert exc.value.status_code == 400


def test_target_publik_diterima(monkeypatch):
    monkeypatch.setattr(cfg, "ALLOW_LOCAL_LAB", False)
    with patch("socket.getaddrinfo", return_value=_addrinfo("93.184.216.34")):
        assert security.validate_target("https://example.com/path") == "https://example.com/path"


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.10", "172.16.0.1", "169.254.169.254", "::1", "fe80::1%eth0"])
def test_target_internal_diblokir_bila_lab_mati(monkeypatch, ip):
    monkeypatch.setattr(cfg, "ALLOW_LOCAL_LAB", False)
    with patch("socket.getaddrinfo", return_value=_addrinfo(ip)):
        with pytest.raises(HTTPException) as exc:
            security.validate_target("target.test")
    assert exc.value.status_code == 403


def test_target_dengan_satu_ip_internal_diantara_publik_tetap_diblokir(monkeypatch):
    """DNS yang mengembalikan campuran IP publik+internal harus ditolak."""
    monkeypatch.setattr(cfg, "ALLOW_LOCAL_LAB", False)
    with patch("socket.getaddrinfo", return_value=_addrinfo("93.184.216.34", "10.0.0.1")):
        with pytest.raises(HTTPException) as exc:
            security.validate_target("campur.test")
    assert exc.value.status_code == 403


def test_target_internal_diizinkan_bila_lab_hidup(monkeypatch):
    monkeypatch.setattr(cfg, "ALLOW_LOCAL_LAB", True)
    with patch("socket.getaddrinfo", return_value=_addrinfo("127.0.0.1")):
        assert security.validate_target("localhost:8080") == "localhost:8080"


def test_target_dns_gagal_ditolak():
    import socket
    with patch("socket.getaddrinfo", side_effect=socket.gaierror):
        with pytest.raises(HTTPException) as exc:
            security.validate_target("tidak-ada.invalid")
    assert exc.value.status_code == 400


def test_extract_hostname():
    assert security.extract_hostname("https://Example.COM:8443/a?b=1") == "example.com"
    assert security.extract_hostname("example.com.") == "example.com"


# ---- rate limit ------------------------------------------------------------

def test_rate_limit_memblokir_setelah_batas(monkeypatch):
    monkeypatch.setattr(cfg, "RATE_LIMIT_MAX_REQUESTS", 2)
    monkeypatch.setattr(cfg, "RATE_LIMIT_WINDOW_SECONDS", 60)
    security._rate_buckets.clear()
    req = SimpleNamespace(client=SimpleNamespace(host="203.0.113.9"))
    security.enforce_rate_limit(req)
    security.enforce_rate_limit(req)
    with pytest.raises(HTTPException) as exc:
        security.enforce_rate_limit(req)
    assert exc.value.status_code == 429
    # IP lain tidak terpengaruh
    security.enforce_rate_limit(SimpleNamespace(client=SimpleNamespace(host="203.0.113.10")))
    security._rate_buckets.clear()


# ---- kontrol akses ---------------------------------------------------------

def _req(client_ip="127.0.0.1", host="127.0.0.1", headers=None):
    return SimpleNamespace(headers=headers or {}, client=SimpleNamespace(host=client_ip), url=SimpleNamespace(hostname=host))


def test_lokal_murni_dianggap_lokal():
    assert is_local_request(_req()) is True
    assert is_local_request(_req(client_ip="::1", host="localhost")) is True


@pytest.mark.parametrize("kwargs", [
    {"client_ip": "10.0.0.5"},                                  # bukan loopback
    {"host": "evil.example"},                                   # DNS rebinding
    {"headers": {"x-forwarded-for": "1.2.3.4"}},                # lewat proxy
    {"headers": {"forwarded": "for=1.2.3.4"}},
])
def test_bukan_lokal(kwargs):
    assert is_local_request(_req(**kwargs)) is False


def _remote():
    return TestClient(app, client=("10.0.0.5", 50000), base_url="http://scanner.test", follow_redirects=False)


def test_akses_remote_tanpa_token_ditolak():
    with _remote() as c:
        assert c.get("/api/config").status_code == 401


def test_akses_remote_token_salah_ditolak():
    with _remote() as c:
        assert c.get("/api/config", headers={"x-access-token": "salah"}).status_code == 401
        assert c.get("/", params={"token": "salah"}).status_code == 401


def test_akses_remote_token_benar_lewat_header():
    with _remote() as c:
        assert c.get("/api/config", headers={"x-access-token": TOKEN}).status_code == 200


def test_token_di_url_dialihkan_dan_disimpan_di_cookie_httponly():
    with _remote() as c:
        r = c.get("/", params={"token": TOKEN})
    assert r.status_code == 303
    assert "token=" not in r.headers["location"]
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_header_keamanan_dashboard_terpasang():
    with TestClient(app) as c:
        h = c.get("/api/config").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in h["content-security-policy"]


# ---- skor ------------------------------------------------------------------

def test_skor_dan_nilai():
    assert score_from_counts(0, 0, 0, 0) == 100
    assert score_from_counts(1, 0, 0, 0) == 75
    assert score_from_counts(0, 1, 1, 1) == 100 - 15 - 7 - 2
    assert score_from_counts(10, 10, 10, 10) == 0  # tidak pernah negatif


@pytest.mark.parametrize("score,grade", [(100, "A+"), (97, "A+"), (96, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"), (65, "C"), (64, "D"), (50, "D"), (49, "F"), (0, "F")])
def test_batas_nilai_huruf(score, grade):
    assert grade_from_score(score) == grade
