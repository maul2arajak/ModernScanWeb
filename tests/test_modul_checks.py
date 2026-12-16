"""Tes paket engine.checks: struktur modul, anti skor ganda, dan pemeriksaan header baru."""
from email.message import Message
from unittest.mock import patch

import pytest

from app.scoring import score_from_counts
from engine import checks
from engine.http_client import Resp


def _headers(**kv):
    m = Message()
    for k, v in kv.items():
        m[k.replace("_", "-")] = v
    return m


def _counts(findings):
    c = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        if f["severity"] in c:
            c[f["severity"]] += 1
    return c


def test_paket_mengekspor_semua_pemeriksaan():
    for name in checks.__all__:
        assert callable(getattr(checks, name))
    assert len(checks.__all__) == 16


def test_shim_lama_masih_bisa_diimpor():
    from engine import cek_pasif
    assert cek_pasif.check_http_basics is checks.check_http_basics


def test_http_tanpa_tls_dihukum_sekali_saja():
    """Akar masalah 'tanpa HTTPS' hanya boleh menambah penalti di modul TLS, bukan di kepatuhan."""
    html = "<html><body>halo</body></html>"
    resp = Resp(200, _headers(), html, "http://situs.test/")
    with patch("engine.checks.compliance.fetch_url", return_value=resp):
        comp = checks.check_compliance_indicators("http://situs.test/", "http")
    tls = checks.check_ssl_tls("situs.test", 80, "http")
    all_findings = comp["findings"] + tls["findings"]
    c = _counts(all_findings)
    assert c["HIGH"] == 0 and c["MEDIUM"] == 1
    assert score_from_counts(c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"]) == 93


def test_mixed_content_tidak_dihitung_di_dua_modul():
    html = '<html><script src="http://cdn.test/a.js"></script></html>'
    resp = Resp(200, _headers(), html, "https://situs.test/")
    with patch("engine.checks.http_headers.fetch_url", return_value=resp):
        res = checks.check_http_basics("situs.test", "https://situs.test/")
    assert not any("Mixed content" in f["detail"] for f in res["findings"])
    with patch("engine.checks.forms.fetch_url", return_value=resp):
        forms = checks.check_forms_mixed_ratelimit("https://situs.test/")
    assert any("Mixed Content aktif" in f["detail"] for f in forms["findings"])


def _basics(**hdr):
    resp = Resp(200, _headers(**hdr), "<html></html>", "https://situs.test/")
    with patch("engine.checks.http_headers.fetch_url", return_value=resp):
        return checks.check_http_basics("situs.test", "https://situs.test/")


def test_referrer_dan_permissions_policy_kini_menjadi_temuan():
    details = {f["detail"]: f["severity"] for f in _basics()["findings"]}
    assert details["Header keamanan hilang: Referrer-Policy"] == "LOW"
    assert details["Header Permissions-Policy tidak diset"] == "INFO"


def test_header_lengkap_tidak_menghasilkan_temuan_header():
    res = _basics(
        Strict_Transport_Security="max-age=31536000",
        Content_Security_Policy="default-src 'self'",
        X_Frame_Options="DENY",
        X_Content_Type_Options="nosniff",
        Referrer_Policy="no-referrer",
        Permissions_Policy="camera=()",
    )
    assert res["status"] == "OK"
    # Satu-satunya temuan yang wajar adalah saran WAF/CDN (header dummy tidak menyertakan CDN).
    assert [f for f in res["findings"] if "WAF/CDN" not in f["detail"]] == []


@pytest.mark.parametrize("csp,flagged", [
    ("default-src *", True),
    ("script-src 'self' https:", True),
    ("script-src 'self' data:", True),
    ("default-src 'self'; img-src *", False),   # wildcard hanya untuk gambar: wajar
    ("script-src 'self' https://cdn.test", False),
])
def test_csp_longgar_terdeteksi(csp, flagged):
    res = _basics(Content_Security_Policy=csp, X_Frame_Options="DENY")
    hit = any("CSP terlalu longgar" in f["detail"] for f in res["findings"])
    assert hit is flagged
