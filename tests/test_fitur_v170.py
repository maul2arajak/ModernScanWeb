"""Uji v1.7.0: WAF/CDN, header usang, email terbuka, enumerasi pengguna WP, tracker, cloaking, OSV, CWE, SARIF."""
import json
from email.message import Message
from unittest.mock import patch

from engine import checks, osv
from engine.checks.http_headers import deteksi_waf_cdn
from engine.cwe import cwe_untuk
from engine.http_client import Resp
from engine.katalog import anotasi_temuan, rangkum_kategori
from engine.sarif import ke_sarif


def _h(**kv):
    m = Message()
    for k, v in kv.items():
        m[k.replace("_", "-")] = v
    return m


def _basics(body="<html></html>", **hdr):
    resp = Resp(200, _h(**hdr), body, "https://situs.test/")
    with patch("engine.checks.http_headers.fetch_url", return_value=resp):
        return checks.check_http_basics("situs.test", "https://situs.test/")


# ---------- WAF/CDN & header usang ----------
def test_waf_cdn_terdeteksi_dari_header():
    assert deteksi_waf_cdn(_h(Server="cloudflare", CF_Ray="abc"), []) == ["Cloudflare"]
    assert "AWS CloudFront" in deteksi_waf_cdn(_h(X_Amz_Cf_Id="x"), [])
    assert "Imperva Incapsula" in deteksi_waf_cdn(_h(), ["visid_incap_1=abc"])
    assert deteksi_waf_cdn(_h(Server="nginx"), []) == []


def test_tanpa_waf_menjadi_temuan_info_dan_dengan_waf_tidak():
    tanpa = _basics(Server="nginx")
    assert any("Tidak terdeteksi WAF/CDN" in f["detail"] and f["severity"] == "INFO" for f in tanpa["findings"])
    dengan = _basics(Server="cloudflare", CF_Ray="x")
    assert not any("WAF/CDN" in f["detail"] for f in dengan["findings"])
    assert "[WAF/CDN] Cloudflare" in dengan["output"]


def test_header_usang_dilaporkan():
    res = _basics(Server="cloudflare", X_XSS_Protection="1; mode=block", Feature_Policy="camera 'none'")
    usang = [f["detail"] for f in res["findings"] if "Header keamanan usang" in f["detail"]]
    assert len(usang) == 2


def test_feature_policy_tidak_mengacaukan_tes_permissions_policy():
    res = _basics(Server="cloudflare", CF_Ray="x", Feature_Policy="camera 'none'", Permissions_Policy="camera=()")
    cats = rangkum_kategori([res], res["findings"])
    hdr = next(c for c in cats if c["id"] == "header")
    perm = next(t for t in hdr["tes"] if t["id"] == "hdr-permissions")
    assert perm["status"] == "lulus"
    usang = next(t for t in hdr["tes"] if t["id"] == "hdr-usang")
    assert usang["status"] == "informasi"


# ---------- email terbuka, enumerasi WP ----------
def _software(body, users_json=None, status=200):
    def fake(url, **kw):
        if "wp-json/wp/v2/users" in url:
            return Resp(status, _h(), users_json or "", url)
        return Resp(200, _h(), body, "https://situs.test/")
    with patch("engine.checks.software.fetch_url", side_effect=fake):
        return checks.check_software_versions("situs.test", "https://situs.test/")


def test_email_terbuka_terdeteksi_dan_placeholder_diabaikan():
    res = _software("<p>Hubungi admin@toko.id</p><img src=logo@2x.png><i>you@example.com</i>")
    d = [f["detail"] for f in res["findings"] if "Alamat email terbuka" in f["detail"]]
    assert len(d) == 1 and "admin@toko.id" in d[0] and "example.com" not in d[0]


def test_enumerasi_pengguna_wordpress():
    body = '<link href="/wp-content/themes/a.css">'
    res = _software(body, users_json='[{"id":1,"slug":"admin"},{"id":2,"slug":"editor"}]')
    f = [x for x in res["findings"] if "dienumerasi" in x["detail"]]
    assert f and "admin" in f[0]["detail"] and "editor" in f[0]["detail"]
    assert f[0]["severity"] == "INFO"  # penalti sudah dihitung modul file sensitif (anti skor ganda)
    tertutup = _software(body, users_json='{"code":"rest_forbidden"}', status=401)
    assert not any("dienumerasi" in x["detail"] for x in tertutup["findings"])


def test_situs_non_wordpress_tidak_diprobe_endpoint_pengguna():
    dipanggil = []

    def fake(url, **kw):
        dipanggil.append(url)
        return Resp(200, _h(), "<html>halo</html>", "https://situs.test/")
    with patch("engine.checks.software.fetch_url", side_effect=fake):
        checks.check_software_versions("situs.test", "https://situs.test/")
    assert not any("wp-json" in u for u in dipanggil)


# ---------- tracker ----------
def _compliance(body):
    resp = Resp(200, _h(), body, "https://situs.test/")
    with patch("engine.checks.compliance.fetch_url", return_value=resp):
        return checks.check_compliance_indicators("https://situs.test/", "https")


def test_tracker_tanpa_persetujuan_menjadi_temuan():
    res = _compliance('<script src="https://www.google-analytics.com/a.js"></script>'
                      '<script src="https://connect.facebook.net/x.js"></script>')
    f = [x for x in res["findings"] if "pelacak pihak ketiga" in x["detail"]]
    assert f and "Google Analytics" in f[0]["detail"] and "Meta Pixel" in f[0]["detail"]


def test_tracker_dengan_banner_persetujuan_tidak_dilaporkan():
    res = _compliance('<div class="cookie-consent"></div><script src="https://www.google-analytics.com/a.js"></script>')
    assert not any("pelacak pihak ketiga" in x["detail"] for x in res["findings"])


# ---------- cloaking ----------
def _cloak(browser, bot):
    resps = iter([browser, bot])
    with patch("engine.checks.cloaking.fetch_url", side_effect=lambda *a, **k: next(resps)):
        return checks.check_cloaking_googlebot("https://situs.test/")


def test_403_untuk_googlebot_palsu_hanya_informasi():
    res = _cloak(Resp(200, _h(), "<html><h1>Hai</h1></html>", "https://situs.test/"),
                 Resp(403, _h(), "Forbidden", "https://situs.test/"))
    f = [x for x in res["findings"] if "Respons berbeda" in x["detail"]]
    assert f and f[0]["severity"] == "INFO"


def test_status_berbeda_selain_penolakan_waf_tetap_medium():
    res = _cloak(Resp(200, _h(), "<html>a</html>", "https://situs.test/"),
                 Resp(500, _h(), "err", "https://situs.test/"))
    f = [x for x in res["findings"] if "Respons berbeda" in x["detail"]]
    assert f and f[0]["severity"] == "MEDIUM"


def test_h1_berbeda_dan_kata_berbeda_terdeteksi():
    kata = " ".join(["kata"] * 400)
    res = _cloak(Resp(200, _h(), f"<title>T</title><h1>Toko Baju</h1><p>{kata}</p>", "https://situs.test/"),
                 Resp(200, _h(), "<title>T</title><h1>Judi Online</h1><p>sedikit</p>", "https://situs.test/"))
    d = " | ".join(x["detail"] for x in res["findings"])
    assert "H1 berbeda" in d and "Jumlah kata" in d
    assert "Selisih kata" in res["output"]


# ---------- OSV ----------
def test_osv_nonaktif_mengembalikan_none(monkeypatch):
    monkeypatch.setenv("MODERNSCAN_OSV", "0")
    assert osv.cari_kerentanan("jquery", "1.0.0") is None


def test_pustaka_memakai_hasil_osv_bila_tersedia():
    html = '<script src="https://cdn.test/jquery-1.12.4.min.js"></script>'
    palsu = [{"id": "GHSA-xxxx", "alias": ["CVE-2020-11022"], "ringkasan": "xss", "severity": "HIGH", "cwe": ["CWE-79"]}]
    with patch("engine.checks.software.osv.cari_kerentanan", return_value=palsu):
        res = _software(html)
    f = [x for x in res["findings"] if x["detail"].startswith("Pustaka usang")]
    assert f and f[0]["severity"] == "HIGH" and "CVE-2020-11022" in f[0]["detail"] and f[0]["cwe"] == "CWE-79"


def test_pustaka_jatuh_ke_tabel_bawaan_bila_osv_gagal():
    html = '<script src="https://cdn.test/jquery-1.12.4.min.js"></script>'
    with patch("engine.checks.software.osv.cari_kerentanan", return_value=None):
        res = _software(html)
    f = [x for x in res["findings"] if x["detail"].startswith("Pustaka usang")]
    assert f and f[0]["severity"] == "MEDIUM"


# ---------- CWE & SARIF ----------
def test_cwe_dipetakan_per_tes():
    fs = anotasi_temuan([{"severity": "LOW", "module": checks.http_headers.M_HTTP,
                          "detail": "Cookie 'sid' lemah: No HttpOnly"}])
    assert fs[0]["cwe"] == "CWE-1004"
    assert cwe_untuk({"test_id": None, "detail": "Kemungkinan SQL Injection pada parameter id"}) == "CWE-89"
    assert cwe_untuk({"test_id": "cl-status", "detail": "x"}) is None


def test_sarif_valid_secara_struktur():
    fs = [{"severity": "HIGH", "module": checks.http_headers.M_HTTP, "detail": "Cookie 'sid' lemah: No HttpOnly",
           "fix": "Set HttpOnly"},
          {"severity": "INFO", "module": "Modul Lain", "detail": "catatan"}]
    anotasi_temuan(fs)
    doc = ke_sarif("https://situs.test", fs)
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "ModernScanWeb"
    assert [r["level"] for r in run["results"]] == ["error", "note"]
    ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in ids for r in run["results"])
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "ck-httponly")
    assert "external/cwe/cwe-1004" in rule["properties"]["tags"]
    json.dumps(doc)  # harus bisa diserialisasi


# ---------- TLS ----------
def test_forward_secrecy():
    from engine.checks.tls import _forward_secrecy
    assert _forward_secrecy("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256))
    assert _forward_secrecy("TLSv1.2", ("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128))
    assert not _forward_secrecy("TLSv1.2", ("AES128-SHA", "TLSv1.2", 128))


# ---------- API ----------
def test_endpoint_export_sarif():
    import uuid
    from fastapi.testclient import TestClient
    from app.database import SessionLocal
    from app.main import app
    from app.models import ScanFinding, ScanJob

    jid = str(uuid.uuid4())
    db = SessionLocal()
    try:
        db.add(ScanJob(id=jid, target="https://situs.test", mode="fast", builtin_only=True, status="completed",
                       total_findings=1, medium_count=1))
        db.add(ScanFinding(job_id=jid, severity="MEDIUM", module=checks.http_headers.M_HTTP,
                           detail="Header keamanan hilang: Content-Security-Policy", recommendation="Tambah CSP"))
        db.commit()
    finally:
        db.close()
    with TestClient(app) as c:
        r = c.get(f"/api/scans/{jid}/export.sarif")
    assert r.status_code == 200, r.text
    hasil = r.json()["runs"][0]["results"][0]
    assert hasil["ruleId"] == "hdr-csp" and hasil["level"] == "warning"
