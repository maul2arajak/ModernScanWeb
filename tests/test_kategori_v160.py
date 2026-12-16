"""Uji v1.6.0: katalog 11 kategori, status tes, modul software/konten eksternal, dan endpoint kategori."""
import json
import uuid
from email.message import Message
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import app.config as cfg
from app.database import SessionLocal
from app.main import app
from app.models import ScanJob
from engine import katalog
from engine.checks import (
    check_cloaking_googlebot,
    check_email_dns,
    check_external_content,
    check_http_basics,
    check_search_exposure,
    check_software_versions,
)
from engine.config import M_HTTP, M_TLS
from engine.http_client import Resp, mk
from engine.skor import grade_from_score


def _headers(*pairs):
    m = Message()
    for k, v in pairs:
        m.add_header(k, v)
    return m


def _modul(name, output="", status="OK", findings=None):
    return {"name": name, "status": status, "duration": 0.1, "output": output, "findings": findings or []}


# ---------------------------------------------------------------- katalog
def test_ada_12_kategori_dan_tiap_kategori_punya_tes():
    ids = [k[0] for k in katalog.KATEGORI]
    assert len(ids) == 12 and len(set(ids)) == 12
    for kid in ids:
        assert any(t.kategori == kid for t in katalog.TES), kid


def test_id_tes_unik_dan_kategori_valid():
    ids = [t.id for t in katalog.TES]
    assert len(ids) == len(set(ids))
    valid = {k[0] for k in katalog.KATEGORI}
    assert all(t.kategori in valid for t in katalog.TES)


def test_temuan_diberi_kategori_dan_status():
    f = [mk("HIGH", M_TLS, "Sertifikat TLS tidak valid: x"), mk("INFO", M_HTTP, "Header Permissions-Policy tidak diset"),
         mk("LOW", "Nmap Top 100 Ports & Services", "Port terbuka")]
    katalog.anotasi_temuan(f)
    assert (f[0]["category"], f[0]["status"], f[0]["test_id"]) == ("enkripsi", "kritis", "tls-sertifikat")
    assert (f[1]["category"], f[1]["status"]) == ("header", "informasi")
    assert f[2]["category"] == katalog.KATEGORI_LAINNYA


def test_tes_lulus_gagal_dan_dilewati():
    out = "Final URL      : https://a.test/\n[OK]      Content-Security-Policy: default-src 'self'\n"
    mods = [_modul(M_HTTP, out)]
    hasil = {t["id"]: t for t in (h for _, h in katalog.evaluasi_tes(mods, []))}
    assert hasil["hdr-csp"]["status"] == "lulus"
    assert "default-src" in hasil["hdr-csp"]["bukti"]          # bukti diambil dari output modul
    assert hasil["ck-httponly"]["status"] == "dilewati"        # tidak ada cookie -> tidak berlaku, bukan lulus
    assert hasil["tls-sertifikat"]["status"] == "dilewati"     # modul TLS tidak dijalankan


def test_hsts_tidak_berlaku_untuk_http_dan_secure_cookie_tidak_lulus_palsu():
    out = "Final URL      : http://a.test/\n\n[Cookies]\n  [OK]   sid\n"
    hasil = {h["id"]: h for _, h in katalog.evaluasi_tes([_modul(M_HTTP, out)], [])}
    assert hasil["hdr-hsts"]["status"] == "dilewati"
    assert hasil["ck-secure"]["status"] == "dilewati"          # Secure hanya diperiksa di HTTPS
    assert hasil["ck-httponly"]["status"] == "lulus"


def test_modul_error_tidak_pernah_dianggap_lulus():
    hasil = {h["id"]: h for _, h in katalog.evaluasi_tes([_modul(M_HTTP, "<URLError boom>", status="ERROR")], [])}
    assert all(h["status"] == "dilewati" for i, h in hasil.items() if h["modul"] == M_HTTP)


def test_kategori_tanpa_tes_berjalan_tidak_diberi_skor():
    cats = katalog.rangkum_kategori([_modul(M_HTTP, "Final URL : https://a.test/\n")], [])
    email = next(c for c in cats if c["id"] == "email")
    assert email["skor"] is None and email["nilai"] is None
    header = next(c for c in cats if c["id"] == "header")
    assert header["skor"] == 100 and header["nilai"] == "A+"


def test_skor_kategori_hanya_dari_temuan_kategori_itu():
    f = [mk("MEDIUM", M_HTTP, "Header keamanan hilang: Content-Security-Policy"),
         mk("HIGH", M_TLS, "Sertifikat TLS tidak valid: x")]
    cats = {c["id"]: c for c in katalog.rangkum_kategori([_modul(M_HTTP, "x"), _modul(M_TLS, "x")], f)}
    assert cats["header"]["skor"] == 93 and cats["enkripsi"]["skor"] == 85


def test_nilai_a_plus():
    assert [grade_from_score(x) for x in (100, 97, 96)] == ["A+", "A+", "A"]


# ---------------------------------------------------------------- perangkat lunak
def _page(body, **hdr):
    return Resp(200, hdr, body, "https://situs.test/")


def test_software_menandai_pustaka_dan_php_usang():
    body = ('<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>'
            '<link rel="stylesheet" href="/css/bootstrap-3.3.7.min.css">'
            '<meta name="generator" content="WordPress 5.2.1">')
    with patch("engine.checks.software.fetch_url", return_value=_page(body, **{"X-Powered-By": "PHP/5.6.40"})):
        res = check_software_versions("situs.test", "https://situs.test/")
    d = " | ".join(f["detail"] for f in res["findings"])
    assert "Pustaka usang: jQuery 1.12.4" in d
    assert "Pustaka usang: Bootstrap 3.3.7" in d
    assert "PHP 5.6.40 tidak lagi didukung" in d
    assert "meta generator: WordPress 5.2.1" in d
    assert any(f["severity"] == "INFO" and "Teknologi terdeteksi" in f["detail"] for f in res["findings"])


def test_software_versi_modern_tidak_ditandai():
    body = ('<script src="/js/jquery-3.7.1.min.js"></script>'
            '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.min.js"></script>')
    with patch("engine.checks.software.fetch_url", return_value=_page(body, Server="Apache/2.4.58", **{"X-Powered-By": "PHP/8.3.1"})):
        res = check_software_versions("situs.test", "https://situs.test/")
    assert not [f for f in res["findings"] if f["severity"] != "INFO"]


def test_software_batas_versi_bootstrap_4():
    for ver, flagged in (("4.3.0", True), ("4.3.1", False), ("3.4.1", False), ("3.4.0", True)):
        body = f'<script src="https://cdn.x/bootstrap@{ver}/dist/js/bootstrap.js"></script>'
        with patch("engine.checks.software.fetch_url", return_value=_page(body)):
            res = check_software_versions("situs.test", "https://situs.test/")
        assert any("Pustaka usang" in f["detail"] for f in res["findings"]) is flagged, ver


def test_software_versi_wordpress_dari_aset_walau_generator_dihapus():
    body = '<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2">'
    with patch("engine.checks.software.fetch_url", return_value=_page(body)):
        res = check_software_versions("situs.test", "https://situs.test/")
    assert any("WordPress 6.4.2 terungkap" in f["detail"] for f in res["findings"])


def test_software_gagal_fetch_menjadi_error():
    with patch("engine.checks.software.fetch_url", side_effect=OSError("down")):
        assert check_software_versions("situs.test", "https://situs.test/")["status"] == "ERROR"


# ---------------------------------------------------------------- konten eksternal
def test_external_sri_css_iframe_dan_noopener():
    body = ('<link rel="stylesheet" href="https://cdn.pihak3.net/a.css">'
            '<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Roboto">'
            '<link rel="stylesheet" href="https://cdn.pihak3.net/b.css" integrity="sha384-x" crossorigin>'
            '<link rel="stylesheet" href="https://static.situs.test/own.css">'
            '<iframe src="https://maps.pihak3.net/e"></iframe>'
            '<a href="https://luar.example" target="_blank">x</a>'
            '<a href="https://luar.example" target="_blank" rel="noopener noreferrer">y</a>')
    with patch("engine.checks.external.fetch_url", return_value=_page(body)):
        res = check_external_content("situs.test", "https://situs.test/")
    det = {f["detail"]: f for f in res["findings"]}
    css = next(d for d in det if d.startswith("Stylesheet eksternal tanpa"))
    assert "cdn.pihak3.net" in css and "googleapis" not in css       # font dinamis dikecualikan
    assert any("iframe pihak ketiga tanpa" in d and "maps.pihak3.net" in d for d in det)
    assert any(d.startswith("1 tautan target=") for d in det)        # hanya yang tanpa noopener
    third = next(d for d in det if "host pihak ketiga" in d)
    assert "static.situs.test" not in third                          # subdomain sendiri bukan pihak ketiga


def test_external_halaman_bersih():
    with patch("engine.checks.external.fetch_url", return_value=_page('<script src="/a.js"></script>')):
        res = check_external_content("situs.test", "https://situs.test/")
    assert res["status"] == "OK" and res["findings"] == []


# ---------------------------------------------------------------- pemeriksaan yang diperluas
def test_cookie_samesite_none_tanpa_secure():
    h = _headers(("Set-Cookie", "sid=1; Path=/; HttpOnly; Secure; SameSite=None"),
                 ("Set-Cookie", "pref=1; Path=/; HttpOnly; SameSite=None"))
    with patch("engine.checks.http_headers.fetch_url", return_value=Resp(200, h, "<html></html>", "https://situs.test/")):
        res = check_http_basics("situs.test", "https://situs.test/")
    d = [f["detail"] for f in res["findings"]]
    assert "Cookie 'pref' memakai SameSite=None tanpa Secure" in d
    assert not any("'sid' memakai SameSite=None" in x for x in d)


def _doh(records):
    def fake(name, timeout=8):
        return records.get(name, [])
    return fake


def test_dkim_dan_mtasts_hanya_dicek_bila_domain_mengirim_email():
    ada = {"situs.test": ["v=spf1 include:_spf.x -all"], "_dmarc.situs.test": ["v=DMARC1; p=reject"],
           "google._domainkey.situs.test": ["v=DKIM1; k=rsa; p=ABC"]}
    with patch("engine.checks.dns_checks.doh_txt", _doh(ada)):
        res = check_email_dns("situs.test")
    d = " ".join(f["detail"] for f in res["findings"])
    assert "DKIM" not in d and "MTA-STS tidak ditemukan" in d
    assert "[OK]      DKIM : selector 'google'" in res["output"]

    null_sender = {"situs.test": ["v=spf1 -all"], "_dmarc.situs.test": ["v=DMARC1; p=reject"]}
    with patch("engine.checks.dns_checks.doh_txt", _doh(null_sender)):
        res = check_email_dns("situs.test")
    assert not any("DKIM" in f["detail"] or "MTA-STS" in f["detail"] for f in res["findings"])


def _home(body="<html></html>", **hdr):
    return Resp(200, hdr, body, "https://situs.test/")


def test_noindex_dan_disallow_seluruh_situs_terdeteksi():
    rob = Resp(200, {}, "User-agent: *\nDisallow: /\n", "https://situs.test/robots.txt")
    smap = Resp(404, {}, "", "https://situs.test/sitemap.xml")
    home = _home('<meta name="robots" content="noindex, nofollow">')
    with patch("engine.checks.seo.fetch_url", side_effect=[rob, smap, home]):
        res = check_search_exposure("https://situs.test/")
    d = " | ".join(f["detail"] for f in res["findings"])
    assert "Seluruh situs diblokir dari mesin pencari lewat robots.txt" in d
    assert "Halaman utama diblokir dari mesin pencari lewat meta robots" in d
    # kedua temuan masuk tes noindex, bukan tes kebocoran robots.txt
    cats = katalog.rangkum_kategori([_modul(katalog.M_SEO, "x", findings=res["findings"])], res["findings"])
    tes = {t["id"]: t for c in cats if c["id"] == "mesin-pencari" for t in c["tes"]}
    assert tes["se-noindex"]["status"] == "peringatan" and tes["se-robots"]["status"] == "lulus"


def test_cloaking_redirect_dan_meta_berbeda():
    browser = Resp(200, {}, "<title>Toko</title>", "https://situs.test/")
    bot = Resp(200, {}, '<title>Toko</title><meta name="robots" content="noindex">', "https://judi.example/")
    with patch("engine.checks.cloaking.fetch_url", side_effect=[browser, bot]):
        res = check_cloaking_googlebot("https://situs.test/")
    d = " | ".join(f["detail"] for f in res["findings"])
    assert "Tujuan redirect berbeda" in d and "meta robots/canonical berbeda" in d


def test_cloaking_sama_tetap_bersih():
    r = Resp(200, {}, "<title>Toko</title>", "https://situs.test/")
    with patch("engine.checks.cloaking.fetch_url", side_effect=[r, r]):
        res = check_cloaking_googlebot("https://situs.test/")
    assert res["findings"] == [] and "[OK]" in res["output"]


# ---------------------------------------------------------------- endpoint /categories
@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(cfg, "REPORTS_ROOT", tmp_path)
    with TestClient(app) as c:
        yield c


def _job_dengan_laporan(path):
    jid = str(uuid.uuid4())
    db = SessionLocal()
    try:
        db.add(ScanJob(id=jid, target="situs.test", mode="fast", builtin_only=True, status="completed",
                       report_json_path=str(path) if path else None))
        db.commit()
    finally:
        db.close()
    return jid


def test_endpoint_kategori_membaca_laporan_dan_menghitung_ulang_laporan_sementara(client, tmp_path):
    cats = katalog.rangkum_kategori([_modul(M_HTTP, "Final URL : https://a.test/\n")], [])
    lengkap = tmp_path / "report_x.json"
    lengkap.write_text(json.dumps({"categories": cats}), encoding="utf-8")
    body = client.get(f"/api/scans/{_job_dengan_laporan(lengkap)}/categories").json()
    assert body["available"] and len(body["categories"]) == 12

    sementara = tmp_path / "partial.json"      # tanpa kunci 'categories', seperti laporan sementara
    sementara.write_text(json.dumps({"findings": [], "modules": [_modul(M_HTTP, "Final URL : https://a.test/\n")]}),
                         encoding="utf-8")
    body = client.get(f"/api/scans/{_job_dengan_laporan(sementara)}/categories").json()
    assert body["available"] and len(body["categories"]) == 12


def test_endpoint_kategori_tanpa_laporan_atau_laporan_rusak(client, tmp_path):
    assert client.get(f"/api/scans/{_job_dengan_laporan(None)}/categories").json() == {"available": False, "categories": []}
    rusak = tmp_path / "rusak.json"
    rusak.write_text("{bukan json", encoding="utf-8")
    assert client.get(f"/api/scans/{_job_dengan_laporan(rusak)}/categories").json()["available"] is False
    assert client.get("/api/scans/tidak-ada/categories").status_code == 404
