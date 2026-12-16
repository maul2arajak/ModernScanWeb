"""Uji akurasi tool: parser nmap XML, nikto + verifikasi silang, testssl, wapiti, nuclei builder, sqlmap per-target.

Parser diuji dengan potongan output ASLI tool (nmap 7.94, testssl 3.0, wapiti 3.x, nikto 2.1.5) yang ditangkap dari lab lokal.
Verifikasi silang diuji ke server HTTP lokal sungguhan.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from engine.alat import (
    Verifikator,
    bangun_perintah_nuclei,
    parse_nikto,
    parse_nmap_xml,
    parse_testssl_json,
    parse_wapiti_json,
    run_external_tool,
    run_sqlmap_terarah,
)
from engine.alat.nikto import temuan_dari_entri

NMAP_XML = """<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" method="table" conf="3"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="tcpwrapped" method="probed" conf="8"/></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis key-value store" version="6.0.9" method="probed" conf="10"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl" method="probed" conf="10"/>
<script id="ssl-enum-ciphers" output=""><table key="TLSv1.0"><table key="ciphers"/></table><table key="TLSv1.2"><table key="ciphers"/></table><elem key="least strength">A</elem></script>
<script id="ssl-cert" output="Subject: commonName=a&#10;Issuer: commonName=a&#10;Not valid after:  2001-01-01T00:00:00"/>
<script id="http-methods" output=""><table key="Potentially risky methods"><elem>TRACE</elem></table></script>
</port></ports></host></nmaprun>"""


# ---------- nmap XML ----------
def test_nmap_xml_tebakan_port_dan_tcpwrapped_info_layanan_nyata_high():
    f = {x["detail"].split()[1]: x for x in parse_nmap_xml(NMAP_XML) if x["detail"].startswith("Port") and "/" in x["detail"].split()[1]}
    assert f["3306/MySQL"]["severity"] == "INFO" and f["3306/MySQL"]["confidence"] == "perlu-verifikasi"   # metode table = tebakan
    assert f["23/Telnet"]["severity"] == "INFO"                                                           # tcpwrapped
    assert f["6379/Redis"]["severity"] == "HIGH" and f["6379/Redis"]["confidence"] == "terverifikasi"      # banner terbaca


def test_nmap_xml_script_tls_sertifikat_dan_metode():
    detail = " | ".join(x["detail"] for x in parse_nmap_xml(NMAP_XML))
    assert "TLSv1.0 masih aktif" in detail and "TLSv1.2 masih aktif" not in detail
    assert "KEDALUWARSA" in detail and "self-signed" in detail
    assert "TRACE" in detail


def test_nmap_xml_menolak_entity():
    with pytest.raises(Exception):  # noqa: B017 - ParseError
        parse_nmap_xml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>')


# ---------- nikto ----------
NIKTO = """- Nikto v2.1.5
+ Target IP:          127.0.0.1
+ Server: BaseHTTP/0.6 Python/3.13.18
+ The anti-clickjacking X-Frame-Options header is not present.
+ OSVDB-28260: /_vti_bin/shtml.dll/_vti_rpc?method=server: Gives info about server settings.
+ OSVDB-3233: /phpinfo.php: Contains PHP configuration information
+ 6544 items checked: 0 error(s) and 5 item(s) reported on remote host
"""


def test_parse_nikto_menyaring_header_dan_noise():
    e = parse_nikto(NIKTO)
    assert [x["path"] for x in e if x["path"]] == ["/_vti_bin/shtml.dll/_vti_rpc?method=server", "/phpinfo.php"]
    assert not any("Target IP" in x["msg"] or "items checked" in x["msg"] for x in e)


class _Srv(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body, code = b"<html>halaman biasa</html>", 404
        if self.path == "/phpinfo.php":
            body, code = b"<title>phpinfo()</title><h1>PHP Version 7.4</h1>" * 3, 200
        elif self.path.startswith("/spa/"):
            body, code = b"<html>SPA shell sama untuk semua</html>", 200   # soft-404
        elif self.path == "/":
            body, code = b"<html>beranda</html>", 200
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Srv)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_verifikasi_silang_buang_404_dan_pertahankan_file_nyata(server):
    v = Verifikator(server)
    assert v.cek("/phpinfo.php")[0] == "terverifikasi"
    assert v.cek("/_vti_bin/shtml.dll")[0] == "palsu"          # 404
    findings, dibuang = temuan_dari_entri(parse_nikto(NIKTO), v)
    assert len(findings) == 1 and "phpinfo.php" in findings[0]["detail"] and findings[0]["confidence"] == "terverifikasi"
    assert len(dibuang) == 1 and "404" in dibuang[0]


def test_verifikasi_soft_404_spa_dianggap_palsu(tmp_path):
    class Spa(_Srv):
        def do_GET(self):
            body = b"<html>satu halaman untuk semua path</html>" if self.path != "/" else b"<html>beranda berbeda</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Spa)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        st, alasan = Verifikator(f"http://127.0.0.1:{srv.server_address[1]}").cek("/admin/backup.sql")
        assert st == "palsu" and "soft-404" in alasan
    finally:
        srv.shutdown()


# ---------- testssl ----------
def test_parse_testssl_menyaring_noise_ratusan_baris():
    data = [{"id": "cipher-tls1_x35", "severity": "LOW", "finding": "x"}, {"id": "overall_grade", "severity": "CRITICAL", "finding": "T"},
            {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"}, {"id": "TLS1_2", "severity": "OK", "finding": "offered"},
            {"id": "heartbleed", "severity": "CRITICAL", "finding": "VULNERABLE (NOT ok)", "cve": "CVE-2014-0160"},
            {"id": "BEAST", "severity": "LOW", "finding": "VULNERABLE -- but also supports higher protocols (likely mitigated)"},
            {"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "failed (self signed)."}]
    f = parse_testssl_json(json.dumps(data))
    detail = " | ".join(x["detail"] for x in f)
    assert "TLS 1.0" in detail and "heartbleed" in detail and "CVE-2014-0160" in detail and "self-signed" in detail
    assert "cipher-tls1" not in detail and "overall_grade" not in detail
    assert next(x for x in f if "heartbleed" in x["detail"])["severity"] == "CRITICAL"
    assert next(x for x in f if "BEAST" in x["detail"])["confidence"] == "perlu-verifikasi"   # mitigasi ada -> tidak dilebih-lebihkan


# ---------- wapiti ----------
def test_parse_wapiti_injeksi_terverifikasi_dan_header_tidak_dobel():
    data = {"vulnerabilities": {
        "SQL Injection": [{"method": "GET", "path": "/item", "info": "SQL Injection", "level": "3", "parameter": "id"}],
        "Cross Site Scripting": [{"method": "GET", "path": "/search", "info": "XSS", "level": "1", "parameter": "q"}],
        "HTTP Secure Headers": [{"method": "GET", "path": "/", "info": "X-Frame-Options is not set", "level": "1", "parameter": ""}],
        "Cross Site Request Forgery": [{"method": "POST", "path": "/login", "info": "Lack of anti CSRF token", "level": "2", "parameter": ""}]}}
    f = parse_wapiti_json(json.dumps(data))
    assert len(f) == 3 and not any("X-Frame-Options" in x["detail"] for x in f)
    sqli = next(x for x in f if "SQL Injection" in x["detail"])
    assert sqli["severity"] == "HIGH" and sqli["confidence"] == "terverifikasi" and "'id'" in sqli["detail"]
    assert next(x for x in f if "Scripting" in x["detail"])["severity"] == "MEDIUM"   # injeksi tidak pernah LOW
    assert next(x for x in f if "Request Forgery" in x["detail"])["confidence"] == "dari-tool"


# ---------- nuclei ----------
def test_nuclei_perintah_teliti_vs_standar():
    teliti = bangun_perintah_nuclei(["-u", "http://x"], teliti=True)
    assert "-as" in teliti and "info,low,medium,high,critical" in teliti and "-retries" in teliti
    assert teliti[teliti.index("-etags") + 1] == "dos,intrusive"
    std = bangun_perintah_nuclei(["-u", "http://x"], techs={"WordPress", "nginx"}, proxy="http://p:1", headers={"Cookie": "a=b"})
    assert "-as" not in std and "wordpress" in std[std.index("-tags") + 1] and "-proxy" in std and "Cookie: a=b" in std


# ---------- sqlmap terarah ----------
def test_sqlmap_terarah_tanpa_target_kembali_ke_perilaku_lama(monkeypatch):
    dipanggil = {}
    monkeypatch.setattr("engine.alat.sqlmap.run_sqlmap_module", lambda base, **kw: dipanggil.setdefault("base", base) or {"findings": []})
    run_sqlmap_terarah("http://x.test", [], [])
    assert dipanggil["base"] == "http://x.test"


def test_sqlmap_terarah_satu_eksekusi_per_target(monkeypatch):
    perintah = []

    def palsu(name, cmd, timeout=0, parser=None, **kw):
        perintah.append(cmd)
        return {"name": name, "status": "OK", "duration": 0.1, "output": "", "findings": []}
    monkeypatch.setattr("engine.alat.sqlmap.run_external_tool", palsu)
    run_sqlmap_terarah("http://x.test", ["http://x.test/a?id=1", "http://x.test/b?q=1"], ["http://x.test/form"])
    assert len(perintah) == 3                       # bukan satu -m: sqlmap melewati target setelah target pertama rentan
    assert all("-m" not in c and "--technique=BEUT" in c for c in perintah)
    assert "--forms" in perintah[2] and "--forms" not in perintah[0]


# ---------- tool gagal / timeout ----------
def test_tool_tidak_terpasang_dilewati_bukan_ok():
    r = run_external_tool("Tool khayalan", ["tool-yang-tidak-ada-xyz"])
    assert r["status"] == "SKIPPED"


# ---- dedupe form sqlmap (v1.7.2) ----

def _halaman(url, html, form=1, login=False):
    return {"url": url, "status": 200, "forms_count": form, "is_login_or_auth": login, "html": html, "headers": {}}


_CARI = '<form action="/search" method="get"><input name="q"></form>'


def test_form_navbar_yang_sama_hanya_diuji_sekali():
    from engine.checks.crawler.perayap import kumpulkan_target_uji
    pages = [_halaman("http://x.test/", _CARI), _halaman("http://x.test/about", _CARI),
             _halaman("http://x.test/products", _CARI)]
    assert kumpulkan_target_uji(pages)["halaman_form"] == ["http://x.test/"]


def test_form_baru_di_halaman_lain_tetap_diambil_dan_login_dilewati():
    from engine.checks.crawler.perayap import kumpulkan_target_uji
    kontak = '<form action="/kontak" method="post"><input name="nama"><textarea name="pesan"></textarea></form>'
    login = '<form action="/login" method="post"><input name="u"><input type="password" name="p"></form>'
    pages = [_halaman("http://x.test/", _CARI), _halaman("http://x.test/kontak", _CARI + kontak),
             _halaman("http://x.test/login", login, login=True)]
    assert kumpulkan_target_uji(pages)["halaman_form"] == ["http://x.test/", "http://x.test/kontak"]


def test_aksi_form_dibaca_dari_output_sqlmap():
    from engine.alat.sqlmap import aksi_form_dari_output
    out = "[1/1] Form:\nGET http://127.0.0.1:8099/search?q=\ndo you want to test this form? [Y/n/q]\n"
    assert aksi_form_dari_output(out) == ["http://127.0.0.1:8099/search"]
    assert aksi_form_dari_output("tidak ada form") == []
