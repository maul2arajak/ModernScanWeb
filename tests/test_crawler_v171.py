"""Uji v1.7.1: parse_nmap tanpa false positive tarpit, crawler seluruh situs, login terautentikasi.

Crawler diuji ke server HTTP lokal sungguhan (stdlib) agar perilaku redirect/cookie/form benar-benar teruji.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from engine.alat_eksternal import parse_nmap
from engine.checks.crawler import check_crawler, crawl_site, login_session

NAV = '<a href="/about">a</a> <a href="/login">l</a> <a href="/dashboard">d</a> <a href="/logout">out</a> <a href="http://luar.test/x">x</a>'


class _Lab(BaseHTTPRequestHandler):
    hits = []

    def log_message(self, *a):
        pass

    def _send(self, code, body="", extra=None):
        data = f"<html><body>{body}</body></html>".encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _authed(self):
        return "sessionid=abc123" in (self.headers.get("Cookie") or "")

    def do_GET(self):
        _Lab.hits.append(self.path)
        p = self.path
        if p == "/":
            return self._send(200, "home" + NAV)
        if p == "/about":
            return self._send(200, "tentang kami")
        if p == "/login":
            return self._send(200, '<form method="post" action="/login"><input type="hidden" name="csrf_token" value="t1">'
                                   '<input name="username"><input type="password" name="password"></form>')
        if p == "/dashboard":
            if not self._authed():
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, '<a href="/dashboard/reports">r</a> <a href="/dashboard/privat">p</a> dashboard demo')
        if p == "/dashboard/reports":  # sengaja tanpa cek login
            return self._send(200, "laporan keuangan rahasia milik demo " * 5)
        if p == "/dashboard/privat":
            if not self._authed():
                return self._send(302, "", {"Location": "/login"})
            return self._send(200, "halaman privat " * 5)
        if p == "/redir-luar":
            return self._send(302, "", {"Location": "http://luar.test/"})
        if p == "/logout":
            return self._send(302, "", {"Location": "/", "Set-Cookie": "sessionid=; Max-Age=0; Path=/"})
        return self._send(404, "tidak ada")

    def do_POST(self):
        body = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path == "/login" and body.get("username") == ["demo"] and body.get("password") == ["rahasia"] \
                and body.get("csrf_token") == ["t1"]:
            return self._send(302, "", {"Location": "/dashboard", "Set-Cookie": "sessionid=abc123; Path=/"})
        return self._send(200, '<form method="post"><input name="username"><input type="password" name="password"></form> salah')


@pytest.fixture()
def lab():
    _Lab.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


# ---------- parse_nmap ----------
def test_nmap_tarpit_dan_tcpwrapped_bukan_high():
    f = parse_nmap("23/tcp   open  tcpwrapped\n3306/tcp open  mysql?\n")
    assert [x["severity"] for x in f] == ["INFO", "INFO"]


def test_nmap_layanan_terkonfirmasi_tetap_high():
    f = parse_nmap("3306/tcp open  mysql MySQL 8.0.32\n")
    assert f[0]["severity"] == "HIGH" and "MySQL 8.0.32" in f[0]["detail"]


def test_nmap_baris_tanpa_versi_tidak_menelan_port_berikutnya():
    """Regresi: \\s* menelan newline sehingga port setelah baris tanpa versi hilang."""
    f = parse_nmap("3306/tcp open  mysql?\n6379/tcp open  redis\n")
    assert len(f) == 2 and "6379" in f[1]["detail"] and f[1]["severity"] == "HIGH"


# ---------- crawler ----------
def test_crawl_menemukan_halaman_dan_login_tanpa_ikuti_logout_atau_situs_luar(lab):
    data = crawl_site(lab + "/")
    urls = {p["url"].replace(lab, "") or "/" for p in data["pages"]}
    assert {"/", "/about", "/login"} <= urls
    assert any(p["is_login_or_auth"] for p in data["login_pages"]) and data["login_pages"]
    assert "/logout" not in _Lab.hits
    assert not any("luar.test" in u for u in urls)


def test_crawl_menolak_redirect_ke_luar_situs(lab):
    data = crawl_site(lab + "/redir-luar", max_depth=0)
    assert data["total_pages"] == 0


def test_login_berhasil_dan_gagal(lab):
    _, ok = login_session(lab + "/login", "demo", "rahasia")
    assert ok["ok"]
    _, bad = login_session(lab + "/login", "demo", "salah")
    assert not bad["ok"] and "gagal" in bad["reason"]


def test_check_crawler_authenticated_temukan_akses_kontrol_bocor_dan_cookie_lemah(lab):
    res = check_crawler("127.0.0.1", lab, login={"url": "/login", "username": "demo", "password": "rahasia"})
    details = " | ".join(f["detail"] for f in res["findings"])
    assert res["status"] == "OK"
    assert "TANPA login" in details and "/dashboard/reports" in details
    assert "/dashboard/privat" not in details.split("TANPA login")[1].split("|")[0]  # yang terproteksi benar tidak ditandai
    assert "Cookie sesi tanpa HttpOnly" in details
    assert any(u.endswith("/dashboard/privat") for u in res["crawled_urls"])
    assert "rahasia" not in str(res)  # kredensial tidak bocor ke hasil/laporan


def test_check_crawler_tanpa_login_tetap_jalan(lab):
    res = check_crawler("127.0.0.1", lab)
    assert res["status"] == "OK" and any("login/auth" in f["detail"] for f in res["findings"])


# ---------- run_external_tool: kegagalan tool tidak boleh tampil sebagai OK ----------
def test_tool_gagal_ditandai_error_bukan_ok(tmp_path):
    from engine.alat_eksternal import run_external_tool
    script = tmp_path / "docker"
    script.write_text("#!/bin/sh\necho 'failed to connect to the docker API' >&2\nexit 1\n")
    script.chmod(0o755)
    r = run_external_tool("ZAP uji", [str(script)], fail_if=r"docker API")
    assert r["status"] == "ERROR" and "docker API" in r["output"]


def test_timeout_menyimpan_output_parsial(tmp_path):
    from engine.alat_eksternal import run_external_tool
    script = tmp_path / "nmap"
    script.write_text("#!/bin/sh\necho '6379/tcp open  redis'\nsleep 5\n")
    script.chmod(0o755)
    r = run_external_tool("Nmap uji", [str(script)], timeout=1, parser=parse_nmap)
    assert r["status"] == "ERROR" and "PARSIAL" in r["output"]
    assert r["findings"] and r["findings"][0]["severity"] == "HIGH"
