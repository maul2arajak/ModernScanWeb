"""Tool tambahan. Contoh output httpx/naabu/katana/dalfox/trufflehog/schemathesis/feroxbuster dipotong dari output ASLI (lab lokal);
contoh osv-scanner/grype mengikuti format JSON resmi (database keduanya butuh internet)."""

import json
import subprocess

from engine import alat
from engine.cli_argumen import parse_args
from engine.daftar_tugas import build_discovery_tasks, build_external_tasks
from engine.runner import gabung_penemuan


def _j(*objek):
    return "\n".join(json.dumps(o) for o in objek)


def test_parser_penemuan():
    f = alat.parse_httpx(_j({"url": "http://a.test", "status_code": 200, "title": "Lab", "tech": ["PHP"], "failed": False}))
    assert f[0]["severity"] == "INFO" and "PHP" in f[0]["detail"]
    assert alat.port_naabu("log\n" + _j({"ip": "127.0.0.1", "port": 8765}, {"port": 22})) == [22, 8765]
    urls = alat.url_dari_katana(_j(*[{"request": {"endpoint": u}, "response": {"status_code": 200}} for u in (
        "http://a.test/s?q=1", "http://a.test/app.js", "http://a.test/logout", "http://lain.test/x")]), "http://a.test")
    assert urls == ["http://a.test/s?q=1"]


def test_parser_dalfox_dan_entri_kosong():
    f = alat.parse_dalfox('[\n{"type":"V","param":"q","method":"GET","data":"http://a.test/s?q=x"},\n{}]')
    assert [x["severity"] for x in f] == ["HIGH"]


def test_parser_feroxbuster_dan_schemathesis():
    f = alat.parse_feroxbuster(_j({"type": "configuration"}, {"type": "response", "url": "http://a.test/admin", "status": 200}))
    assert len(f) == 1
    xml = ('<testsuites><testsuite><testcase name="GET /api/item"><failure message="ST101">- ST101 Server error\n'
           "[500] Internal Server Error</failure></testcase></testsuite></testsuites>")
    g = alat.parse_junit(xml)
    assert g[0]["severity"] == "MEDIUM" and "GET /api/item" in g[0]["detail"]


def test_parser_dependensi():
    osv = {"results": [{"source": {"path": "r.txt"}, "packages": [{"package": {"name": "flask", "version": "0.12.2"},
           "groups": [{"ids": ["GHSA-x"], "max_severity": "7.5"}]}]}]}
    assert alat.parse_osv_scanner(json.dumps(osv))[0]["severity"] == "HIGH"
    grype = {"matches": [{"vulnerability": {"id": "CVE-1", "severity": "Critical", "fix": {"versions": ["2"]}},
                          "artifact": {"name": "lib", "version": "1"}}]}
    assert alat.parse_grype(json.dumps(grype))[0]["severity"] == "CRITICAL"


def test_secret_tidak_bocor_meski_tool_gagal(monkeypatch, tmp_path):
    rahasia = _j({"DetectorName": "Github", "Raw": "RAHASIA123", "SourceMetadata": {"Data": {"Filesystem": {"file": ".env", "line": 1}}}})
    perintah = []
    for kode, status in ((0, "OK"), (1, "ERROR")):
        monkeypatch.setattr("engine.alat.jalankan.shutil.which", lambda _n: "/bin/x")
        monkeypatch.setattr("engine.alat.jalankan.subprocess.run",
                            lambda cmd, kode=kode, **kw: perintah.append(cmd) or subprocess.CompletedProcess(cmd, kode, rahasia, ""))
        r = alat.run_trufflehog(str(tmp_path))[0]
        assert r["status"] == status and "RAHASIA123" not in json.dumps(r)
    assert "--no-verification" in perintah[0]


def test_schemathesis_default_hanya_get(monkeypatch):
    perintah = []
    monkeypatch.setattr("engine.alat.schemathesis.run_external_tool", lambda _n, cmd, **kw: perintah.append(cmd))
    alat.run_schemathesis("http://a.test/openapi.json", "http://a.test")
    alat.run_schemathesis("http://a.test/openapi.json", "http://a.test", semua_method=True)
    assert "--include-method" in perintah[0] and "--include-method" not in perintah[1]


def test_tool_intrusif_butuh_authorized():
    args = parse_args(["a.test", "-m", "web"])
    tugas = dict(build_discovery_tasks(args, "a.test", "http://a.test", {}))
    for nama in ("naabu", "katana", "arjun"):
        assert tugas[nama]()["status"] == "SKIPPED"
    uji = dict(build_external_tasks(args, "a.test", "http://a.test", "http", 80, {}, set()))
    assert uji["dalfox"]()["status"] == "SKIPPED"


def test_hasil_penemuan_diteruskan():
    modul = [{"crawled_urls": ["http://a.test/s?q=1"]}, {"url_parameter_baru": ["http://a.test/p?debug=1"]}, {"port_terbuka": [443, 80]}]
    urls, uji, ports = gabung_penemuan(modul, ["http://a.test/"], {"halaman_form": ["http://a.test/f"]})
    assert "http://a.test/s?q=1" in urls and len(uji["url_berparameter"]) == 2
    assert uji["halaman_form"] == ["http://a.test/f"] and ports == [80, 443]


def test_crawl_variasi_url_tidak_menghabiskan_jatah(monkeypatch):
    from engine.checks.crawler import perayap

    isi = "".join(f'<a href="/produk?id={i}">x</a>' for i in range(100)) + '<a href="/artikel">a</a>'
    monkeypatch.setattr(perayap, "url_dari_sitemap", lambda *a: ["http://a.test/yatim"])
    monkeypatch.setattr(perayap, "ambil_halaman", lambda _s, url, *a, **k: (url, 200, {}, isi if url == "http://a.test" else url))
    data = perayap.crawl_site("http://a.test", max_pages=10, awal=("http://a.test/toko/khusus",))
    urls = [p["url"] for p in data["pages"]]
    assert {"http://a.test/artikel", "http://a.test/yatim", "http://a.test/toko/khusus"} <= set(urls)
    assert sum("/produk?" in u for u in urls) == 3 and data["dilewati_varian"] == 97


def test_crawl_melaporkan_bila_belum_semua(monkeypatch):
    from engine.checks.crawler import perayap

    monkeypatch.setattr(perayap, "url_dari_sitemap", lambda *a: [f"http://a.test/h{i}" for i in range(50)])
    monkeypatch.setattr(perayap, "ambil_halaman", lambda _s, url, *a, **k: (url, 200, {}, url))
    data = perayap.crawl_site("http://a.test", max_pages=5, probe_auth_paths=False)
    assert data["total_pages"] == 5 and "batas 5 halaman" in data["berhenti"]


def test_alamat_awal_dan_port_tidak_valid():
    import pytest
    from fastapi import HTTPException

    from app.security import validate_target
    from engine.runner import alamat_awal

    assert alamat_awal("a.test/toko?x=1", "https://a.test") == ("https://a.test/toko?x=1",)
    assert alamat_awal("https://a.test/", "https://a.test") == ()
    with pytest.raises(HTTPException):
        validate_target("http://127.0.0.1:99999")
