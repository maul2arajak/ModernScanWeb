"""Probe file dan endpoint sensitif (dengan validator anti false-positive)."""

import concurrent.futures
import json
import re
import time
import urllib.parse
import urllib.request
import uuid

from engine.config import (
    M_PATHS,
)
from engine.http_client import fetch_url, mk, result


def _json_list_has(body, key):
    try:
        data = json.loads(body)
    except ValueError:
        return False
    return isinstance(data, list) and any(isinstance(x, dict) and key in x for x in data)


def _env_like(r):
    return bool(re.search(r"^[A-Za-z_][A-Za-z0-9_]*=.+$", r.body, re.M)) and "<html" not in r.body[:500].lower()


# (path, deskripsi, severity bila valid, validator, saran)
# validator=None -> hanya informasional. Validator mencegah false positive pada SPA / soft-404.
SENSITIVE_PATHS = [
    ("/robots.txt", "Robots exclusion file", None, None, None),
    ("/sitemap.xml", "XML Sitemap", None, None, None),
    ("/.env", "File environment (kebocoran secret)", "CRITICAL", _env_like,
     "Blokir akses ke dotfile di web server dan ROTASI semua secret yang ada di file ini."),
    ("/.git/HEAD", "Metadata repository Git terbuka", "HIGH", lambda r: r.body.startswith("ref:"),
     "Blokir /.git di web server; jangan deploy folder .git ke production."),
    ("/.git/config", "Konfigurasi Git terbuka", "HIGH", lambda r: "[core]" in r.body,
     "Blokir /.git di web server; jangan deploy folder .git ke production."),
    ("/.DS_Store", "File .DS_Store terbuka", "LOW", lambda r: "Bud1" in r.body[:64],
     "Hapus .DS_Store dari server dan tambahkan ke .gitignore."),
    ("/phpinfo.php", "Halaman PHPInfo", "HIGH", lambda r: "phpinfo()" in r.body or "PHP Version" in r.body,
     "Hapus phpinfo.php dari production."),
    ("/server-status", "Apache server-status terbuka", "MEDIUM", lambda r: "Apache Server Status" in r.body,
     "Batasi /server-status hanya untuk localhost."),
    ("/actuator/env", "Spring Boot Actuator /env terbuka", "HIGH", lambda r: "propertySources" in r.body,
     "Batasi endpoint actuator (management.endpoints.web.exposure) dan wajibkan autentikasi."),
    ("/backup.sql", "Dump database terbuka", "CRITICAL",
     lambda r: "CREATE TABLE" in r.body or "INSERT INTO" in r.body,
     "Hapus backup dari webroot, simpan di lokasi privat, dan rotasi kredensial."),
    ("/database.sql", "Dump database terbuka", "CRITICAL",
     lambda r: "CREATE TABLE" in r.body or "INSERT INTO" in r.body,
     "Hapus backup dari webroot, simpan di lokasi privat, dan rotasi kredensial."),
    ("/wp-json/wp/v2/users", "WordPress REST API: enumerasi user", "MEDIUM", lambda r: _json_list_has(r.body, "slug"),
     "Batasi endpoint users REST API untuk pengguna yang belum login."),
    ("/swagger.json", "Dokumentasi API (Swagger) terbuka", "LOW", lambda r: '"swagger"' in r.body or '"openapi"' in r.body,
     "Batasi dokumentasi API internal di production atau lindungi dengan autentikasi."),
    ("/openapi.json", "Dokumentasi API (OpenAPI) terbuka", "LOW", lambda r: '"openapi"' in r.body,
     "Batasi dokumentasi API internal di production atau lindungi dengan autentikasi."),
    ("/wp-login.php", "WordPress login endpoint", None, None, None),
    ("/xmlrpc.php", "WordPress XML-RPC endpoint", None, None, None),
    ("/readme.html", "WordPress version disclosure file", None, None, None),
    ("/login/", "Login page endpoint", None, None, None),
    ("/admin/", "Admin panel endpoint", None, None, None),
    ("/api/", "API endpoint", None, None, None),
]


def check_sensitive_paths(base_url, timeout=8, custom_headers=None):
    t0 = time.time()
    root = base_url.rstrip("/") + "/"

    # Baseline soft-404: banyak SPA mengembalikan 200 untuk path apa pun
    baseline = None
    try:
        rnd = fetch_url(urllib.parse.urljoin(root, f"modernscan-{uuid.uuid4().hex[:10]}"),
                        timeout=timeout, headers=custom_headers)
        if rnd.status == 200:
            baseline = len(rnd.body)
    except Exception:
        pass

    def probe(item):
        path, desc, sev, validator, fix = item
        try:
            r = fetch_url(urllib.parse.urljoin(root, path.lstrip("/")), timeout=timeout, headers=custom_headers)
        except Exception:
            return None, None
        if r.status == 200:
            if validator:
                if validator(r):
                    return (f"[200] {path:<26} | {sev} | {desc}",
                            mk(sev, M_PATHS, f"File/endpoint sensitif terbuka (HTTP 200): {path} - {desc}", fix))
                return None, None
            if baseline is not None and abs(len(r.body) - baseline) <= max(50, 0.05 * baseline):
                return None, None  # kemungkinan soft-404
            return f"[200] {path:<26} | INFO | {desc}", None
        if r.status in (401, 403, 405):
            return f"[{r.status}] {path:<26} | INFO | Restricted/Forbidden ({desc})", None
        return None, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        probed = list(pool.map(probe, SENSITIVE_PATHS))
    lines = [ln for ln, _ in probed if ln]
    findings = [f for _, f in probed if f]

    try:
        st = fetch_url(urllib.parse.urljoin(root, ".well-known/security.txt"), timeout=timeout, headers=custom_headers)
        if st.status == 200 and "contact:" in st.body.lower():
            lines.append("[200] /.well-known/security.txt  | INFO | security.txt tersedia")
        else:
            findings.append(mk("INFO", M_PATHS, "security.txt tidak ditemukan",
                               "Tambahkan /.well-known/security.txt agar peneliti keamanan tahu cara melapor (securitytxt.org)."))
    except Exception:
        pass

    if not lines:
        lines.append("Tidak ada path sensitif yang merespons.")
    return result(M_PATHS, "OK", t0, "\n".join(lines), findings)
