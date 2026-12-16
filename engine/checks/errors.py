"""Penanganan error (OWASP A10:2025): apakah permintaan tak wajar membocorkan detail internal."""

import re
import time
import urllib.parse

from engine.config import M_ERRORS
from engine.http_client import fetch_url, mk, result

POLA = {
    "stack trace Python": r"Traceback \(most recent call last\)",
    "stack trace Java": r"\bat [\w$.]+\([\w$]+\.java:\d+\)",
    "stack trace .NET": r"Server Error in '.*' Application",
    "error PHP": r"(Fatal error|Warning|Parse error)(</b>)?:\s.{0,300}?\.php(</b>)? on line",
    "error database": r"SQL syntax.{0,80}(MySQL|MariaDB)|SQLSTATE\[\w+\]|ORA-\d{5}|PostgreSQL.{0,40}ERROR|sqlite3\.OperationalError",
}
# Masukan janggal tetapi tidak merusak: hanya GET, tanpa payload serangan.
PROBE = ("/halaman-tidak-ada-modernscan", "/?id[]=1", "/?id=%00")


def check_error_handling(base_url, timeout=10, custom_headers=None):
    t0 = time.time()

    def bocor(url):
        r = fetch_url(url, timeout=timeout, headers=custom_headers)
        return r.status, {nama for nama, pola in POLA.items() if re.search(pola, r.body or "")}

    p = urllib.parse.urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}"
    try:
        _, awal = bocor(base_url)
        lines, temuan = [], {}
        for probe in PROBE:
            status, ada = bocor(root + probe)
            lines.append(f"GET {probe} -> HTTP {status}")
            for nama in ada - awal:  # abaikan teks yang memang ada di halaman normal
                temuan.setdefault(nama, probe)
    except Exception as exc:
        return result(M_ERRORS, "ERROR", t0, f"Gagal memeriksa penanganan error: {exc}", [])

    findings = [mk("MEDIUM", M_ERRORS, f"Pesan error membocorkan detail internal ({nama}) pada {probe}",
                   "Matikan mode debug, tampilkan halaman error umum, dan catat detailnya hanya di log server.")
                for nama, probe in temuan.items()]
    return result(M_ERRORS, "OK", t0, "\n".join(lines), findings)
