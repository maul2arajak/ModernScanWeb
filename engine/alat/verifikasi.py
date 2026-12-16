"""Verifikasi silang temuan berbasis path: memastikan file/halaman yang dilaporkan tool benar-benar ada.

Banyak tool (terutama nikto) melaporkan path yang sebenarnya 404, atau situs yang membalas 200 untuk semua path
(soft-404 / SPA). Verifikasi mengirim satu GET ke path itu dan membandingkannya dengan path acak yang pasti tidak ada.
"""

import difflib
import uuid
from urllib.parse import urljoin, urlparse

from engine.http_client import fetch_url

TERVERIFIKASI, PALSU, TIDAK_PASTI = "terverifikasi", "palsu", "tidak-pasti"
_BATAS_MIRIP = 0.90


def _mirip(a, b):
    a, b = (a or "")[:20000], (b or "")[:20000]
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).ratio()


class Verifikator:
    """Satu instance per target; baseline (path acak + halaman utama) diambil sekali lalu dipakai ulang."""

    def __init__(self, base_url, headers=None, timeout=8):
        self.base_url, self.headers, self.timeout = base_url, headers, timeout
        self._baseline = None

    def _get(self, url):
        return fetch_url(url, timeout=self.timeout, headers=self.headers, follow_redirects=False)

    def _ambil_baseline(self):
        if self._baseline is None:
            acak = urljoin(self.base_url, f"/__ms_tidak_ada_{uuid.uuid4().hex[:12]}")
            try:
                self._baseline = (self._get(acak), self._get(self.base_url))
            except Exception:  # noqa: BLE001 - verifikasi tidak boleh menjatuhkan scan
                self._baseline = (None, None)
        return self._baseline

    def cek(self, path):
        """Mengembalikan (status, alasan). status: TERVERIFIKASI | PALSU | TIDAK_PASTI."""
        if not path or not path.startswith("/"):
            return TIDAK_PASTI, "tidak ada path untuk diverifikasi"
        try:
            r = self._get(urljoin(self.base_url, path))
        except Exception as exc:  # noqa: BLE001
            return TIDAK_PASTI, f"tidak dapat diverifikasi ({type(exc).__name__})"
        if r.status in (404, 410) or r.status >= 500:
            return PALSU, f"server membalas HTTP {r.status} untuk {path}"
        if r.status in (401, 403):
            return TIDAK_PASTI, f"ada tetapi dilindungi (HTTP {r.status})"
        if 300 <= r.status < 400:
            loc = urlparse(r.headers.get("Location", "")).path or "/"
            if loc in ("/", "") or "login" in loc.lower():
                return PALSU, f"dialihkan ke {loc} (bukan file/halaman yang dimaksud)"
            return TIDAK_PASTI, f"dialihkan ke {loc}"
        acak, utama = self._ambil_baseline()
        if acak is not None and acak.status == 200 and _mirip(r.body, acak.body) >= _BATAS_MIRIP:
            return PALSU, "isi sama dengan path acak yang tidak ada (soft-404/SPA)"
        if utama is not None and utama.status == 200 and path != "/" and _mirip(r.body, utama.body) >= 0.97:
            return PALSU, "isi sama dengan halaman utama (catch-all)"
        return TERVERIFIKASI, f"HTTP {r.status}, isi berbeda dari halaman 'tidak ada'"
