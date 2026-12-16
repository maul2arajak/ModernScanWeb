"""Perayap (crawler) satu situs: BFS dengan batas halaman/kedalaman, tanpa keluar situs, tanpa tautan logout/delete."""

import hashlib
import re
import time
from collections import deque
from urllib.parse import urldefrag, urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup

from engine.config import CONFIG, MAX_BODY, USER_AGENT
from engine.http_client import guard_url


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # sama seperti http_client (lab self-signed)


AUTH_PATHS = [
    "/login", "/signin", "/auth/login", "/register",
    "/signup", "/forgot-password", "/admin", "/admin/login",
]


SKIP_EXT = {".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".map", ".woff", ".woff2",
            ".ttf", ".pdf", ".zip", ".gz", ".tar", ".mp3", ".mp4", ".avi", ".mov", ".doc", ".docx", ".xls", ".xlsx"}


# Tautan GET yang bisa punya efek samping (keluar sesi, hapus data): jangan diikuti.
SKIP_PATH_RE = re.compile(r"log-?out|sign-?out|delete|remove|destroy", re.I)


MAX_REDIRECTS = 5

# Variasi URL dengan path + nama parameter sama (mis. /produk?id=1..1000) cukup diambil beberapa saja.
MAKS_VARIAN = 3
MAKS_SITEMAP = 500


def host_situs(url):
    host = (urlparse(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def bersihkan_url(url):
    return urldefrag(url)[0].rstrip("/")


def sesi_baru(headers=None):
    s = requests.Session()
    s.verify = False
    s.headers.update({"User-Agent": USER_AGENT})
    s.headers.update(headers or {})
    if CONFIG.get("proxy"):
        s.proxies = {"http": CONFIG["proxy"], "https": CONFIG["proxy"]}
    return s


def baca_isi(resp):
    raw = b""
    for chunk in resp.iter_content(65536):
        raw += chunk
        if len(raw) >= MAX_BODY:
            break
    return raw.decode(resp.encoding or "utf-8", errors="replace")


def ambil_halaman(session, url, base_site, timeout, method="GET", data=None):
    """Request dengan redirect manual (tiap hop dicek guard + satu situs).

    Mengembalikan (url_akhir, status, header, teks) untuk respons HTML, atau None bila gagal/bukan HTML/keluar situs.
    Status 4xx tetap dikembalikan bila `method` bukan GET (perlu untuk menilai login), selain itu None.
    """
    for _ in range(MAX_REDIRECTS + 1):
        guard_url(url)
        resp = session.request(method, url, data=data, timeout=timeout, allow_redirects=False, stream=True)
        try:
            if resp.is_redirect and resp.headers.get("Location"):
                url = urljoin(url, resp.headers["Location"])
                if host_situs(url) != base_site or urlparse(url).scheme not in ("http", "https"):
                    return None
                method, data = "GET", None  # redirect pasca-POST selalu GET
                continue
            if "text/html" not in resp.headers.get("Content-Type", "").lower():
                return None
            if resp.status_code >= 400 and method == "GET":
                return None
            return url, resp.status_code, dict(resp.headers), baca_isi(resp)
        finally:
            resp.close()
    return None


def url_dari_sitemap(session, base_url, base_site, timeout):
    """URL satu situs dari /sitemap.xml (termasuk halaman yang tidak punya tautan masuk)."""
    antre, hasil = [urljoin(base_url, "/sitemap.xml")], []
    for _ in range(5):  # sitemap index: maksimal 5 file
        if not antre:
            break
        try:
            url = antre.pop(0)
            guard_url(url)
            resp = session.request("GET", url, timeout=timeout, allow_redirects=False, stream=True)
            try:
                teks = baca_isi(resp) if resp.status_code == 200 else ""
            finally:
                resp.close()
        except Exception:  # sitemap bersifat tambahan; kegagalan tidak menghentikan crawl
            continue
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", teks)[:MAKS_SITEMAP]:
            loc = loc.replace("&amp;", "&")
            p = urlparse(loc)
            if p.scheme not in ("http", "https") or host_situs(loc) != base_site or SKIP_PATH_RE.search(p.path):
                continue
            (antre if p.path.endswith(".xml") else hasil).append(loc)
    return hasil[:MAKS_SITEMAP]


def _kunci_varian(url):
    p = urlparse(url)
    return (p.path, tuple(sorted(k.split("=")[0] for k in p.query.split("&")))) if p.query else None


def cari_form_password(soup):
    for form in soup.find_all("form"):
        if form.find("input", {"type": "password"}):
            return form
    return None


def crawl_site(base_url: str, max_pages: int = 30, max_depth: int = 2, timeout: int = 8,
               headers: dict | None = None, session=None, probe_auth_paths: bool = True,
               awal: tuple = (), batas_detik: float | None = None) -> dict:
    base_site = host_situs(base_url)
    session = session or sesi_baru(headers)
    visited, seen_final, seen_body = set(), set(), set()
    mulai, varian, dilewati_varian = time.monotonic(), {}, 0
    queue = deque([(base_url, 0, False)])
    queue.extend((u, 0, False) for u in awal if host_situs(u) == base_site)  # alamat yang diketik pengguna
    if probe_auth_paths:  # kandidat halaman login/auth; tebakan ini tidak mengurangi jatah halaman
        for path in AUTH_PATHS:
            queue.append((urljoin(base_url, path), 1, True))
    queue.extend((u, 1, False) for u in url_dari_sitemap(session, base_url, base_site, timeout))

    pages, login_pages, requests_made = [], [], 0
    terpakai, berhenti = 0, None
    while queue:
        if terpakai >= max_pages:
            berhenti = f"batas {max_pages} halaman tercapai"
            break
        if batas_detik and time.monotonic() - mulai > batas_detik:
            berhenti = f"batas waktu crawl {int(batas_detik)} detik tercapai"
            break
        url, depth, tebakan = queue.popleft()
        clean_url = bersihkan_url(url)
        if clean_url in visited or depth > max_depth:
            continue
        visited.add(clean_url)
        kunci = _kunci_varian(clean_url)
        if kunci:
            varian[kunci] = varian.get(kunci, 0) + 1
            if varian[kunci] > MAKS_VARIAN:
                dilewati_varian += 1
                continue
        requests_made += 1
        terpakai += 0 if tebakan else 1
        try:
            got = ambil_halaman(session, clean_url, base_site, timeout)
        except (requests.RequestException, OSError):
            continue
        if not got:
            continue
        final_url, status, resp_headers, text = got

        # Hindari duplikat: redirect ke halaman yang sama, atau SPA yang membalas 200 untuk path tebakan apa pun.
        final_clean = bersihkan_url(final_url)
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        if final_clean in seen_final or digest in seen_body:
            continue
        seen_final.add(final_clean)
        visited.add(final_clean)
        seen_body.add(digest)

        soup = BeautifulSoup(text, "html.parser")
        forms = soup.find_all("form")
        has_password = cari_form_password(soup) is not None
        page = {"url": final_url, "status": status, "forms_count": len(forms), "is_login_or_auth": has_password,
                "html": text, "headers": resp_headers}
        pages.append(page)
        if has_password:
            login_pages.append(page)

        if depth < max_depth:
            for a in soup.find_all("a", href=True):
                nxt = urljoin(final_url, a["href"])
                p = urlparse(nxt)
                if p.scheme not in ("http", "https") or host_situs(nxt) != base_site:
                    continue
                if SKIP_PATH_RE.search(p.path) or any(p.path.lower().endswith(e) for e in SKIP_EXT):
                    continue
                queue.append((nxt, depth + 1, False))

    cookies = [{"name": c.name, "secure": c.secure, "httponly": c.has_nonstandard_attr("HttpOnly"),
                "samesite": c.get_nonstandard_attr("SameSite")} for c in session.cookies]
    return {"total_pages": len(pages), "pages": pages, "login_pages": login_pages,
            "requests_made": requests_made, "cookies": cookies,
            "berhenti": berhenti, "dilewati_varian": dilewati_varian}


def tanda_tangan_form(html, url_halaman):
    """Daftar 'tanda tangan' tiap form di halaman: (method, path action, nama field terurut).

    Form yang sama di banyak halaman (mis. kotak pencarian di navbar) punya tanda tangan sama,
    sehingga cukup diuji satu kali.
    """
    hasil = []
    try:
        soup = BeautifulSoup(html or "", "html.parser")
    except Exception:
        return hasil
    for f in soup.find_all("form"):
        aksi = urljoin(url_halaman, f.get("action") or url_halaman)
        metode = (f.get("method") or "get").lower()
        nama = tuple(sorted({i.get("name") for i in f.find_all(["input", "select", "textarea"]) if i.get("name")}))
        if any(i.get("type", "").lower() == "password" for i in f.find_all("input")):
            continue  # form login tidak di-fuzz (tanpa brute force / tebak password)
        hasil.append((metode, urlparse(aksi).path, nama))
    return hasil


def kumpulkan_target_uji(pages, batas=25):
    """Dari halaman hasil crawl: URL berparameter (GET) dan halaman berisi form non-login (untuk sqlmap/wapiti).

    Endpoint yang sama (path + nama parameter sama) hanya diambil sekali; halaman form hanya dipilih bila
    membawa form yang BELUM pernah terlihat di halaman lain (dedupe berdasarkan method+action+nama field).
    """
    url_param, halaman_form, kunci_terlihat, form_terlihat = [], [], set(), set()
    for pg in pages:
        pu = urlparse(pg["url"])
        if pu.query:
            kunci = (pu.path, tuple(sorted(k.split("=")[0] for k in pu.query.split("&"))))
            if kunci not in kunci_terlihat:
                kunci_terlihat.add(kunci)
                url_param.append(pg["url"])
        if pg["forms_count"] and not pg["is_login_or_auth"]:
            baru = [t for t in tanda_tangan_form(pg.get("html"), pg["url"]) if t not in form_terlihat]
            if baru:
                form_terlihat.update(baru)
                halaman_form.append(pg["url"])
    return {"url_berparameter": url_param[:batas], "halaman_form": list(dict.fromkeys(halaman_form))[:batas]}
