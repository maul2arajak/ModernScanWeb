"""Analisis hasil crawl: form login, seluruh halaman, cookie sesi, dan akses halaman terproteksi tanpa login."""

import difflib
import re
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from engine.config import M_CRAWLER
from engine.http_client import mk

from .perayap import ambil_halaman, cari_form_password, sesi_baru


CSRF_RE = re.compile(r"csrf|xsrf|_token|authenticity_token|nonce|__requestverificationtoken", re.I)


SESSION_COOKIE_RE = re.compile(r"sess|sid|token|auth|jwt|login", re.I)


def contoh_url(urls, n=3):
    return ", ".join(urls[:n]) + (f" (+{len(urls) - n} lain)" if len(urls) > n else "")


def analisis_form_login(page):
    """Periksa form login dari HTML yang sudah diambil (tanpa request tambahan)."""
    url = page["url"]
    soup = BeautifulSoup(page["html"], "html.parser")
    findings = []
    for form in soup.find_all("form"):
        if not form.find("input", {"type": "password"}):
            continue
        method = (form.get("method") or "get").strip().lower()
        action = urljoin(url, form.get("action") or "")
        if urlparse(action).scheme == "http":
            findings.append(mk("HIGH", M_CRAWLER, f"Form login di {url} mengirim password lewat HTTP polos ({action})",
                               "Pastikan halaman login dan action form memakai HTTPS (dan alihkan HTTP ke HTTPS)."))
        if method == "get":
            findings.append(mk("HIGH", M_CRAWLER, f"Form login di {url} memakai method GET: password tampil di URL/log",
                               "Gunakan method=\"post\" untuk form login."))
        elif not any(CSRF_RE.search(i.get("name") or "") for i in form.find_all("input")):
            findings.append(mk("MEDIUM", M_CRAWLER, f"Form login di {url} tanpa indikasi CSRF token",
                               "Tambahkan anti-CSRF token dan cookie SameSite=Lax/Strict pada form login."))
    hdr = {k.lower(): v for k, v in page["headers"].items()}
    if "x-frame-options" not in hdr and "frame-ancestors" not in hdr.get("content-security-policy", "").lower():
        findings.append(mk("MEDIUM", M_CRAWLER, f"Halaman login {url} dapat di-iframe (tanpa X-Frame-Options/frame-ancestors): risiko clickjacking",
                           "Kirim header X-Frame-Options: DENY atau CSP frame-ancestors 'none' pada halaman login."))
    if urlparse(url).scheme != "https":
        findings.append(mk("HIGH", M_CRAWLER, f"Halaman login {url} dilayani lewat HTTP (tanpa enkripsi)",
                           "Layani halaman login hanya lewat HTTPS."))
    return findings


def analisis_seluruh_halaman(pages):
    """Temuan agregat atas SEMUA halaman (satu temuan per jenis masalah, bukan per halaman)."""
    findings = []
    n = len(pages)
    if not n:
        return findings
    tanpa = {"x-content-type-options": [], "x-frame-options": [], "content-security-policy": []}
    csrf_hilang, https_form = [], []
    for p in pages:
        hdr = {k.lower(): v for k, v in p["headers"].items()}
        for h in tanpa:
            if h == "x-frame-options":
                if "x-frame-options" not in hdr and "frame-ancestors" not in hdr.get("content-security-policy", "").lower():
                    tanpa[h].append(p["url"])
            elif h not in hdr:
                tanpa[h].append(p["url"])
        soup = BeautifulSoup(p["html"], "html.parser")
        for form in soup.find_all("form"):
            if (form.get("method") or "get").lower() == "post" and not any(
                    CSRF_RE.search(i.get("name") or "") for i in form.find_all("input")) and not form.find("input", {"type": "password"}):
                csrf_hilang.append(p["url"])
            if urlparse(p["url"]).scheme == "https" and urlparse(urljoin(p["url"], form.get("action") or "")).scheme == "http":
                https_form.append(p["url"])
    fix = {"x-content-type-options": "Tambahkan header X-Content-Type-Options: nosniff di seluruh respons HTML.",
           "x-frame-options": "Tambahkan X-Frame-Options: SAMEORIGIN/DENY atau CSP frame-ancestors di seluruh halaman.",
           "content-security-policy": "Terapkan Content-Security-Policy yang membatasi sumber script/style."}
    label = {"x-content-type-options": "X-Content-Type-Options", "x-frame-options": "X-Frame-Options/frame-ancestors",
             "content-security-policy": "Content-Security-Policy"}
    for h, urls in tanpa.items():
        if urls:
            findings.append(mk("LOW", M_CRAWLER, f"{len(urls)} dari {n} halaman hasil crawl tanpa {label[h]}: {contoh_url(urls)}", fix[h]))
    if csrf_hilang:
        urls = list(dict.fromkeys(csrf_hilang))
        findings.append(mk("MEDIUM", M_CRAWLER, f"Form POST tanpa indikasi CSRF token di {len(urls)} halaman: {contoh_url(urls)}",
                           "Tambahkan anti-CSRF token pada semua form yang mengubah data."))
    if https_form:
        urls = list(dict.fromkeys(https_form))
        findings.append(mk("HIGH", M_CRAWLER, f"Halaman HTTPS dengan form yang mengirim data ke http:// di {len(urls)} halaman: {contoh_url(urls)}",
                           "Ubah action form menjadi https://."))
    return findings


def analisis_cookie_sesi(cookies, https):
    findings, bad = [], {"httponly": [], "secure": [], "samesite": []}
    for c in cookies:
        if not SESSION_COOKIE_RE.search(c["name"]):
            continue
        if not c["httponly"]:
            bad["httponly"].append(c["name"])
        if https and not c["secure"]:
            bad["secure"].append(c["name"])
        if not c["samesite"]:
            bad["samesite"].append(c["name"])
    if bad["httponly"]:
        findings.append(mk("MEDIUM", M_CRAWLER, f"Cookie sesi tanpa HttpOnly: {', '.join(bad['httponly'])}",
                           "Set flag HttpOnly agar tidak bisa dibaca JavaScript (mitigasi pencurian sesi lewat XSS)."))
    if bad["secure"]:
        findings.append(mk("MEDIUM", M_CRAWLER, f"Cookie sesi tanpa Secure di situs HTTPS: {', '.join(bad['secure'])}",
                           "Set flag Secure agar cookie hanya dikirim lewat HTTPS."))
    if bad["samesite"]:
        findings.append(mk("LOW", M_CRAWLER, f"Cookie sesi tanpa SameSite: {', '.join(bad['samesite'])}",
                           "Set SameSite=Lax atau Strict untuk mengurangi risiko CSRF."))
    return findings


def cek_akses_tanpa_login(auth_only_pages, base_site, timeout, headers):
    """Halaman yang hanya ditemukan setelah login: coba buka TANPA sesi. Bila isinya sama, akses kontrol bocor."""
    findings, anon = [], sesi_baru(headers)
    for p in auth_only_pages[:15]:
        try:
            got = ambil_halaman(anon, p["url"], base_site, timeout)
        except (requests.RequestException, OSError):
            continue
        if not got or got[1] != 200 or cari_form_password(BeautifulSoup(got[3], "html.parser")):
            continue
        sim = difflib.SequenceMatcher(None, p["html"][:20000], got[3][:20000]).quick_ratio()
        if sim >= 0.95 and difflib.SequenceMatcher(None, p["html"][:20000], got[3][:20000]).ratio() >= 0.95:
            findings.append(mk("HIGH", M_CRAWLER,
                               f"Halaman terproteksi dapat dibuka TANPA login (isi sama dengan versi login): {p['url']}",
                               "Terapkan pengecekan autentikasi/otorisasi di sisi server pada setiap route; jangan hanya menyembunyikan tautan."))
    return findings
