"""Eksposur mesin pencari: robots.txt, sitemap.xml, directory listing, Google Dork."""

import re
import time
import urllib.parse
import urllib.request

from engine.config import (
    M_DORK, M_SEO,
)
from engine.http_client import fetch_url, mk, result
from engine.checks.dns_checks import registrable_domain


def check_search_exposure(base_url, timeout=10, custom_headers=None):
    """Tes Eksposur Mesin Pencari: analisis robots.txt dan sitemap.xml."""
    t0 = time.time()
    p = urllib.parse.urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}/"
    findings, lines = [], []

    sensitive_keywords = (
        "/admin", "/administrator", "/wp-admin", "/backup", "/backups",
        "/db", "/database", "/private", "/secret", "/internal", "/cpanel",
        "/phpmyadmin", "/config", "/.env", "/.git", "/staging", "/dev", "/api/internal",
    )

    # 1. robots.txt
    try:
        r_rob = fetch_url(urllib.parse.urljoin(root, "robots.txt"), timeout=timeout, headers=custom_headers)
        if r_rob.status == 200 and ("user-agent" in r_rob.body.lower() or "disallow" in r_rob.body.lower()):
            disallows = re.findall(r"(?im)^\s*Disallow:\s*(\S+)", r_rob.body)
            lines.append(f"  [200] /robots.txt ditemukan ({len(disallows)} aturan Disallow)")
            if any(d.strip() == "/" for d in disallows) and re.search(r"(?im)^\s*User-agent:\s*\*", r_rob.body):
                lines.append("  [WARN]    robots.txt memblokir seluruh situs (Disallow: /)")
                findings.append(mk(
                    "MEDIUM", M_SEO,
                    "Seluruh situs diblokir dari mesin pencari lewat robots.txt (Disallow: /)",
                    "Hapus 'Disallow: /' untuk User-agent: * bila situs harus terindeks (sering tertinggal dari mode staging)."
                ))
            leaked = [d for d in disallows if any(kw in d.lower() for kw in sensitive_keywords)]
            if leaked:
                shown = ", ".join(leaked[:5])
                lines.append(f"  [WARN]    Path sensitif tercantum di robots.txt: {shown}")
                findings.append(mk(
                    "LOW", M_SEO,
                    f"robots.txt mencantumkan path sensitif: {shown}",
                    "Jangan mengandalkan robots.txt untuk menyembunyikan halaman rahasia; lindungi dengan autentikasi/kontrol akses di server."
                ))
        else:
            lines.append(f"  [{r_rob.status}] /robots.txt tidak ditemukan")
            findings.append(mk(
                "INFO", M_SEO,
                "File /robots.txt tidak ditemukan",
                "Tambahkan robots.txt untuk mengatur pengindeksan mesin pencari secara terkontrol."
            ))
    except Exception as exc:
        lines.append(f"  [ERR] /robots.txt gagal diakses: {exc}")

    # 2. sitemap.xml
    try:
        r_map = fetch_url(urllib.parse.urljoin(root, "sitemap.xml"), timeout=timeout, headers=custom_headers)
        if r_map.status == 200 and ("<urlset" in r_map.body.lower() or "<sitemapindex" in r_map.body.lower()):
            locs = re.findall(r"<loc>(.*?)</loc>", r_map.body, re.I)
            lines.append(f"  [200] /sitemap.xml ditemukan ({len(locs)} URL)")
            leaked_map = [u for u in locs if any(kw in u.lower() for kw in sensitive_keywords)]
            if leaked_map:
                shown = ", ".join(leaked_map[:3])
                findings.append(mk(
                    "MEDIUM", M_SEO,
                    f"sitemap.xml mengekspos URL sensitif ke mesin pencari: {shown}",
                    "Hapus URL admin/staging/internal dari sitemap.xml dan tambahkan header X-Robots-Tag: noindex."
                ))
        else:
            lines.append(f"  [{r_map.status}] /sitemap.xml tidak ditemukan")
    except Exception:
        pass

    # 3. Halaman utama terblokir dari indeks (sering tidak disengaja: sisa mode staging)
    try:
        r_home = fetch_url(root, timeout=timeout, headers=custom_headers)
        xrt = (r_home.headers.get("X-Robots-Tag") or "").lower()
        meta = re.search(r"<meta[^>]+name=[\"']robots[\"'][^>]+content=[\"']([^\"']+)", r_home.body or "", re.I) or \
            re.search(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']robots[\"']", r_home.body or "", re.I)
        if "noindex" in xrt or (meta and "noindex" in meta.group(1).lower()):
            sumber = "header X-Robots-Tag" if "noindex" in xrt else "meta robots"
            lines.append(f"  [WARN]    Halaman utama noindex ({sumber})")
            findings.append(mk(
                "MEDIUM", M_SEO,
                f"Halaman utama diblokir dari mesin pencari lewat {sumber} (noindex)",
                "Hapus noindex bila situs memang harus muncul di pencarian (sering tertinggal dari mode staging)."
            ))
    except Exception:
        pass

    return result(M_SEO, "OK", t0, "\n".join(lines), findings)


def check_google_dork_exposure(host, base_url, timeout=8, custom_headers=None):
    """Cek Directory Listing terbuka dan buat daftar Google Dork audit untuk verifikasi indeks Google."""
    t0 = time.time()
    p = urllib.parse.urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}/"
    domain = registrable_domain(host) or host
    findings, lines = [], [f"Target Domain: {domain}"]

    # 1. Cek Directory Listing terbuka pada direktori umum
    common_dirs = ("/uploads/", "/backup/", "/backups/", "/assets/", "/files/", "/images/", "/logs/")
    exposed_dirs = []
    for d in common_dirs:
        try:
            r = fetch_url(urllib.parse.urljoin(root, d.lstrip("/")), timeout=min(timeout, 6), headers=custom_headers)
            if r.status == 200 and re.search(r"<title>\s*Index of\s*/|Parent Directory|Directory listing for", r.body or "", re.I):
                exposed_dirs.append(d)
                lines.append(f"  [WARN]    Directory Listing aktif: {d}")
        except Exception:
            continue

    if exposed_dirs:
        shown = ", ".join(exposed_dirs)
        findings.append(mk(
            "MEDIUM", M_DORK,
            f"Directory Listing terbuka di server: {shown}",
            "Matikan directory listing (Nginx: autoindex off; Apache: Options -Indexes) agar isi folder tidak terindeks Google."
        ))
    else:
        lines.append("  [OK]      Tidak ditemukan Directory Listing terbuka pada direktori umum.")

    # 2. Daftar Google Dork siap pakai untuk audit eksposur indeks Google
    if registrable_domain(host):
        dorks = [
            ("File sensitif & backup", f"site:{domain} ext:env OR ext:sql OR ext:bak OR ext:log OR ext:old"),
            ("Halaman login & admin", f"site:{domain} inurl:admin OR inurl:login OR inurl:dashboard OR inurl:phpmyadmin"),
            ("Directory listing", f'site:{domain} intitle:"index of"'),
            ("Dokumen publik", f"site:{domain} ext:pdf OR ext:docx OR ext:xlsx OR ext:csv"),
            ("Subdomain terindeks", f"site:*.{domain} -www"),
        ]
        lines.append("")
        lines.append("[Query Audit Indeks Google (Google Dorks)]")
        for label, q in dorks:
            g_url = "https://www.google.com/search?q=" + urllib.parse.quote_plus(q)
            lines.append(f"  - {label}: {q}")
            lines.append(f"    Link: {g_url}")

        findings.append(mk(
            "INFO", M_DORK,
            f"Audit Eksposur Indeks Google: 5 query Google Dork disiapkan untuk {domain} (file sensitif, admin, directory listing, dokumen, subdomain)",
            f"Buka laporan HTML/TXT untuk menguji query 'site:{domain} ext:env OR ext:sql OR ext:bak' di Google dan pastikan tidak ada file privat terindeks."
        ))

    return result(M_DORK, "OK", t0, "\n".join(lines), findings)
