"""Konten eksternal: host pihak ketiga, SRI pada stylesheet, iframe tanpa sandbox, target=_blank."""

import re
import time
import urllib.parse

from engine.checks.dns_checks import registrable_domain
from engine.config import M_EXTERNAL
from engine.http_client import fetch_url, mk, result

# CSS dinamis per browser: SRI tidak mungkin dipakai, jadi tidak dihitung sebagai masalah.
CSS_DINAMIS = {"fonts.googleapis.com", "use.typekit.net", "p.typekit.net", "fonts.bunny.net"}


def _host(url, base):
    return (urllib.parse.urlparse(urllib.parse.urljoin(base, url)).hostname or "").lower()


def _sama_situs(host, situs, domain):
    return host == situs or (domain and (host == domain or host.endswith("." + domain)))


def check_external_content(host, base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
    except Exception as exc:
        return result(M_EXTERNAL, "ERROR", t0, f"<{type(exc).__name__} {exc}>")

    body, base = (r.body or "")[:400000], r.url
    situs = (urllib.parse.urlparse(base).hostname or host).lower()
    domain = registrable_domain(situs)
    findings, lines = [], [f"URL diperiksa: {base} (HTTP {r.status})"]

    def luar(h):
        return bool(h) and not _sama_situs(h, situs, domain)

    pihak_ketiga, css_tanpa_sri, iframe_tanpa_sandbox = set(), set(), set()

    for tag in re.findall(r"<script\b[^>]*>", body, re.I):
        m = re.search(r"\bsrc=[\"']([^\"']+)", tag, re.I)
        if m and luar(_host(m.group(1), base)):
            pihak_ketiga.add(_host(m.group(1), base))
    for tag in re.findall(r"<link\b[^>]*>", body, re.I):
        if not re.search(r"rel=[\"']?[^\"'>]*stylesheet", tag, re.I):
            continue
        m = re.search(r"\bhref=[\"']([^\"']+)", tag, re.I)
        if not m:
            continue
        h = _host(m.group(1), base)
        if luar(h):
            pihak_ketiga.add(h)
            if "integrity=" not in tag.lower() and h not in CSS_DINAMIS:
                css_tanpa_sri.add(h)
    for tag in re.findall(r"<iframe\b[^>]*>", body, re.I):
        m = re.search(r"\bsrc=[\"']([^\"']+)", tag, re.I)
        if m and luar(_host(m.group(1), base)):
            h = _host(m.group(1), base)
            pihak_ketiga.add(h)
            if "sandbox" not in tag.lower():
                iframe_tanpa_sandbox.add(h)

    blank = 0
    for tag in re.findall(r"<a\b[^>]*>", body, re.I):
        if re.search(r"target=[\"']?_blank", tag, re.I) and not re.search(r"rel=[\"'][^\"']*noopener", tag, re.I):
            m = re.search(r"\bhref=[\"']([^\"']+)", tag, re.I)
            if m and luar(_host(m.group(1), base)):
                blank += 1

    if pihak_ketiga:
        shown = ", ".join(sorted(pihak_ketiga)[:8])
        lines.append(f"  [INFO]    Host pihak ketiga ({len(pihak_ketiga)}): {shown}")
        findings.append(mk("INFO", M_EXTERNAL, f"Halaman memuat sumber dari {len(pihak_ketiga)} host pihak ketiga: {shown}",
                           "Muat hanya dari pihak yang dipercaya, dan batasi lewat Content-Security-Policy."))
    else:
        lines.append("  [OK]      Tidak ada sumber dari host pihak ketiga.")
    if css_tanpa_sri:
        shown = ", ".join(sorted(css_tanpa_sri)[:5])
        lines.append(f"  [WARN]    Stylesheet eksternal tanpa SRI: {shown}")
        findings.append(mk("LOW", M_EXTERNAL, f"Stylesheet eksternal tanpa Subresource Integrity (SRI): {shown}",
                           "Tambahkan atribut integrity + crossorigin pada <link rel=stylesheet> pihak ketiga, atau host sendiri."))
    if iframe_tanpa_sandbox:
        shown = ", ".join(sorted(iframe_tanpa_sandbox)[:5])
        lines.append(f"  [INFO]    iframe tanpa sandbox: {shown}")
        findings.append(mk("INFO", M_EXTERNAL, f"iframe pihak ketiga tanpa atribut sandbox: {shown}",
                           "Tambahkan sandbox (mis. sandbox=\"allow-scripts allow-same-origin\") dan izinkan seperlunya."))
    if blank:
        lines.append(f"  [INFO]    Tautan target=\"_blank\" tanpa rel=noopener: {blank}")
        findings.append(mk("INFO", M_EXTERNAL, f"{blank} tautan target=\"_blank\" ke situs luar tanpa rel=\"noopener\"",
                           "Tambahkan rel=\"noopener noreferrer\" (browser modern sudah menerapkan noopener otomatis)."))
    res = result(M_EXTERNAL, "OK", t0, "\n".join(lines), findings)
    res["http_status"] = r.status
    return res
