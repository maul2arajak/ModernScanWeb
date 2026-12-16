"""Pemeriksaan header HTTP, cookie, deteksi teknologi, mixed content dan SRI."""

import re
import time
import urllib.parse
import urllib.request

from engine.config import (
    M_HTTP,
    SECURITY_HEADERS,
)
from engine.http_client import fetch_url, mk, result

# Header keamanan yang sudah usang: tidak lagi berguna atau malah berisiko.
HEADER_USANG = {
    "X-XSS-Protection": "filter XSS browser sudah dihapus dari browser modern dan pernah menimbulkan celah",
    "Expect-CT": "Certificate Transparency sudah wajib di browser modern; header ini dihapus",
    "Public-Key-Pins": "HPKP sudah dihapus dari browser karena berisiko mengunci situs sendiri",
    "Feature-Policy": "sudah digantikan standar yang lebih baru",
}

# (nama, fungsi pendeteksi pada header/cookie). `sig` dan `ck` sudah huruf kecil.
WAF_CDN = [
    ("Cloudflare", lambda h, sig, ck: "cloudflare" in sig or bool(h.get("CF-Ray"))),
    ("Akamai", lambda h, sig, ck: "akamai" in sig or bool(h.get("X-Akamai-Transformed"))),
    ("Sucuri", lambda h, sig, ck: bool(h.get("X-Sucuri-ID")) or "sucuri" in sig),
    ("Imperva Incapsula", lambda h, sig, ck: bool(h.get("X-Iinfo")) or "incap_ses" in ck or "visid_incap" in ck),
    ("AWS CloudFront", lambda h, sig, ck: bool(h.get("X-Amz-Cf-Id")) or "cloudfront" in (h.get("Via") or "").lower()),
    ("Fastly", lambda h, sig, ck: "fastly" in (h.get("X-Served-By") or "").lower() or bool(h.get("Fastly-Debug-Digest"))),
    ("Vercel", lambda h, sig, ck: "vercel" in sig or bool(h.get("X-Vercel-Id"))),
    ("Netlify", lambda h, sig, ck: "netlify" in sig or bool(h.get("X-Nf-Request-Id"))),
    ("Azure Front Door", lambda h, sig, ck: bool(h.get("X-Azure-Ref"))),
    ("DDoS-Guard", lambda h, sig, ck: "ddos-guard" in sig),
    ("StackPath", lambda h, sig, ck: "stackpath" in sig),
    ("BunnyCDN", lambda h, sig, ck: "bunnycdn" in sig),
    ("Google Cloud CDN", lambda h, sig, ck: "google frontend" in sig or "gws" == sig.strip()),
]


def deteksi_waf_cdn(headers, cookies):
    """Daftar nama WAF/CDN yang terlihat dari header respons dan cookie."""
    sig = " ".join(filter(None, [headers.get("Server"), headers.get("X-Powered-By"), headers.get("Via")])).lower()
    ck = " ".join(cookies).lower()
    return [nama for nama, fn in WAF_CDN if fn(headers, sig, ck)]


def check_http_basics(host, base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    findings, lines = [], []
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
        h = r.headers
        is_https = urllib.parse.urlparse(r.url).scheme == "https"
        server = h.get("Server") or "Tidak terdeteksi"
        powered = h.get("X-Powered-By") or "Tidak terdeteksi"

        lines += [
            f"Final URL      : {r.url}",
            f"Status Code    : {r.status}",
            f"Server         : {server}",
            f"X-Powered-By   : {powered}",
            "",
            "[Security Headers]",
        ]
        for name in SECURITY_HEADERS:
            val = h.get(name)
            lines.append(f"  [OK]      {name}: {val}" if val else f"  [MISSING] {name}")

        if is_https:
            hsts = h.get("Strict-Transport-Security")
            if not hsts:
                findings.append(mk("MEDIUM", M_HTTP, "Header keamanan hilang: Strict-Transport-Security",
                                   "Tambahkan: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
            else:
                m = re.search(r"max-age=(\d+)", hsts, re.I)
                if not m or int(m.group(1)) < 15552000:
                    findings.append(mk("LOW", M_HTTP, f"HSTS max-age terlalu pendek: {hsts}",
                                       "Gunakan max-age minimal 15552000 (180 hari), idealnya 31536000."))
        csp = h.get("Content-Security-Policy")
        if not csp:
            findings.append(mk("MEDIUM", M_HTTP, "Header keamanan hilang: Content-Security-Policy",
                               "Mulai dengan CSP ketat (default-src 'self') dan longgarkan seperlunya; mitigasi XSS."))
        elif re.search(r"(script-src|default-src)[^;]*'unsafe-(inline|eval)'", csp, re.I):
            findings.append(mk("LOW", M_HTTP, "CSP mengizinkan 'unsafe-inline'/'unsafe-eval' pada script",
                               "Gunakan nonce atau hash untuk script inline."))
        if not h.get("X-Frame-Options") and not (csp and "frame-ancestors" in csp.lower()):
            findings.append(mk("LOW", M_HTTP, "Tidak ada perlindungan clickjacking (X-Frame-Options / frame-ancestors)",
                               "Tambahkan X-Frame-Options: DENY atau CSP frame-ancestors 'none'."))
        if (h.get("X-Content-Type-Options") or "").lower() != "nosniff":
            findings.append(mk("LOW", M_HTTP, "X-Content-Type-Options: nosniff tidak diset",
                               "Tambahkan header X-Content-Type-Options: nosniff."))

        if not h.get("Referrer-Policy"):
            findings.append(mk("LOW", M_HTTP, "Header keamanan hilang: Referrer-Policy",
                               "Tambahkan: Referrer-Policy: strict-origin-when-cross-origin (atau no-referrer)."))
        if not h.get("Permissions-Policy"):
            findings.append(mk("INFO", M_HTTP, "Header Permissions-Policy tidak diset",
                               "Batasi fitur browser yang tidak dipakai, mis. Permissions-Policy: camera=(), microphone=(), geolocation=()."))
        if csp and re.search(r"(script-src|default-src)[^;]*(?:\s|^)(\*|https?:|data:)(?:\s|;|$)", csp, re.I):
            findings.append(mk("LOW", M_HTTP, "CSP terlalu longgar: script-src/default-src memakai wildcard atau skema umum",
                               "Ganti wildcard (*, https:, data:) dengan daftar host yang eksplisit, nonce, atau hash."))

        if server != "Tidak terdeteksi" and re.search(r"\d", server):
            findings.append(mk("LOW", M_HTTP, f"Versi server terungkap di header: {server}",
                               "Sembunyikan versi (nginx: server_tokens off; Apache: ServerTokens Prod)."))
        if powered != "Tidak terdeteksi":
            findings.append(mk("LOW", M_HTTP, f"X-Powered-By terungkap: {powered}",
                               "Hapus header X-Powered-By dari konfigurasi framework/server."))

        usang = [n for n in HEADER_USANG if h.get(n)]
        for n in usang:
            lines.append(f"  [USANG]   {n}: {h.get(n)}")
            findings.append(mk("INFO", M_HTTP, f"Header keamanan usang dipakai: {n} ({HEADER_USANG[n]})",
                               f"Hapus header {n}; andalkan Content-Security-Policy dan header modern lain."))

        waf_cookies = h.get_all("Set-Cookie") or []
        waf = deteksi_waf_cdn(h, waf_cookies)
        lines.append("")
        if waf:
            lines.append(f"[WAF/CDN] {', '.join(waf)}")
        else:
            lines.append("[WAF/CDN] tidak terdeteksi")
            findings.append(mk("INFO", M_HTTP, "Tidak terdeteksi WAF/CDN atau lapisan anti-bot di depan situs",
                               "Letakkan situs di belakang WAF/CDN (mis. Cloudflare) dan tambahkan pembatasan laju "
                               "untuk mengurangi scraping otomatis dan brute force."))

        # Cookie: get_all agar beberapa Set-Cookie tidak saling menimpa
        cookies = h.get_all("Set-Cookie") or []
        if cookies:
            lines += ["", "[Cookies]"]
        for raw in cookies:
            parts = [p.strip() for p in raw.split(";")]
            cname = parts[0].split("=", 1)[0].strip()
            attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
            missing = []
            if "httponly" not in attrs:
                missing.append("No HttpOnly")
            if is_https and "secure" not in attrs:
                missing.append("No Secure")
            if "samesite" not in attrs:
                missing.append("No SameSite")
            samesite = next((x.split("=", 1)[1].strip().lower() for x in parts[1:]
                             if x.lower().startswith("samesite=") and "=" in x), "")
            if samesite == "none" and "secure" not in attrs:
                findings.append(mk("MEDIUM", M_HTTP, f"Cookie '{cname}' memakai SameSite=None tanpa Secure",
                                   "Browser modern menolak cookie SameSite=None tanpa Secure; tambahkan atribut Secure."))
            if missing:
                summary = ", ".join(missing)
                lines.append(f"  [WEAK] {cname} ({summary})")
                sessionish = re.search(r"sess|auth|token|sid|jwt|login", cname, re.I)
                findings.append(mk("MEDIUM" if sessionish else "LOW", M_HTTP,
                                   f"Cookie '{cname}' lemah: {summary}",
                                   "Set atribut HttpOnly; Secure; SameSite=Lax (atau Strict) pada cookie."))
            else:
                lines.append(f"  [OK]   {cname}")

        # Deteksi teknologi dari header & penanda khas (bukan sekadar kata umum)
        sig = f"{server} {powered}".lower()
        body_l = r.body[:200000].lower()
        techs = set()
        if "cloudflare" in sig or h.get("CF-Ray"):
            techs.add("Cloudflare")
        if "wp-content" in body_l or "wp-includes" in body_l or 'content="wordpress' in body_l:
            techs.add("WordPress")
        if "/media/jui/" in body_l or 'content="joomla' in body_l:
            techs.add("Joomla")
        if "sites/default/files" in body_l or "drupal-settings-json" in body_l:
            techs.add("Drupal")
        if "laravel_session" in " ".join(cookies).lower():
            techs.add("Laravel")
        if "/_next/" in body_l or "__next_data__" in body_l:
            techs.add("Next.js")
        if "data-reactroot" in body_l or "react-dom" in body_l:
            techs.add("React")
        if "nginx" in sig:
            techs.add("Nginx")
        if "apache" in sig:
            techs.add("Apache")
        if "microsoft-iis" in sig:
            techs.add("Microsoft-IIS")
        if "asp.net" in sig or h.get("X-AspNet-Version"):
            techs.add("ASP.NET")
        if "php" in sig:
            techs.add("PHP")
        if techs:
            lines += ["", f"[Detected Tech]: {', '.join(sorted(techs))}"]

        # Subresource Integrity (mixed content diperiksa di modul forms agar tidak dihitung dua kali)
        ext_hosts = set()
        for tag in re.findall(r"<script\b[^>]*>", r.body, re.I):
            m = re.search(r"\bsrc=[\"']((?:https?:)?//[^\"']+)", tag, re.I)
            if m and "integrity=" not in tag.lower():
                h2 = urllib.parse.urlparse(urllib.parse.urljoin(r.url, m.group(1))).hostname
                if h2 and h2 != host:
                    ext_hosts.add(h2)
        if ext_hosts:
            shown = ", ".join(sorted(ext_hosts)[:5])
            findings.append(mk("LOW", M_HTTP, f"Script eksternal tanpa Subresource Integrity (SRI): {shown}",
                               "Tambahkan atribut integrity + crossorigin pada <script> pihak ketiga, atau host sendiri."))

        res = result(M_HTTP, "OK", t0, "\n".join(lines), findings)
        res["techs"] = sorted(techs)
        res["http_status"] = r.status
        return res
    except Exception as exc:
        return result(M_HTTP, "ERROR", t0, f"<{type(exc).__name__} {exc}>")
