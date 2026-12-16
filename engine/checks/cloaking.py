"""Perbandingan respons Browser vs Googlebot untuk mendeteksi cloaking/SEO spam."""

import re
import time

from engine.config import (
    M_CLOAKING,
)
from engine.http_client import fetch_url, mk, result


def _statistik(html_str):
    """(jumlah kata, jumlah tautan, teks H1 pertama) dari HTML mentah."""
    html_str = html_str or ""
    tanpa_skrip = re.sub(r"<(script|style)\b.*?</\1>", " ", html_str, flags=re.I | re.S)
    teks = re.sub(r"<[^>]+>", " ", tanpa_skrip)
    kata = len(re.findall(r"\w+", teks))
    tautan = len(re.findall(r"<a\b[^>]*href=", tanpa_skrip, re.I))
    m = re.search(r"<h1[^>]*>(.*?)</h1>", tanpa_skrip, re.I | re.S)
    h1 = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(1))).strip() if m else ""
    return kata, tautan, h1


def _selisih(a, b):
    return abs(a - b) / max(a, b, 1)


# Status yang biasa dikirim WAF saat menolak "Googlebot" palsu (bukan dari IP Google asli).
_STATUS_WAF = {401, 403, 406, 429, 503}


def check_cloaking_googlebot(base_url, timeout=10, custom_headers=None):
    """Membandingkan respons Browser biasa vs Googlebot untuk mendeteksi cloaking / SEO spam."""
    t0 = time.time()
    browser_hdrs = dict(custom_headers or {})
    browser_hdrs["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"

    bot_hdrs = dict(custom_headers or {})
    bot_hdrs["User-Agent"] = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

    try:
        r_browser = fetch_url(base_url, timeout=timeout, headers=browser_hdrs)
        r_bot = fetch_url(base_url, timeout=timeout, headers=bot_hdrs)
    except Exception as exc:
        return result(M_CLOAKING, "ERROR", t0, f"Gagal membandingkan Browser vs Googlebot: {exc}", [])

    def _title(html_str):
        m = re.search(r"<title[^>]*>(.*?)</title>", html_str or "", re.I | re.S)
        return re.sub(r"\s+", " ", m.group(1)).strip() if m else "(tanpa title)"

    t_browser = _title(r_browser.body)
    t_bot = _title(r_bot.body)
    len_b = len(r_browser.body or "")
    len_g = len(r_bot.body or "")
    max_len = max(len_b, len_g, 1)
    diff_ratio = abs(len_b - len_g) / max_len

    lines = [
        f"Browser   : HTTP {r_browser.status} | {len_b} byte | Title: {t_browser[:80]}",
        f"Googlebot : HTTP {r_bot.status} | {len_g} byte | Title: {t_bot[:80]}",
        f"Selisih ukuran konten: {diff_ratio * 100:.1f}%",
    ]
    w_b, l_b, h1_b = _statistik(r_browser.body)
    w_g, l_g, h1_g = _statistik(r_bot.body)
    sel_kata, sel_tautan = _selisih(w_b, w_g), _selisih(l_b, l_g)
    lines.append(f"Selisih kata: {sel_kata * 100:.0f}% ({w_b} vs {w_g}) | tautan: {sel_tautan * 100:.0f}% ({l_b} vs {l_g})")
    findings = []

    def _meta(html_str):
        rb = re.search(r"<meta[^>]+name=[\"']robots[\"'][^>]+content=[\"']([^\"']+)", html_str or "", re.I)
        cn = re.search(r"<link[^>]+rel=[\"']canonical[\"'][^>]+href=[\"']([^\"']+)", html_str or "", re.I)
        return (rb.group(1).strip().lower() if rb else ""), (cn.group(1).strip() if cn else "")

    rob_b, can_b = _meta(r_browser.body)
    rob_g, can_g = _meta(r_bot.body)
    extra = []
    if r_browser.url != r_bot.url:
        extra.append(mk(
            "MEDIUM", M_CLOAKING,
            f"Tujuan redirect berbeda: Browser ke {r_browser.url[:70]}, Googlebot ke {r_bot.url[:70]}",
            "Redirect yang bergantung pada User-Agent adalah ciri klasik situs diretas; periksa .htaccess, plugin, dan WAF."
        ))
    if rob_b != rob_g or (can_b and can_g and can_b != can_g):
        extra.append(mk(
            "MEDIUM", M_CLOAKING,
            f"meta robots/canonical berbeda untuk Googlebot (browser: '{rob_b or '-'}' | '{can_b[:40] or '-'}', "
            f"Googlebot: '{rob_g or '-'}' | '{can_g[:40] or '-'}')",
            "Sinyal indeks yang berbeda per User-Agent menandakan konten disisipkan khusus mesin pencari."
        ))
    lines.append(f"URL akhir : Browser {r_browser.url} | Googlebot {r_bot.url}")

    waf_menolak = r_browser.status == 200 and r_bot.status in _STATUS_WAF
    if waf_menolak:
        # Googlebot sungguhan diverifikasi lewat IP; penolakan terhadap User-Agent palsu itu wajar.
        findings.append(mk(
            "INFO", M_CLOAKING,
            f"Respons berbeda antara Browser (HTTP {r_browser.status}) dan Googlebot (HTTP {r_bot.status}): "
            "kemungkinan WAF menolak Googlebot palsu",
            "Biasanya wajar: WAF/CDN memverifikasi Googlebot lewat IP. Pastikan Googlebot asli tetap diizinkan "
            "(cek di Google Search Console > Inspeksi URL)."))
    elif r_browser.status != r_bot.status:
        findings.append(mk(
            "MEDIUM", M_CLOAKING,
            f"Respons berbeda antara Browser (HTTP {r_browser.status}) dan Googlebot (HTTP {r_bot.status})",
            "Periksa konfigurasi WAF/server dan pastikan situs tidak disusupi skrip cloaking atau SEO spam."
        ))
    elif t_browser.lower() != t_bot.lower():
        findings.append(mk(
            "MEDIUM", M_CLOAKING,
            f"Judul halaman berbeda antara Browser ('{t_browser[:40]}') dan Googlebot ('{t_bot[:40]}')",
            "Periksa kemungkinan cloaking / injeksi konten khusus mesin pencari (mis. judi/spam SEO di file index.php atau .htaccess)."
        ))
    elif diff_ratio > 0.35 and abs(len_b - len_g) > 1500:
        findings.append(mk(
            "LOW", M_CLOAKING,
            f"Ukuran konten Browser vs Googlebot berbeda signifikan ({diff_ratio * 100:.0f}%)",
            "Pastikan perbedaan ini memang bagian dari rendering normal (mis. SSR/bot prerender), bukan skrip cloaking."
        ))
    else:
        lines.append("  [OK]      Tidak terdeteksi indikasi cloaking antara Browser dan Googlebot.")

    if r_browser.status == r_bot.status == 200:
        if h1_b.lower() != h1_g.lower() and (h1_b or h1_g):
            extra.append(mk(
                "MEDIUM", M_CLOAKING,
                f"H1 berbeda antara Browser ('{h1_b[:40] or '-'}') dan Googlebot ('{h1_g[:40] or '-'}')",
                "Heading utama yang berbeda per User-Agent adalah tanda konten disisipkan khusus mesin pencari."))
        if sel_kata > 0.35 and abs(w_b - w_g) > 150:
            extra.append(mk(
                "LOW", M_CLOAKING,
                f"Jumlah kata Browser vs Googlebot berbeda {sel_kata * 100:.0f}% ({w_b} vs {w_g}); "
                f"tautan berbeda {sel_tautan * 100:.0f}%",
                "Pastikan perbedaan berasal dari rendering normal, bukan konten tersembunyi di balik JavaScript."))
    findings.extend(extra)
    if extra and any("[OK]" in x for x in lines):
        lines = [x for x in lines if "[OK]" not in x]
    return result(M_CLOAKING, "OK", t0, "\n".join(lines), findings)
