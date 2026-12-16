"""Indikasi awal kepatuhan GDPR dan PCI DSS (pemeriksaan permukaan)."""

import re
import time
import urllib.parse
import urllib.request

from engine.config import (
    M_COMPLIANCE,
)
from engine.http_client import fetch_url, mk, result


# Host pelacak/analitik/iklan pihak ketiga yang umum.
TRACKER = {
    "Google Analytics": ("google-analytics.com", "googletagmanager.com/gtag"),
    "Google Tag Manager": ("googletagmanager.com/gtm",),
    "Google Ads / DoubleClick": ("doubleclick.net", "googleadservices.com", "googlesyndication.com"),
    "Meta Pixel": ("connect.facebook.net", "facebook.com/tr"),
    "TikTok Pixel": ("analytics.tiktok.com",),
    "LinkedIn Insight": ("snap.licdn.com",),
    "X/Twitter Ads": ("static.ads-twitter.com",),
    "Hotjar": ("hotjar.com",),
    "Microsoft Clarity": ("clarity.ms",),
    "Yandex Metrica": ("mc.yandex.ru",),
    "Segment": ("cdn.segment.com",),
    "Mixpanel": ("mixpanel.com",),
}


def deteksi_tracker(body_low):
    return [nama for nama, pola in TRACKER.items() if any(p in body_low for p in pola)]


def check_compliance_indicators(base_url, scheme, timeout=10, custom_headers=None):
    """Indikasi awal kepatuhan GDPR & PCI DSS (pemeriksaan permukaan, bukan sertifikasi resmi)."""
    t0 = time.time()
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
    except Exception as exc:
        return result(M_COMPLIANCE, "ERROR", t0, f"Gagal mengambil halaman: {exc}", [])

    final_url = r.url or base_url
    findings = []
    lines = [
        f"URL diperiksa: {final_url}",
        "Catatan: Ini adalah indikasi awal teknis (bukan pengganti audit sertifikasi GDPR/PCI DSS resmi).",
    ]
    body_low = (r.body or "").lower()
    final_scheme = urllib.parse.urlparse(final_url).scheme

    # PCI DSS Req 4: Enkripsi transmisi (HTTPS) & form kartu kredit
    has_card_input = bool(re.search(r'(cc-number|cardnumber|card_number|credit.?card|cvv|cvc)', body_low))
    if final_scheme != "https":
        lines.append("  [FAIL]    PCI DSS / GDPR Enkripsi: Website tidak menggunakan HTTPS")
        # INFO saja: akar masalah yang sama sudah dihitung (dengan penalti) oleh modul TLS,
        # sehingga skor tidak dikenai penalti dua kali untuk satu penyebab.
        findings.append(mk(
            "INFO", M_COMPLIANCE,
            "Indikasi PCI DSS & GDPR: Halaman diakses lewat HTTP tanpa enkripsi TLS (penalti dihitung di modul TLS)",
            "Wajib gunakan HTTPS (TLS 1.2/1.3) untuk melindungi data pribadi dan transaksi pengguna."
        ))
    else:
        lines.append("  [OK]      Enkripsi Transmisi: HTTPS aktif")

    if has_card_input and final_scheme != "https":
        findings.append(mk(
            "CRITICAL", M_COMPLIANCE,
            "Indikasi PCI DSS: Input kartu pembayaran terdeteksi di halaman HTTP tidak terenkripsi",
            "Pindahkan seluruh halaman pembayaran ke HTTPS dan gunakan payment gateway tersertifikasi PCI DSS (tokenisasi/iframe)."
        ))

    # GDPR Art. 13: Kebijakan Privasi
    has_privacy = bool(re.search(r'(privacy[\s\-_]*policy|kebijakan[\s\-_]*privasi|/privacy\b|/privasi\b)', body_low))
    if has_privacy:
        lines.append("  [OK]      GDPR Indikasi: Tautan/teks Kebijakan Privasi terdeteksi")
    else:
        lines.append("  [INFO]    GDPR Indikasi: Tautan Kebijakan Privasi tidak ditemukan di halaman utama")
        findings.append(mk(
            "INFO", M_COMPLIANCE,
            "Indikasi GDPR: Tautan Kebijakan Privasi (Privacy Policy) tidak ditemukan di halaman utama",
            "Sediakan halaman Kebijakan Privasi yang mudah diakses untuk menjelaskan bagaimana data pengunjung dikumpulkan dan dipakai."
        ))

    # GDPR / ePrivacy: Cookie Consent bila ada cookie/tracker
    if hasattr(r.headers, "get_all"):
        set_cookies = r.headers.get_all("Set-Cookie") or []
    elif r.headers:
        sc = r.headers.get("Set-Cookie") or r.headers.get("set-cookie")
        set_cookies = [sc] if sc else []
    else:
        set_cookies = []
    has_consent = bool(re.search(r'(cookie[\s\-_]*(consent|banner|notice|policy|settings)|persetujuan[\s\-_]*cookie|accept[\s\-_]*cookies)', body_low))
    if set_cookies and not has_consent:
        lines.append("  [INFO]    GDPR/ePrivacy: Server mengirim cookie tanpa indikasi banner persetujuan cookie")
        findings.append(mk(
            "INFO", M_COMPLIANCE,
            "Indikasi GDPR/ePrivacy: Cookie dikirim namun pemberitahuan/persetujuan cookie tidak terdeteksi",
            "Tambahkan pemberitahuan/persetujuan cookie (cookie consent) bila menggunakan cookie analitik atau pemasaran."
        ))
    elif has_consent:
        lines.append("  [OK]      GDPR/ePrivacy: Indikasi pemberitahuan cookie terdeteksi")

    trackers = deteksi_tracker(body_low)
    lines.append(f"  [INFO]    Pelacak pihak ketiga: {len(trackers)}" + (f" ({', '.join(trackers)})" if trackers else ""))
    if trackers and not has_consent:
        findings.append(mk(
            "LOW", M_COMPLIANCE,
            f"Indikasi GDPR/ePrivacy: {len(trackers)} pelacak pihak ketiga ({', '.join(trackers[:4])}) tanpa indikasi persetujuan",
            "Minta persetujuan pengunjung sebelum memuat pelacak, dan dokumentasikan pemrosesan datanya."))

    return result(M_COMPLIANCE, "OK", t0, "\n".join(lines), findings)
