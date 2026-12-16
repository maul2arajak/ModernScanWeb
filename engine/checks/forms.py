"""Pemeriksaan form/CSRF, mixed content, dan indikasi rate limiting."""

import re
import time
import urllib.parse
import urllib.request

from engine.config import (
    M_FORMS,
)
from engine.http_client import fetch_url, mk, result


def check_forms_mixed_ratelimit(base_url, timeout=10, custom_headers=None):
    """Tes keamanan Form/CSRF dasar, Mixed Content (HTTP di halaman HTTPS), dan header Rate Limiting."""
    t0 = time.time()
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
    except Exception as exc:
        return result(M_FORMS, "ERROR", t0, f"Gagal mengambil halaman: {exc}", [])

    final_url = r.url or base_url
    findings, lines = [], [f"URL diperiksa: {final_url} (HTTP {r.status})"]
    body = r.body or ""
    is_https = urllib.parse.urlparse(final_url).scheme == "https"

    # 1. Mixed Content Check
    if is_https:
        mixed_active = re.findall(r'<(?:script|iframe|link)\b[^>]+(?:src|href)=["\'](http://[^"\']+)["\']', body, re.I)
        mixed_passive = re.findall(r'<img\b[^>]+src=["\'](http://[^"\']+)["\']', body, re.I)
        if mixed_active:
            sample = ", ".join(sorted(set(mixed_active))[:3])
            lines.append(f"  [WARN]    Mixed Content aktif (script/css/iframe HTTP): {len(mixed_active)}")
            findings.append(mk(
                "MEDIUM", M_FORMS,
                f"Mixed Content aktif ditemukan di halaman HTTPS: {sample}",
                "Ubah seluruh URL script, stylesheet, dan iframe menjadi https:// agar tidak bisa disisipi kode berbahaya di jaringan."
            ))
        if mixed_passive:
            sample = ", ".join(sorted(set(mixed_passive))[:3])
            lines.append(f"  [INFO]    Mixed Content pasif (gambar HTTP): {len(mixed_passive)}")
            findings.append(mk(
                "LOW", M_FORMS,
                f"Mixed Content gambar (HTTP) ditemukan di halaman HTTPS: {sample}",
                "Ganti seluruh tautan gambar ke https:// untuk menjaga integritas halaman HTTPS."
            ))
        if not mixed_active and not mixed_passive:
            lines.append("  [OK]      Mixed Content: Tidak ditemukan aset HTTP pada halaman HTTPS")

    # 2. Form & CSRF Token Check
    forms = re.findall(r"<form\b([^>]*)>([\s\S]*?)</form>", body, re.I)
    lines.append(f"  [INFO]    Total form HTML terdeteksi: {len(forms)}")
    csrf_missing = 0
    insecure_form_action = 0
    csrf_pattern = re.compile(r'name=["\'][^"\']*(csrf|xsrf|_token|authenticity_token|nonce|__requestverificationtoken)[^"\']*["\']', re.I)

    for attrs, inner in forms:
        method_m = re.search(r'method=["\']?([a-zA-Z]+)', attrs, re.I)
        method = (method_m.group(1).upper() if method_m else "GET")
        action_m = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
        action = action_m.group(1).strip() if action_m else ""
        has_password = bool(re.search(r'type=["\']?password', inner, re.I))

        if method == "POST" and not csrf_pattern.search(inner):
            csrf_missing += 1
        if action.lower().startswith("http://") or (has_password and not is_https and not action.lower().startswith("https://")):
            insecure_form_action += 1

    if csrf_missing:
        lines.append(f"  [WARN]    Form POST tanpa indikasi CSRF token: {csrf_missing}")
        findings.append(mk(
            "MEDIUM", M_FORMS,
            f"Ditemukan {csrf_missing} form POST tanpa field CSRF token tersembunyi",
            "Tambahkan anti-CSRF token (mis. @csrf di Laravel, csurf/csrf-csrf di Express) dan atur cookie SameSite=Lax/Strict."
        ))
    if insecure_form_action:
        lines.append(f"  [WARN]    Form/login mengirim data lewat HTTP tidak terenkripsi: {insecure_form_action}")
        findings.append(mk(
            "HIGH", M_FORMS,
            f"Ditemukan {insecure_form_action} form yang mengirim data/password lewat HTTP polos",
            "Pastikan halaman dan atribut action form selalu menggunakan HTTPS."
        ))

    # 3. Rate Limiting Header Check (pasif, tanpa flooding)
    hdr_keys = {k.lower() for k in (r.headers.keys() if r.headers else [])}
    rl_headers = [k for k in hdr_keys if "ratelimit" in k or "rate-limit" in k or k == "retry-after"]
    if rl_headers:
        lines.append(f"  [OK]      Rate-Limit Headers terdeteksi: {', '.join(sorted(rl_headers))}")
    else:
        lines.append("  [INFO]    Rate-Limit Headers tidak tampak pada respons utama")
        findings.append(mk(
            "INFO", M_FORMS,
            "Header Rate Limiting (X-RateLimit-* / RateLimit-*) tidak terdeteksi",
            "Terapkan rate limiting pada endpoint login, form, dan API (mis. limit_req di Nginx atau throttle middleware di Laravel/Express)."
        ))

    return result(M_FORMS, "OK", t0, "\n".join(lines), findings)
