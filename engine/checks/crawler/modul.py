"""Modul crawler untuk runner: crawl tanpa login, (opsional) login + crawl lagi, lalu kumpulkan semua temuan."""

import time
from urllib.parse import urljoin, urlparse

from engine.config import M_CRAWLER
from engine.http_client import mk, result

from .analisis import (
    analisis_cookie_sesi,
    analisis_form_login,
    analisis_seluruh_halaman,
    cek_akses_tanpa_login,
    contoh_url,
)
from .login import login_session
from .perayap import bersihkan_url, crawl_site, host_situs, kumpulkan_target_uji


def check_crawler(host, base_url, timeout=8, custom_headers=None, max_pages=300, max_depth=5, login=None, awal=(), batas_detik=240):
    """`login` = {"url", "username", "password"} (opsional) untuk crawl area setelah login."""
    t0 = time.time()
    try:
        data = crawl_site(base_url, max_pages=max_pages, max_depth=max_depth, timeout=timeout, headers=custom_headers,
                          awal=awal, batas_detik=batas_detik)
    except Exception as exc:  # satu modul gagal tidak boleh menjatuhkan scan
        return result(M_CRAWLER, "ERROR", t0, f"Crawler gagal: {type(exc).__name__}: {exc}")

    pages, login_pages = list(data["pages"]), data["login_pages"]
    lines = [f"[Tanpa login] {data['total_pages']} halaman dari {data['requests_made']} request "
             f"(maks {max_pages} halaman, kedalaman {max_depth})"]
    findings, auth_only, cookies = [], [], data["cookies"]
    if data.get("berhenti"):
        lines.append(f"[Belum semua] {data['berhenti']}; naikkan --crawl-pages / --crawl-time")
        findings.append(mk("INFO", M_CRAWLER, f"Crawl belum mencakup semua halaman: {data['berhenti']}", None))
    if data.get("dilewati_varian"):
        lines.append(f"[Variasi URL] {data['dilewati_varian']} URL dengan pola sama tidak diambil ulang")

    if login:
        sess, info = login_session(urljoin(base_url, login["url"]), login["username"], login["password"],
                                   timeout=timeout, headers=custom_headers)
        if not info["ok"]:
            lines.append(f"[Login] GAGAL: {info['reason']}")
            findings.append(mk("INFO", M_CRAWLER, f"Login terautentikasi gagal ({info['reason']}); crawl area setelah login dilewati", None))
        else:
            adata = crawl_site(base_url, max_pages=max_pages, max_depth=max_depth, timeout=timeout,
                               session=sess, probe_auth_paths=False, awal=awal, batas_detik=batas_detik)
            known = {bersihkan_url(p["url"]) for p in pages}
            auth_only = [p for p in adata["pages"] if bersihkan_url(p["url"]) not in known and not p["is_login_or_auth"]]
            lines.append(f"[Login] berhasil -> {info.get('landing')} | [Setelah login] {adata['total_pages']} halaman, "
                         f"{len(auth_only)} halaman baru yang hanya terlihat setelah login")
            pages += [p for p in adata["pages"] if bersihkan_url(p["url"]) not in known]
            cookies = adata["cookies"]
            findings.append(mk("INFO", M_CRAWLER, f"Login terautentikasi berhasil; {len(auth_only)} halaman tambahan ditemukan setelah login", None))
            findings += cek_akses_tanpa_login(auth_only, host_situs(base_url), timeout, custom_headers)

    for p in pages:
        lines.append(f"  [{p['status']}] {p['url']} | form: {p['forms_count']}" + (" | LOGIN/AUTH" if p["is_login_or_auth"] else ""))

    if pages:
        findings.append(mk("INFO", M_CRAWLER, f"Crawler menemukan {len(pages)} halaman internal (kedalaman maks {max_depth})", None))
    if login_pages:
        findings.append(mk("INFO", M_CRAWLER, f"Halaman login/auth ditemukan ({len(login_pages)}): {contoh_url([p['url'] for p in login_pages], 5)}", None))
    for p in login_pages:
        findings += analisis_form_login(p)
    findings += analisis_seluruh_halaman(pages)
    findings += analisis_cookie_sesi(cookies, urlparse(base_url).scheme == "https")

    res = result(M_CRAWLER, "OK", t0, "\n".join(lines), findings)
    res["crawled_urls"] = [p["url"] for p in pages]
    res["target_uji"] = kumpulkan_target_uji(pages)  # URL berparameter + halaman form untuk sqlmap  # dipakai tool eksternal; HTML/kredensial sengaja tidak disimpan
    return res
