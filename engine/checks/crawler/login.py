"""Login terautentikasi lewat form dengan akun uji milik sendiri (mendukung hidden field/CSRF token). Tanpa brute force."""

import re
from urllib.parse import urlencode, urljoin

import requests
from bs4 import BeautifulSoup

from .perayap import ambil_halaman, cari_form_password, host_situs, sesi_baru


def login_session(login_url, username, password, timeout=8, headers=None):
    """Login lewat form (mendukung hidden field/CSRF token). Mengembalikan (session, info dict)."""
    session = sesi_baru(headers)
    base_site = host_situs(login_url)
    info = {"ok": False, "reason": "", "url": login_url}
    try:
        got = ambil_halaman(session, login_url, base_site, timeout)
        if not got:
            info["reason"] = "halaman login tidak dapat dibuka (bukan HTML / error / di luar situs)"
            return session, info
        page_url, _, _, text = got
        form = cari_form_password(BeautifulSoup(text, "html.parser"))
        if not form:
            info["reason"] = "tidak ada form dengan input password di URL login"
            return session, info
        data, user_field, pass_field = {}, None, None
        for inp in form.find_all(["input", "textarea", "select"]):
            name, typ = inp.get("name"), (inp.get("type") or "text").lower()
            if not name or typ in ("submit", "button", "image", "reset", "file"):
                continue
            if typ == "password" and pass_field is None:
                pass_field = name
            elif typ in ("text", "email") and user_field is None and re.search(r"user|email|login|name|mail", name, re.I):
                user_field = name
            if typ in ("checkbox", "radio") and not inp.has_attr("checked"):
                continue
            data[name] = inp.get("value", "")
        if user_field is None:  # fallback: input teks pertama
            first = form.find("input", {"type": lambda t: (t or "text").lower() in ("text", "email")})
            user_field = first.get("name") if first else None
        if not (user_field and pass_field):
            info["reason"] = "kolom username/password tidak dapat dikenali"
            return session, info
        data[user_field], data[pass_field] = username, password
        action = urljoin(page_url, form.get("action") or "")
        if host_situs(action) != base_site:
            info["reason"] = "action form login mengarah ke luar situs; tidak dikirim"
            return session, info
        method = (form.get("method") or "get").upper()
        if method not in ("GET", "POST"):
            method = "POST"
        if method == "POST":
            got = ambil_halaman(session, action, base_site, timeout, method="POST", data=data)
        else:
            got = ambil_halaman(session, action.split("?")[0] + "?" + urlencode(data), base_site, timeout)
        if not got:
            info["reason"] = "respons login bukan HTML atau ditolak"
            return session, info
        final_url, status, _, body = got
        still_form = cari_form_password(BeautifulSoup(body, "html.parser")) is not None
        if status >= 400 or still_form or not session.cookies:
            info["reason"] = f"login gagal (HTTP {status}, form login masih tampil: {still_form}); periksa kredensial"
            return session, info
        info.update(ok=True, reason="login berhasil", landing=final_url)
        return session, info
    except (requests.RequestException, OSError) as exc:
        info["reason"] = f"{type(exc).__name__}: {exc}"
        return session, info
