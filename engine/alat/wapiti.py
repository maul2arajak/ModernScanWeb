"""Wapiti: scanner black-box (crawl + injeksi payload) untuk SQLi, XSS, XXE, SSRF, CRLF, command exec, dll.

Berbeda dari nuclei (template kerentanan yang sudah dikenal), wapiti mengirim payload ke parameter/form yang ditemukan
sehingga bisa menemukan celah pada kode aplikasi milik sendiri.
"""

import json
import os
import tempfile

from engine.http_client import KEYAKINAN_TERVERIFIKASI, KEYAKINAN_TOOL, mk

from .jalankan import run_external_tool

# Modul default: injeksi + konfigurasi. Tanpa brute-force login/upload agar aman dijalankan ke situs sendiri.
MODUL_DEFAULT = "sql,xss,xxe,ssrf,crlf,exec,file,redirect,csrf,csp,http_headers,cookieflags,methods,backup,htaccess,shellshock"
_LEVEL = {"1": "LOW", "2": "MEDIUM", "3": "HIGH"}
# Kategori injeksi diverifikasi wapiti lewat payload; yang lain hanya pemeriksaan konfigurasi.
_INJEKSI = ("SQL Injection", "Blind SQL Injection", "Cross Site Scripting", "XML External Entity", "Command execution",
            "Path Traversal", "Server Side Request Forgery", "CRLF Injection", "Open Redirect")
# Sudah dilaporkan modul bawaan (header/cookie): jangan dobel.
_DOBEL = {"HTTP Secure Headers", "Content Security Policy Configuration", "HttpOnly Flag cookie", "Secure Flag cookie"}
_SARAN = {
    "SQL Injection": "Gunakan prepared statement/parameterized query; jangan menyusun SQL dari input.",
    "Blind SQL Injection": "Gunakan prepared statement/parameterized query; jangan menyusun SQL dari input.",
    "Cross Site Scripting": "Escape output sesuai konteks (HTML/atribut/JS) dan terapkan Content-Security-Policy.",
    "XML External Entity": "Nonaktifkan DTD/entity eksternal pada parser XML.",
    "Command execution": "Jangan meneruskan input ke shell; gunakan API tanpa shell dan whitelist argumen.",
    "Path Traversal": "Normalisasi path dan batasi ke direktori yang diizinkan.",
    "Server Side Request Forgery": "Whitelist tujuan URL dan blokir alamat internal.",
    "CRLF Injection": "Buang karakter CR/LF dari input yang masuk ke header respons.",
    "Open Redirect": "Hanya izinkan redirect ke path internal atau domain whitelist.",
    "Cross Site Request Forgery": "Tambahkan anti-CSRF token dan cookie SameSite pada form yang mengubah data.",
    "Backup file": "Hapus file backup dari web root.",
    "Htaccess Bypass": "Perbaiki aturan akses; jangan hanya membatasi method tertentu.",
}


def parse_wapiti_json(teks):
    data = json.loads(teks)
    findings, seen = [], set()
    for kategori, items in (data.get("vulnerabilities") or {}).items():
        if kategori in _DOBEL:
            continue
        for it in items:
            sev = _LEVEL.get(str(it.get("level")), "LOW")
            if kategori in _INJEKSI and sev == "LOW":
                sev = "MEDIUM"
            param = f", parameter '{it['parameter']}'" if it.get("parameter") else ""
            detail = f"wapiti [{kategori}] {it.get('method', 'GET')} {it.get('path', '/')}{param}: {str(it.get('info', ''))[:160]}"
            if detail in seen:
                continue
            seen.add(detail)
            findings.append(mk(sev, "", detail, _SARAN.get(kategori, "Perbaiki sesuai deskripsi temuan."),
                               confidence=KEYAKINAN_TERVERIFIKASI if kategori in _INJEKSI else KEYAKINAN_TOOL))
    return findings


def run_wapiti_module(base_url, timeout=600, headers=None, modul=MODUL_DEFAULT, proxy=None, kedalaman=3):
    fd, path = tempfile.mkstemp(prefix="wapiti_", suffix=".json")
    os.close(fd)
    maksimum = max(60, timeout - 60)
    cmd = ["wapiti", "-u", base_url, "-f", "json", "-o", path, "--flush-session", "-m", modul, "--scope", "domain",
           "-d", str(kedalaman), "--max-scan-time", str(maksimum), "--verify-ssl", "0"]
    if proxy:
        cmd += ["-p", proxy]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]

    def parser(_out):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return parse_wapiti_json(fh.read())
        except (OSError, ValueError):
            return []

    try:
        return run_external_tool("Web Vulnerability Scan (wapiti)", cmd, timeout=timeout, parser=parser,
                                 hint="Pasang wapiti: apt install wapiti / pip install wapiti3")
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
