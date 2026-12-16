"""dalfox: uji XSS mendalam pada URL berparameter (hasil crawler, katana, dan arjun)."""

import json
import time

from engine.http_client import KEYAKINAN_TERVERIFIKASI, KEYAKINAN_TOOL, mk, result, skipped

from .bantu_file import baca, file_sementara
from .jalankan import run_external_tool

NAMA = "XSS Deep Scan (dalfox)"


def parse_dalfox(teks):
    """type: V = terverifikasi, A = analisis AST, R = hanya terpantul (perlu dicek manual)."""
    findings, seen = [], set()
    for d in json.loads(teks or "[]"):
        jenis = d.get("type")
        if not jenis or (jenis, d.get("param"), d.get("method")) in seen:
            continue
        seen.add((jenis, d.get("param"), d.get("method")))
        label = {"V": "XSS terverifikasi", "A": "Indikasi DOM XSS", "R": "Input terpantul (belum terbukti XSS)"}.get(jenis, "Temuan XSS")
        sev = {"V": "HIGH", "A": "MEDIUM", "R": "LOW"}.get(jenis, "LOW")
        findings.append(mk(sev, "", f"dalfox: {label} pada parameter '{d.get('param')}' @ {str(d.get('data', ''))[:200]}",
                           "Escape output sesuai konteks (HTML/atribut/JS) dan terapkan Content-Security-Policy.",
                           confidence=KEYAKINAN_TERVERIFIKASI if jenis == "V" else KEYAKINAN_TOOL))
    return findings


def run_dalfox_module(urls, timeout=300, headers=None, proxy=None, batas=25):
    if not urls:
        return skipped(NAMA, "Tidak ada URL berparameter untuk diuji (crawler/katana/arjun tidak menemukan).")
    t0, urls = time.time(), urls[:batas]
    jatah = max(30, timeout // len(urls))
    findings, keluaran, status = [], [], "OK"
    for url in urls:
        sisa = timeout - (time.time() - t0)
        if sisa < 1:
            keluaran.append(f"[dilewati: waktu habis] {url}")
            status = "ERROR"
            continue
        with file_sementara() as path:
            cmd = ["dalfox", "url", url, "--format", "json", "-o", path, "--silence", "--no-color"]
            for k, v in (headers or {}).items():
                cmd += ["-H", f"{k}: {v}"]
            if proxy:
                cmd += ["--proxy", proxy]
            r = run_external_tool(NAMA, cmd, timeout=min(jatah, max(1, int(sisa))), parser=lambda _o, p=path: parse_dalfox(baca(p)), ok_codes=(0,))
        if r["status"] == "SKIPPED":
            return r
        if r["status"] != "OK":
            status = "ERROR"
        findings += r["findings"]
        keluaran.append(f"{url} -> {len(r['findings'])} temuan ({r['status']}, {r['duration']}s)")
    return result(NAMA, status, t0, "\n".join(keluaran), findings)
