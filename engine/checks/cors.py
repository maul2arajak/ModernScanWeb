"""Pemeriksaan CORS dan metode HTTP berisiko."""

import time

from engine.config import (
    M_CORS,
)
from engine.http_client import fetch_url, mk, result


def check_cors_methods(base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    findings, lines = [], ["[CORS Check]"]
    evil = "https://evil-check.example"
    try:
        r = fetch_url(base_url, timeout=timeout, headers={**(custom_headers or {}), "Origin": evil})
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        creds = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if acao == evil:
            if creds:
                lines.append(f"  [ALERT] Origin sembarang direfleksi DENGAN credentials: {acao}")
                findings.append(mk("HIGH", M_CORS, "CORS merefleksi Origin sembarang dengan Allow-Credentials: true",
                                   "Gunakan allowlist origin yang eksplisit; jangan refleksikan header Origin."))
            else:
                lines.append(f"  [WARN] Origin sembarang direfleksi: {acao}")
                findings.append(mk("LOW", M_CORS, f"CORS merefleksi Origin sembarang: {acao}",
                                   "Gunakan allowlist origin yang eksplisit."))
        elif acao == "*":
            if creds:
                lines.append("  [WARN] Wildcard (*) dengan Allow-Credentials: true (konfigurasi tidak valid)")
                findings.append(mk("MEDIUM", M_CORS, "CORS wildcard (*) bersama Access-Control-Allow-Credentials: true",
                                   "Hapus wildcard bila credentials dipakai; gunakan origin spesifik."))
            else:
                lines.append("  [INFO] Wildcard (*) tanpa credentials (wajar untuk konten publik)")
        else:
            lines.append("  [OK]   Tidak ada refleksi origin sembarangan.")

        lines += ["", "[HTTP Methods (OPTIONS)]"]
        try:
            o = fetch_url(base_url, timeout=timeout, headers=custom_headers, method="OPTIONS")
            allow = o.headers.get("Allow", "")
            if allow:
                lines.append(f"  Allow: {allow}")
                up = allow.upper()
                if "TRACE" in up:
                    findings.append(mk("MEDIUM", M_CORS, "Metode HTTP berisiko diizinkan: TRACE",
                                       "Nonaktifkan TRACE di web server."))
                for risky in ("PUT", "DELETE"):
                    if risky in up:
                        findings.append(mk("LOW", M_CORS, f"Metode HTTP berisiko diizinkan di root: {risky}",
                                           "Batasi metode tulis hanya pada endpoint yang memerlukan dan terautentikasi."))
            else:
                lines.append("  Header Allow tidak dikembalikan oleh server.")
        except Exception:
            lines.append("  Header Allow tidak dikembalikan oleh server.")
        return result(M_CORS, "OK", t0, "\n".join(lines), findings)
    except Exception as exc:
        return result(M_CORS, "ERROR", t0, f"[CORS Check] Error: {exc}")
