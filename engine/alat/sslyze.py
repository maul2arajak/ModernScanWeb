"""sslyze: parser laporan JSON dan penjalan modul audit TLS mendalam."""

import json
import os
import tempfile

from engine.config import CONFIG
from engine.http_client import mk

from .jalankan import run_external_tool


def parse_sslyze_json(path):
    """Baca laporan JSON sslyze (python -m sslyze ... --json_out=path)."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    findings = []
    for srv in data.get("server_scan_results") or []:
        if srv.get("scan_status") != "COMPLETED":
            continue
        scan = srv.get("scan_result") or {}

        def attempt_result(key):
            att = scan.get(key) or {}
            if att.get("status") != "COMPLETED":
                return None
            return att.get("result")

        # Protokol usang (SSLv2/v3, TLS 1.0/1.1) masih diterima server
        for key, label, sev in (
            ("ssl_2_0_cipher_suites", "SSLv2", "HIGH"),
            ("ssl_3_0_cipher_suites", "SSLv3", "HIGH"),
            ("tls_1_0_cipher_suites", "TLS 1.0", "MEDIUM"),
            ("tls_1_1_cipher_suites", "TLS 1.1", "MEDIUM"),
        ):
            r = attempt_result(key)
            if r and r.get("is_tls_version_supported"):
                findings.append(mk(sev, "", f"sslyze: protokol usang {label} masih diterima server",
                                   "Nonaktifkan SSLv2/v3 dan TLS 1.0/1.1; izinkan hanya TLS 1.2 dan 1.3."))

        r = attempt_result("heartbleed")
        if r and r.get("is_vulnerable_to_heartbleed"):
            findings.append(mk("CRITICAL", "", "sslyze: server rentan Heartbleed (CVE-2014-0160)",
                               "Segera upgrade OpenSSL, ganti sertifikat dan kunci privat, dan paksa reset password."))

        r = attempt_result("robot")
        robot_res = (r or {}).get("robot_result")
        if robot_res in ("VULNERABLE_WEAK_ORACLE", "VULNERABLE_STRONG_ORACLE"):
            sev = "CRITICAL" if robot_res == "VULNERABLE_STRONG_ORACLE" else "HIGH"
            findings.append(mk(sev, "", f"sslyze: server rentan ROBOT ({robot_res})",
                               "Nonaktifkan cipher suite RSA key-exchange (non-(EC)DHE) atau tambal implementasi TLS."))

        r = attempt_result("openssl_ccs_injection")
        if r and r.get("is_vulnerable_to_ccs_injection"):
            findings.append(mk("HIGH", "", "sslyze: server rentan OpenSSL CCS Injection (CVE-2014-0224)",
                               "Upgrade OpenSSL ke versi yang sudah ditambal."))

        r = attempt_result("session_renegotiation")
        if r and r.get("is_vulnerable_to_client_renegotiation_dos"):
            findings.append(mk("MEDIUM", "", "sslyze: server rentan client-initiated renegotiation DoS",
                               "Nonaktifkan renegosiasi TLS yang diinisiasi klien pada konfigurasi server."))
        if r and not r.get("supports_secure_renegotiation"):
            findings.append(mk("MEDIUM", "", "sslyze: secure renegotiation (RFC 5746) tidak didukung",
                               "Upgrade stack TLS agar mendukung secure renegotiation."))

        r = attempt_result("tls_compression")
        if r and r.get("supports_compression"):
            findings.append(mk("MEDIUM", "", "sslyze: kompresi TLS aktif (risiko CRIME)",
                               "Nonaktifkan kompresi TLS pada konfigurasi server."))

        cert = attempt_result("certificate_info") or {}
        for dep in cert.get("certificate_deployments") or []:
            if dep.get("verified_chain_has_sha1_signature"):
                findings.append(mk("MEDIUM", "", "sslyze: rantai sertifikat memakai tanda tangan SHA-1",
                                   "Terbitkan ulang sertifikat dengan algoritma tanda tangan SHA-256 ke atas."))
            results_list = dep.get("path_validation_results") or []
            if results_list and not any(pv.get("was_validation_successful") for pv in results_list):
                findings.append(mk("HIGH", "", "sslyze: rantai sertifikat gagal divalidasi oleh seluruh trust store (Mozilla/Apple)",
                                   "Pastikan sertifikat lengkap (leaf+intermediate) dan diterbitkan CA yang dipercaya browser."))

        r = attempt_result("http_headers") or {}
        hsts = r.get("strict_transport_security_header")
        if r.get("http_request_sent") and not r.get("http_error_trace") and not hsts:
            findings.append(mk("MEDIUM", "", "sslyze: header Strict-Transport-Security (HSTS) tidak ditemukan",
                               "Tambahkan header 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))
    return findings


def run_sslyze_module(host, port, timeout=180):
    name = "SSL/TLS Deep Audit (sslyze)"
    tmp = tempfile.NamedTemporaryFile(prefix="sslyze_", suffix=".json", delete=False)
    tmp.close()
    try:
        target = host if port == 443 else f"{host}:{port}"
        cmd = ["sslyze", target, f"--json_out={tmp.name}"]
        if CONFIG.get("proxy"):
            cmd.append(f"--https_tunnel={CONFIG['proxy']}")
        return run_external_tool(name, cmd, timeout=timeout,
                                  parser=lambda _o: parse_sslyze_json(tmp.name), raw=False,
                                  hint="Pasang sslyze: pip install sslyze")
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
