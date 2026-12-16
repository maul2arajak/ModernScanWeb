"""testssl.sh: audit TLS paling teliti. Parser menyaring ratusan baris cipher menjadi temuan yang relevan.

Binary bernama `testssl.sh` (unduhan resmi) atau `testssl` (paket apt Debian/Ubuntu).
"""

import json
import os
import shutil
import tempfile

from engine.http_client import KEYAKINAN_PERLU_CEK, KEYAKINAN_TERVERIFIKASI, mk, skipped

from .jalankan import run_external_tool

# id yang diabaikan: detail per-cipher/duplikat, atau sudah ditangani modul bawaan (header, DNS CAA).
_ABAIKAN_AWAL = ("cipher-", "cipher_order", "cipherlist_", "FS_", "intermediate_cert", "cert_numbers", "cert_commonName",
                 "cert_caIssuers", "cert_serialNumber", "cert_fingerprint", "cert_keySize", "cert_signatureAlgorithm", "clientsimulation")
_ABAIKAN = {"overall_grade", "DNS_CAArecord", "security_headers", "HSTS", "HSTS_time", "HPKP", "banner_server", "banner_application",
            "banner_reverseproxy", "cert_notAfter", "cert_notBefore", "BEAST_CBC_TLS1", "cert_revocation", "cert_ocspURL",
            "cert_crlDistributionPoints", "scanTime", "service", "engine_problem", "pre_128cipher", "TLS_session_ticket"}
# Kerentanan bernama: dihitung hanya bila finding diawali "VULNERABLE" (testssl memberi kata itu secara eksplisit).
_KERENTANAN = {"heartbleed", "CCS", "ticketbleed", "ROBOT", "secure_renego", "secure_client_renego", "CRIME_TLS", "BREACH", "POODLE_SSL",
               "fallback_SCSV", "SWEET32", "FREAK", "DROWN", "LOGJAM", "LOGJAM-common_primes", "BEAST", "LUCKY13", "RC4"}
_PROTOKOL = {"SSLv2": ("HIGH", "SSLv2"), "SSLv3": ("HIGH", "SSLv3"), "TLS1": ("MEDIUM", "TLS 1.0"), "TLS1_1": ("MEDIUM", "TLS 1.1")}
_SEV = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "WARN": "LOW"}


def parse_testssl_json(teks):
    data = json.loads(teks)
    if isinstance(data, dict):  # format lain: {"scanResult": [...]}
        data = data.get("scanResult", [])
    findings, seen = [], set()
    for e in data:
        eid, sev, fnd = e.get("id", ""), (e.get("severity") or "").upper(), str(e.get("finding", ""))
        if not eid or sev in ("OK", "INFO", "") or eid in _ABAIKAN or eid.startswith(_ABAIKAN_AWAL):
            continue
        hit = None
        if eid in _PROTOKOL and fnd.lower().startswith("offered"):
            s, nama = _PROTOKOL[eid]
            hit = mk(s, "", f"TLS: protokol {nama} masih aktif (usang/tidak aman)",
                     "Nonaktifkan protokol lama; izinkan hanya TLS 1.2 dan 1.3.", confidence=KEYAKINAN_TERVERIFIKASI)
        elif eid in _KERENTANAN:
            if fnd.upper().startswith("VULNERABLE") and "likely mitigated" not in fnd.lower():
                cve = f" ({e['cve']})" if e.get("cve") else ""
                hit = mk(_SEV.get(sev, "MEDIUM"), "", f"TLS: rentan terhadap {eid}{cve}",
                         "Perbarui library TLS/server dan nonaktifkan fitur yang rentan.", confidence=KEYAKINAN_TERVERIFIKASI)
            elif fnd.upper().startswith(("POTENTIALLY", "VULNERABLE")):
                hit = mk("LOW", "", f"TLS: kemungkinan terdampak {eid} (mitigasi tampak ada): {fnd[:80]}",
                         "Verifikasi konfigurasi cipher CBC/kompresi.", confidence=KEYAKINAN_PERLU_CEK)
        elif eid.startswith("cert_"):
            if eid == "cert_chain_of_trust" and "self signed" in fnd.lower():
                hit = mk("MEDIUM", "", "TLS: sertifikat self-signed (tidak dipercaya browser)",
                         "Gunakan sertifikat dari CA tepercaya (mis. Let's Encrypt).", confidence=KEYAKINAN_TERVERIFIKASI)
            elif eid == "cert_chain_of_trust":
                hit = mk("HIGH", "", f"TLS: rantai sertifikat tidak tepercaya: {fnd[:100]}",
                         "Pasang sertifikat intermediate yang benar dan gunakan CA tepercaya.", confidence=KEYAKINAN_TERVERIFIKASI)
            elif eid == "cert_expirationStatus" and "expire" in fnd.lower():
                hit = mk("HIGH" if "expired" in fnd.lower() else "MEDIUM", "", f"TLS: sertifikat {fnd[:80]}",
                         "Perbarui sertifikat dan aktifkan pembaruan otomatis.", confidence=KEYAKINAN_TERVERIFIKASI)
            elif eid in ("cert_trust", "cert_subjectAltName"):
                hit = mk("MEDIUM", "", f"TLS: {fnd[:100]}", "Terbitkan sertifikat yang memuat nama host yang benar (SAN).",
                         confidence=KEYAKINAN_TERVERIFIKASI)
        if hit and hit["detail"] not in seen:
            seen.add(hit["detail"])
            findings.append(hit)
    return findings


def cari_binary():
    return shutil.which("testssl.sh") or shutil.which("testssl")


def run_testssl_module(host, port, timeout=600):
    nama = "TLS Deep Audit (testssl.sh)"
    exe = cari_binary()
    if not exe:
        return skipped(nama, "testssl.sh tidak terpasang (apt install testssl.sh, atau unduh dari https://testssl.sh).")
    fd, path = tempfile.mkstemp(prefix="testssl_", suffix=".json")
    os.close(fd)
    os.unlink(path)  # testssl menolak menimpa file yang sudah ada
    cmd = [exe, "--jsonfile", path, "--quiet", "--warnings", "off", "--color", "0", f"{host}:{port}"]

    def parser(_out):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return parse_testssl_json(fh.read())
        except (OSError, ValueError):
            return []

    try:
        return run_external_tool(nama, cmd, timeout=timeout, parser=parser)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
