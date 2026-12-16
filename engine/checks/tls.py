"""Pemeriksaan SSL/TLS, sertifikat, protokol usang, dan redirect HTTP ke HTTPS."""

import socket
import ssl
import time
import warnings

from engine.config import (
    M_TLS,
)
from engine.http_client import _insecure_ctx, fetch_url, mk, result


def _try_legacy_tls(host, port, timeout, version):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx = _insecure_ctx()
            ctx.minimum_version = version
            ctx.maximum_version = version
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def _try_weak_cipher(host, port, timeout):
    """True bila server menerima cipher lemah (3DES, RC4, NULL, EXPORT). None bila klien tidak bisa menguji."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx = _insecure_ctx()
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers("3DES:RC4:NULL:EXPORT:aNULL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        return None  # OpenSSL lokal sudah tidak menyediakan cipher lemah, jadi tidak bisa diuji
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


def _forward_secrecy(proto, cipher):
    """TLS 1.3 selalu forward secret; TLS 1.2 bergantung pada pertukaran kunci ECDHE/DHE."""
    if proto == "TLSv1.3":
        return True
    name = (cipher[0] if cipher else "").upper()
    return "ECDHE" in name or "DHE" in name


def check_ssl_tls(host, port, scheme, timeout=10):
    t0 = time.time()
    if scheme != "https":
        return result(
            M_TLS, "SKIPPED", t0,
            "Target menggunakan HTTP (bukan HTTPS); pemeriksaan TLS dilewati.",
            [mk("MEDIUM", M_TLS, "Situs diakses lewat HTTP tanpa enkripsi",
                "Aktifkan HTTPS (mis. Let's Encrypt) dan redirect semua trafik HTTP ke HTTPS.")],
        )
    findings, lines = [], []
    try:
        cert, proto, cipher, verified = {}, None, None, True
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert, proto, cipher = ssock.getpeercert(), ssock.version(), ssock.cipher()
        except ssl.SSLCertVerificationError as exc:
            verified = False
            reason = getattr(exc, "verify_message", str(exc))
            lines.append(f"[!] Sertifikat TIDAK VALID: {reason}")
            findings.append(mk("HIGH", M_TLS, f"Sertifikat TLS tidak valid: {reason}",
                               "Pasang sertifikat dari CA tepercaya yang cocok dengan domain dan belum kedaluwarsa."))
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with _insecure_ctx().wrap_socket(sock, server_hostname=host) as ssock:
                    proto, cipher = ssock.version(), ssock.cipher()

        lines.append(f"TLS Version : {proto}")
        if cipher:
            lines.append(f"Cipher Suite: {cipher[0]} ({cipher[2]} bit)")
            fs = _forward_secrecy(proto, cipher)
            lines.append(f"Forward secrecy: {'ya' if fs else 'tidak'}")
            if not fs:
                findings.append(mk("LOW", M_TLS, f"Cipher tanpa forward secrecy: {cipher[0]}",
                                   "Prioritaskan cipher ECDHE/DHE (atau TLS 1.3) agar sesi lama tidak bisa "
                                   "didekripsi bila kunci privat bocor."))
            if cipher[2] and cipher[2] < 128:
                findings.append(mk("MEDIUM", M_TLS, f"Cipher lemah dinegosiasikan: {cipher[0]} ({cipher[2]} bit)",
                                   "Nonaktifkan cipher di bawah 128 bit."))
        if verified and cert:
            subj = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            lines.append(f"Common Name : {subj.get('commonName', 'N/A')}")
            lines.append(f"Issuer      : {issuer.get('organizationName') or issuer.get('commonName', 'N/A')}")
            lines.append(f"Valid From  : {cert.get('notBefore', 'N/A')}")
            lines.append(f"Valid Until : {cert.get('notAfter', 'N/A')}")
            if cert.get("notAfter"):
                days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
                lines.append(f"Sisa masa   : {days} hari")
                if days <= 7:
                    findings.append(mk("HIGH", M_TLS, f"Sertifikat hampir kedaluwarsa ({days} hari)",
                                       "Perpanjang sertifikat dan aktifkan pembaruan otomatis (certbot/ACME)."))
                elif days <= 30:
                    findings.append(mk("MEDIUM", M_TLS, f"Sertifikat kedaluwarsa dalam {days} hari",
                                       "Perpanjang sertifikat dan aktifkan pembaruan otomatis (certbot/ACME)."))

        lines.append("")
        lines.append("[Protokol lama]")
        for ver, label in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
            if _try_legacy_tls(host, port, timeout, ver):
                lines.append(f"  [WEAK] Server masih menerima {label}")
                findings.append(mk("MEDIUM", M_TLS, f"Server menerima protokol usang {label}",
                                   "Nonaktifkan TLS 1.0/1.1; izinkan hanya TLS 1.2 dan 1.3."))
            else:
                lines.append(f"  [OK]   {label} ditolak (atau tidak bisa diuji dari klien ini)")

        lemah = _try_weak_cipher(host, port, timeout)
        if lemah:
            lines.append("  [WEAK] Server menerima cipher lemah (3DES/RC4/NULL/EXPORT)")
            findings.append(mk("MEDIUM", M_TLS, "Cipher lemah diterima server (3DES/RC4/NULL/EXPORT)",
                               "Batasi cipher ke daftar modern (AES-GCM, ChaCha20) di konfigurasi TLS server."))
        elif lemah is False:
            lines.append("  [OK]   Cipher lemah (3DES/RC4/NULL/EXPORT) ditolak")

        if port == 443:
            lines += ["", "[Redirect HTTP -> HTTPS]"]
            try:
                r = fetch_url(f"http://{host}/", timeout=timeout, follow_redirects=False)
                loc = r.headers.get("Location", "")
                if r.status in (301, 302, 307, 308) and loc.lower().startswith("https://"):
                    lines.append(f"  [OK]   {r.status} -> {loc}")
                else:
                    lines.append(f"  [WEAK] Port 80 merespons {r.status} tanpa redirect ke HTTPS")
                    findings.append(mk("MEDIUM", M_TLS, "HTTP tidak diarahkan ke HTTPS",
                                       "Tambahkan redirect 301 dari HTTP ke HTTPS di web server/CDN."))
            except Exception:
                lines.append("  [OK]   Port 80 tidak merespons")
        return result(M_TLS, "OK", t0, "\n".join(lines), findings)
    except Exception as exc:
        return result(M_TLS, "ERROR", t0, f"{type(exc).__name__}: {exc}", findings)
