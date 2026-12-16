"""sslscan: parser protokol usang, Heartbleed, cipher lemah, kompresi TLS."""

import re

from engine.http_client import mk


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def parse_sslscan(out):
    out = ANSI_RE.sub("", out)
    findings = []
    for m in re.finditer(r"^\s*(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+enabled\b", out, re.M):
        proto = m.group(1)
        findings.append(mk("HIGH" if proto.startswith("SSL") else "MEDIUM", "",
                           f"sslscan: protokol usang {proto} aktif",
                           "Nonaktifkan SSLv2/v3 dan TLS 1.0/1.1; izinkan hanya TLS 1.2 dan 1.3."))
    if re.search(r"^\s*\S+\s+vulnerable to heartbleed", out, re.M | re.I):
        findings.append(mk("CRITICAL", "", "sslscan: server rentan Heartbleed",
                           "Segera upgrade OpenSSL, ganti sertifikat dan kunci privat, dan paksa reset password."))
    weak = set()
    for m in re.finditer(r"^\s*(?:Accepted|Preferred)\s+\S+\s+\d+ bits\s+(\S+)", out, re.M):
        if re.search(r"RC4|NULL|EXP|DES-CBC3|3DES|MD5", m.group(1)):
            weak.add(m.group(1))
    if weak:
        findings.append(mk("MEDIUM", "", f"sslscan: cipher lemah diterima: {', '.join(sorted(weak))}",
                           "Hapus cipher RC4/3DES/NULL/EXPORT dari konfigurasi TLS."))
    if re.search(r"Compression enabled", out):
        findings.append(mk("MEDIUM", "", "sslscan: kompresi TLS aktif (risiko CRIME)",
                           "Nonaktifkan kompresi TLS."))
    return findings
