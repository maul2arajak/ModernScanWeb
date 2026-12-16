"""nikto: parser output teks (stabil lintas versi 2.1.5 s/d 2.5), klasifikasi severity, dan penjalan dengan verifikasi.

Catatan versi: nikto 2.1.5 (paket apt Ubuntu/Debian) merusak `-Tuning` huruf tertentu (0-21 item terperiksa dari 6.500+)
dan format CSV/JSON-nya tidak andal, sehingga yang dipakai adalah `-Tuning x6` (semua tes kecuali DoS) dan output teks.
"""

import re

from engine.http_client import KEYAKINAN_PERLU_CEK, KEYAKINAN_TERVERIFIKASI, KEYAKINAN_TOOL, mk

from .jalankan import run_external_tool
from .verifikasi import PALSU, TERVERIFIKASI, Verifikator

# "+ OSVDB-3092: /admin/: pesan"  |  "+ GET /path: pesan"  |  "+ /path: pesan"  |  "+ pesan tanpa path"
_LINE_RE = re.compile(
    r"^\+\s+(?:(?P<ref>OSVDB-\d+|CVE-\d{4}-\d+):\s+)?(?:(?P<method>GET|POST|HEAD|PUT|DELETE|OPTIONS|TRACE)\s+)?"
    r"(?P<path>/\S*?):\s+(?P<msg>.+)$")
_NOISE_RE = re.compile(
    r"^\+\s*(Target (IP|Hostname|Port)|Start Time|End Time|\d+ host\(s\) tested|\d+ items? checked|ERROR:|"
    r"No CGI Directories|Server:|Nikto v|SSL Info|Cipher|Ciphers|Subject|Issuer|Allowed HTTP Methods|"
    r"Retrieved .* header|Scan terminated|Using Encoding|Multiple IPs found)", re.I)

# (pola pesan, severity). Urutan penting: yang pertama cocok dipakai. Default LOW.
_SEV_RULES = [
    (re.compile(r"remote code|command execution|shell|\bRCE\b|backdoor|CVE-\d{4}-\d+", re.I), "HIGH"),
    (re.compile(r"password|passwd|credential|\.env\b|\.git/|\.svn|private key|id_rsa|database dump|\.sql\b|backup|\.bak\b|\.old\b|"
                r"phpinfo|config(uration)? file|authoring access|authentication bypass|default (file|password|account)", re.I), "MEDIUM"),
    (re.compile(r"directory indexing|directory listing|admin|console|phpmyadmin|test script|installation|info(rmation)? disclosure|"
                r"allows? (PUT|DELETE|TRACE)|outdated|appears to be (out|obsolete)", re.I), "MEDIUM"),
    (re.compile(r"uncommon header|x-powered-by|robots\.txt|cookie .* created without|etag|server banner|interesting", re.I), "INFO"),
]
# Sudah ditangani modul header bawaan: jangan dobel.
_SUDAH_DITANGANI = re.compile(r"anti-clickjacking|x-content-type-options|strict-transport-security|x-xss-protection|content-security-policy", re.I)


def _severity(msg):
    for rx, sev in _SEV_RULES:
        if rx.search(msg):
            return sev
    return "LOW"


def parse_nikto(out):
    """Daftar entri mentah: {ref, method, path, msg}. Duplikat (ref+path+msg) dibuang."""
    seen, entries = set(), []
    for line in out.splitlines():
        if not line.startswith("+") or _NOISE_RE.match(line):
            continue
        m = _LINE_RE.match(line)
        if m:
            e = {"ref": m.group("ref") or "", "method": m.group("method") or "GET", "path": m.group("path"), "msg": m.group("msg").strip()}
        else:
            msg = line.lstrip("+ ").strip()
            if not msg:
                continue
            e = {"ref": "", "method": "", "path": "", "msg": msg}
        key = (e["ref"], e["path"], e["msg"])
        if key not in seen:
            seen.add(key)
            entries.append(e)
    return entries


def temuan_dari_entri(entries, verifikator=None):
    """Ubah entri jadi temuan. Entri ber-path diverifikasi silang; yang terbukti palsu dibuang (dicatat terpisah)."""
    findings, dibuang = [], []
    for e in entries:
        if _SUDAH_DITANGANI.search(e["msg"]):
            continue
        sev = _severity(e["msg"])
        label = f"{e['ref']} " if e["ref"] else ""
        where = f" di {e['path']}" if e["path"] else ""
        conf = KEYAKINAN_TOOL
        if e["path"] and verifikator is not None:
            status, alasan = verifikator.cek(e["path"])
            if status == PALSU:
                dibuang.append(f"{e['path']} ({alasan})")
                continue
            if status == TERVERIFIKASI:
                conf = KEYAKINAN_TERVERIFIKASI
            else:
                conf, sev = KEYAKINAN_PERLU_CEK, ("LOW" if sev in ("HIGH", "MEDIUM") else sev)
        elif not e["path"]:
            conf = KEYAKINAN_PERLU_CEK
        findings.append(mk(sev, "", f"nikto: {label}{e['msg'][:230]}{where}".strip(),
                           "Periksa dan batasi akses/hapus file atau konfigurasi yang dilaporkan; verifikasi manual bila 'perlu-verifikasi'.",
                           confidence=conf))
    return findings, dibuang


def run_nikto_module(base_url, timeout=300, proxy=None, headers=None, maxtime=None):
    name = "Web Server Scan (nikto)"
    maxtime = int(maxtime or max(60, timeout - 30))
    cmd = ["nikto", "-h", base_url, "-nointeractive", "-Tuning", "x6", "-maxtime", str(maxtime)] + (["-useproxy", proxy] if proxy else [])
    verif = Verifikator(base_url, headers=headers)
    dibuang_total = []

    def parser(out):
        findings, dibuang = temuan_dari_entri(parse_nikto(out), verif)
        dibuang_total.extend(dibuang)
        return findings

    res = run_external_tool(name, cmd, timeout=timeout, parser=parser)
    if dibuang_total and res.get("status") in ("OK", "ERROR"):
        res["output"] += f"\n\n[Verifikasi silang] {len(dibuang_total)} temuan nikto dibuang karena terbukti palsu:\n" + "\n".join(
            f"  - {d}" for d in dibuang_total[:30])
    return res
