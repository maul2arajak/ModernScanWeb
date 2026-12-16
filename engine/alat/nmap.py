"""Nmap: parser port terbuka (tanpa false positive tarpit) dan parser hasil script 'vuln'."""

import datetime
import os
import re
import tempfile
import time
import xml.etree.ElementTree as ET  # nosec B405 - XML dari nmap lokal; ENTITY ditolak di _aman_xml

from engine.config import RISKY_PORTS
from engine.http_client import KEYAKINAN_PERLU_CEK, KEYAKINAN_TERVERIFIKASI, KEYAKINAN_TOOL, mk, result

from .jalankan import run_external_tool


# Baris port nmap: "3306/tcp open mysql 8.0.32" atau "3306/tcp open mysql?".
# Spasi SENGAJA ditulis [ \t] (bukan \s) supaya tidak menelan newline dan mencuri baris port berikutnya.
_NMAP_PORT_RE = re.compile(r"^(\d+)/tcp[ \t]+open[ \t]+(\S+)[ \t]*(.*)$", re.M)


def parse_nmap(out):
    """Temuan port berisiko dari output nmap, tanpa false positive 'tarpit'.

    - 'mysql?' (tebakan dari nomor port saja) atau 'tcpwrapped' (koneksi diterima lalu langsung diputus)
      berarti tidak ada layanan yang terkonfirmasi -> INFO, bukan HIGH.
    - Layanan yang terkonfirmasi (banner/versi terbaca) -> severity dari RISKY_PORTS.
    """
    findings = []
    for m in _NMAP_PORT_RE.finditer(out):
        port = int(m.group(1))
        service, version = m.group(2), m.group(3).strip()
        if port not in RISKY_PORTS:
            continue
        label, sev = RISKY_PORTS[port]
        unconfirmed = service.endswith("?") or service == "tcpwrapped"
        if unconfirmed:
            findings.append(mk("INFO", "",
                               f"Port {port}/{label} terdeteksi tanpa banner terverifikasi ({service}); "
                               "kemungkinan firewall/tarpit/honeypot",
                               "Verifikasi manual (mis. nc/telnet ke port tersebut); tidak ada layanan yang terkonfirmasi merespons."))
            continue
        ident = f"{service} {version}".strip()
        findings.append(mk(sev, "", f"Port {port}/{label} terbuka ke internet ({ident})",
                           "Tutup port di firewall/security group atau batasi ke IP tepercaya/VPN."))
    return findings


def parse_nmap_vuln(out):
    findings = []
    for m in re.finditer(r"\|\s+VULNERABLE:\s*\n\|\s+([^\n]+)", out):
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", out[m.end():m.end() + 600])))
        extra = f" ({', '.join(cves)})" if cves else ""
        findings.append(mk("HIGH", "", f"nmap vuln: {m.group(1).strip()}{extra}",
                           "Update layanan terkait ke versi yang sudah ditambal; lihat CVE untuk detail."))
    return findings


# ---------------------------------------------------------------------------
# Parser XML: lebih akurat dari regex teks (tahu metode deteksi, tingkat yakin, dan hasil script NSE)
# ---------------------------------------------------------------------------

def _aman_xml(teks):
    if "<!ENTITY" in teks:  # output nmap sendiri tidak pernah memuat ENTITY; tolak bila ada
        raise ET.ParseError("ENTITY tidak diizinkan")
    return ET.fromstring(teks)  # nosec B314


def _cari_state(elemen, jalur=()):
    """Telusuri tabel script NSE: hasilkan (judul/kunci, state) untuk setiap elemen `state` berisi 'VULNERABLE'."""
    kunci = elemen.get("key") or ""
    judul = next((e.text for e in elemen.findall("elem") if e.get("key") == "title" and e.text), "")
    for e in elemen.findall("elem"):
        if e.get("key") == "state" and e.text and "VULNERABLE" in e.text.upper() and "NOT VULNERABLE" not in e.text.upper():
            yield (judul or kunci or "/".join(jalur)), e.text.strip().upper()
    for t in elemen.findall("table"):
        yield from _cari_state(t, jalur + (kunci,))


def _sev_cvss(skor):
    return "CRITICAL" if skor >= 9 else "HIGH" if skor >= 7 else "MEDIUM" if skor >= 4 else "LOW"


def _skrip_ke_temuan(sc, port, label):
    sid, out = sc.get("id", ""), sc.get("output", "") or ""
    hasil = []
    if sid == "ssl-enum-ciphers":
        protokol = [t.get("key") for t in sc.findall("table") if (t.get("key") or "").startswith(("SSLv", "TLSv"))]
        for proto in protokol:
            if proto.startswith("SSLv"):
                hasil.append(mk("HIGH", "", f"Port {port}: protokol {proto} masih aktif (tidak aman)",
                                "Nonaktifkan SSLv2/SSLv3; izinkan hanya TLS 1.2 dan 1.3.", confidence=KEYAKINAN_TERVERIFIKASI))
            elif proto in ("TLSv1.0", "TLSv1.1"):
                hasil.append(mk("MEDIUM", "", f"Port {port}: protokol {proto} masih aktif (sudah usang, RFC 8996)",
                                "Nonaktifkan TLS 1.0/1.1; izinkan hanya TLS 1.2 dan 1.3.", confidence=KEYAKINAN_TERVERIFIKASI))
        lemah = next((e.text for e in sc.findall("elem") if e.get("key") == "least strength"), "A")
        if lemah in ("D", "E", "F"):
            hasil.append(mk("MEDIUM", "", f"Port {port}: cipher TLS terlemah berperingkat {lemah}",
                            "Hapus cipher lemah (RC4, 3DES, EXPORT, NULL) dari konfigurasi TLS.", confidence=KEYAKINAN_TERVERIFIKASI))
    elif sid == "ssl-cert":
        m = re.search(r"Not valid after:\s+(\d{4}-\d{2}-\d{2})", out)
        if m:
            sisa = (datetime.date.fromisoformat(m.group(1)) - datetime.date.today()).days
            if sisa < 0:
                hasil.append(mk("HIGH", "", f"Port {port}: sertifikat TLS KEDALUWARSA sejak {m.group(1)}",
                                "Perbarui sertifikat dan aktifkan pembaruan otomatis (certbot/ACME).", confidence=KEYAKINAN_TERVERIFIKASI))
            elif sisa <= 30:
                hasil.append(mk("MEDIUM", "", f"Port {port}: sertifikat TLS kedaluwarsa dalam {sisa} hari ({m.group(1)})",
                                "Perbarui sertifikat dan aktifkan pembaruan otomatis.", confidence=KEYAKINAN_TERVERIFIKASI))
        subj = re.search(r"^Subject:\s*(.+)$", out, re.M)
        iss = re.search(r"^Issuer:\s*(.+)$", out, re.M)
        if subj and iss and subj.group(1).strip() == iss.group(1).strip():
            hasil.append(mk("MEDIUM", "", f"Port {port}: sertifikat self-signed (tidak dipercaya browser)",
                            "Gunakan sertifikat dari CA tepercaya (mis. Let's Encrypt).", confidence=KEYAKINAN_TERVERIFIKASI))
    elif sid == "http-methods":
        berisiko = [e.text for t in sc.findall("table") if "risky" in (t.get("key") or "").lower() for e in t.findall("elem") if e.text]
        if berisiko:
            hasil.append(mk("MEDIUM", "", f"Port {port}: metode HTTP berisiko diizinkan: {', '.join(berisiko)}",
                            "Nonaktifkan metode TRACE/PUT/DELETE/CONNECT bila tidak dibutuhkan.", confidence=KEYAKINAN_TERVERIFIKASI))
    elif sid == "vulners":
        cves = []
        for t in sc.iter("table"):
            idv = next((e.text for e in t.findall("elem") if e.get("key") == "id"), "")
            cv = next((e.text for e in t.findall("elem") if e.get("key") == "cvss"), "")
            if idv.startswith("CVE-") and cv:
                try:
                    cves.append((float(cv), idv))
                except ValueError:
                    pass
        for skor, cve in sorted(set(cves), reverse=True)[:5]:
            if skor >= 7.0:
                hasil.append(mk(_sev_cvss(skor), "", f"Port {port}: {cve} (CVSS {skor}) cocok dengan versi layanan terdeteksi",
                                "Perbarui layanan ke versi yang sudah ditambal.", confidence=KEYAKINAN_PERLU_CEK))
    else:
        for judul, state in _cari_state(sc):
            sev, conf = ("MEDIUM", KEYAKINAN_PERLU_CEK) if "LIKELY" in state else ("HIGH", KEYAKINAN_TOOL)
            hasil.append(mk(sev, "", f"Port {port}: [{sid}] {judul or sid} ({state.title()})",
                            "Perbarui/tambal komponen terkait atau nonaktifkan fiturnya.", confidence=conf))
    return hasil


def parse_nmap_xml(teks):
    """Temuan dari XML nmap (-oX). Port berlabel `?`/`table`/`tcpwrapped` tidak dianggap layanan terkonfirmasi."""
    findings = []
    root = _aman_xml(teks)
    for p in root.iter("port"):
        st = p.find("state")
        if st is None or st.get("state") != "open":
            continue
        port, proto = int(p.get("portid")), p.get("protocol", "tcp")
        sv = p.find("service")
        nama = sv.get("name", "") if sv is not None else ""
        produk = " ".join(x for x in (sv.get("product", ""), sv.get("version", ""), sv.get("extrainfo", "")) if x) if sv is not None else ""
        metode, conf = (sv.get("method", ""), int(sv.get("conf", "0"))) if sv is not None else ("", 0)
        if port in RISKY_PORTS and proto == "tcp":
            label, sev = RISKY_PORTS[port]
            belum = nama == "tcpwrapped" or metode == "table" or conf < 5
            if belum:
                findings.append(mk("INFO", "", f"Port {port}/{label} terdeteksi tanpa banner terverifikasi ({nama or '?'}, metode {metode or '-'}); "
                                   "kemungkinan firewall/tarpit/honeypot",
                                   "Verifikasi manual (mis. nc/telnet ke port tersebut); tidak ada layanan yang terkonfirmasi merespons.",
                                   confidence=KEYAKINAN_PERLU_CEK))
            else:
                ident = f"{nama} {produk}".strip()
                findings.append(mk(sev, "", f"Port {port}/{label} terbuka ke internet ({ident})",
                                   "Tutup port di firewall/security group atau batasi ke IP tepercaya/VPN.", confidence=KEYAKINAN_TERVERIFIKASI))
        for sc in p.findall("script"):
            findings += _skrip_ke_temuan(sc, port, nama)
    for hs in root.iter("hostscript"):
        for sc in hs.findall("script"):
            findings += _skrip_ke_temuan(sc, 0, "")
    return findings


def run_nmap_xml_module(host, penuh=False, timeout=300, name="Nmap (XML)", scripts=None, ports=None):
    """Jalankan nmap dengan -oX lalu parse XML-nya. penuh=True: semua port (-p-), --version-all, retry lebih banyak."""
    fd, xml_path = tempfile.mkstemp(prefix="nmap_", suffix=".xml")
    os.close(fd)
    cmd = ["nmap", "-sV", "-T4", "--open", "-oX", xml_path]
    if penuh:
        cmd += ["-p-", "--version-all", "--max-retries", "2"]
    else:
        cmd += ["--version-light", "--max-retries", "1"]
        if not ports:
            cmd += ["--top-ports", "100"]
    if ports:
        cmd += ["-p", ports]
    if scripts:
        cmd += ["--script", scripts]
    cmd.append(host)

    def parser(teks_stdout):
        try:
            with open(xml_path, encoding="utf-8", errors="replace") as fh:
                return parse_nmap_xml(fh.read())
        except (ET.ParseError, OSError):  # timeout memotong XML: pakai parser teks atas output yang ada
            return parse_nmap(teks_stdout) + parse_nmap_vuln(teks_stdout)

    try:
        return run_external_tool(name, cmd, timeout=timeout, parser=parser)
    finally:
        try:
            os.unlink(xml_path)
        except OSError:
            pass


def _port_terbuka(xml_path):
    try:
        root = _aman_xml(open(xml_path, encoding="utf-8", errors="replace").read())
    except (ET.ParseError, OSError):
        return []
    return sorted({int(p.get("portid")) for p in root.iter("port") if (p.find("state") is not None and p.find("state").get("state") == "open")})


def run_nmap_dua_tahap(host, timeout=1200, scripts="default,vuln,ssl-enum-ciphers,http-methods", name="Nmap Full Ports + Scripts (XML)"):
    """Nmap teliti dalam dua tahap agar hasil tidak hilang saat timeout.

    Tahap 1: temukan SEMUA port terbuka (-p-, tanpa deteksi versi: cepat).
    Tahap 2: deteksi versi lengkap + script hanya pada port yang terbuka.
    Bila tahap 2 gagal/timeout, port berisiko dari tahap 1 tetap dilaporkan (INFO, perlu verifikasi).
    """
    t0 = time.time()
    fd1, xml1 = tempfile.mkstemp(prefix="nmap1_", suffix=".xml")
    fd2, xml2 = tempfile.mkstemp(prefix="nmap2_", suffix=".xml")
    os.close(fd1)
    os.close(fd2)
    try:
        def baca(path):
            return lambda _o: parse_nmap_xml(open(path, encoding="utf-8", errors="replace").read()) if os.path.getsize(path) else []

        r1 = run_external_tool(name, ["nmap", "-p-", "-T4", "--open", "--max-retries", "2", "-oX", xml1, host],
                               timeout=max(120, timeout // 3), parser=_bungkus(baca(xml1)))
        ports = _port_terbuka(xml1)
        keluaran = [f"[Tahap 1: temukan port terbuka] {r1['status']}, {r1['duration']}s -> {len(ports)} port: {', '.join(map(str, ports[:40])) or '-'}"]
        if not ports:
            return result(name, r1["status"], t0, "\n".join(keluaran) + "\n" + r1["output"][:3000], r1["findings"])
        sisa = max(120, timeout - int(time.time() - t0))
        # Intensitas 9 (--version-all) untuk sedikit port; banyak port terbuka (server besar/honeypot) memakai 7 agar tidak berjam-jam.
        intensitas = "9" if len(ports) <= 12 else "7"
        cmd2 = ["nmap", "-sV", "--version-intensity", intensitas, "-T4", "--max-retries", "2", "-p", ",".join(map(str, ports)), "-oX", xml2]
        if scripts:
            cmd2 += ["--script", scripts, "--script-timeout", "120s"]
        r2 = run_external_tool(name, cmd2 + [host], timeout=sisa, parser=_bungkus(baca(xml2)))
        keluaran.append(f"[Tahap 2: versi + script pada {len(ports)} port] {r2['status']}, {r2['duration']}s")
        if r2["status"] == "OK" and r2["findings"] is not None:
            return result(name, "OK", t0, "\n".join(keluaran) + "\n\n" + r2["output"][:12000], r2["findings"])
        keluaran.append("Tahap 2 tidak selesai: memakai hasil tahap 1 (port terbuka belum teridentifikasi layanannya).")
        for f in r1["findings"]:
            f["module"] = name
        return result(name, "ERROR", t0, "\n".join(keluaran) + "\n" + r2["output"][:3000], r1["findings"] + r2["findings"])
    finally:
        for pth in (xml1, xml2):
            try:
                os.unlink(pth)
            except OSError:
                pass


def _bungkus(fn):
    """Parser yang gagal membaca XML terpotong mengembalikan daftar kosong, bukan melempar."""
    def aman(out):
        try:
            return fn(out)
        except (ET.ParseError, OSError):
            return []
    return aman
