"""Pemeriksaan DNS lewat DNS-over-HTTPS: SPF/DMARC, DNSSEC, CAA, NS."""

import json
import re
import time
import urllib.parse
import urllib.request

from engine.config import (
    M_DNS, M_DNSSEC, SECOND_LEVEL_SUFFIXES, USER_AGENT,
)
from engine.http_client import is_ip, mk, result, skipped


def registrable_domain(host):
    if is_ip(host) or "." not in host:
        return None
    labels = host.lower().split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def doh_txt(name, timeout=8):
    """Query TXT lewat DNS-over-HTTPS Cloudflare."""
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": "TXT"})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
    # Alasan nosec B310: URL tetap https://cloudflare-dns.com
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    out = []
    for ans in data.get("Answer", []) or []:
        if ans.get("type") == 16:
            raw = ans.get("data", "")
            chunks = re.findall(r'"([^"]*)"', raw)
            out.append("".join(chunks) if chunks else raw)
    return out

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "s1", "dkim")


def _cari_dkim(domain, timeout):
    """Cari selector DKIM umum; kembalikan nama selector pertama yang punya kunci publik, atau None."""
    from concurrent.futures import ThreadPoolExecutor

    def cek(sel):
        try:
            return sel if any("p=" in t for t in doh_txt(f"{sel}._domainkey.{domain}", timeout)) else None
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        for hasil in pool.map(cek, DKIM_SELECTORS):
            if hasil:
                return hasil
    return None


def check_email_dns(host, timeout=8):
    t0 = time.time()
    domain = registrable_domain(host)
    if not domain:
        return skipped(M_DNS, "Target berupa IP/hostname lokal; pemeriksaan SPF/DMARC dilewati.")
    findings, lines = [], [f"Domain: {domain}"]
    try:
        spf = [t for t in doh_txt(domain, timeout) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in doh_txt(f"_dmarc.{domain}", timeout) if t.lower().startswith("v=dmarc1")]
    except Exception as exc:
        return skipped(M_DNS, f"Query DNS-over-HTTPS gagal ({type(exc).__name__}: {exc}); dilewati.")
    if spf:
        lines.append(f"  [OK]      SPF  : {spf[0]}")
        if re.search(r"[+?]all\b", spf[0]):
            findings.append(mk("MEDIUM", M_DNS, f"SPF terlalu longgar ({domain})",
                               "Akhiri SPF dengan '-all' atau '~all' agar email palsu ditolak."))
    else:
        lines.append("  [MISSING] SPF")
        findings.append(mk("LOW", M_DNS, f"Record SPF tidak ditemukan untuk {domain}",
                           "Tambahkan TXT 'v=spf1 include:<penyedia-email> -all' (atau 'v=spf1 -all' bila domain tidak kirim email)."))
    if dmarc:
        lines.append(f"  [OK]      DMARC: {dmarc[0]}")
        if re.search(r"\bp=none\b", dmarc[0], re.I):
            findings.append(mk("INFO", M_DNS, f"DMARC hanya memantau (p=none) untuk {domain}",
                               "Naikkan bertahap ke p=quarantine lalu p=reject."))
    else:
        lines.append("  [MISSING] DMARC")
        findings.append(mk("LOW", M_DNS, f"Record DMARC tidak ditemukan untuk {domain}",
                           "Tambahkan TXT _dmarc: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@domain-anda'."))
    # DKIM dan MTA-STS hanya relevan bila domain memang dipakai mengirim email (SPF bukan 'v=spf1 -all').
    mengirim_email = bool(spf) and spf[0].lower().replace(" ", "") != "v=spf1-all"
    if mengirim_email:
        dkim = _cari_dkim(domain, timeout)
        if dkim:
            lines.append(f"  [OK]      DKIM : selector '{dkim}' ditemukan")
        else:
            lines.append("  [INFO]    DKIM : selector umum tidak ditemukan")
            findings.append(mk("INFO", M_DNS, f"Kunci DKIM tidak ditemukan pada selector umum untuk {domain}",
                               "Aktifkan DKIM di penyedia email Anda. Selector kustom tidak bisa dideteksi dari luar, "
                               "jadi abaikan bila DKIM sudah aktif dengan selector sendiri."))
        try:
            mta = [t for t in doh_txt(f"_mta-sts.{domain}", timeout) if t.lower().startswith("v=stsv1")]
        except Exception:
            mta = None
        if mta:
            lines.append(f"  [OK]      MTA-STS: {mta[0]}")
        elif mta is not None:
            lines.append("  [INFO]    MTA-STS tidak ditemukan")
            findings.append(mk("INFO", M_DNS, f"MTA-STS tidak ditemukan untuk {domain}",
                               "MTA-STS memaksa pengiriman email antar server memakai TLS; tambahkan TXT _mta-sts dan kebijakan HTTPS."))
    return result(M_DNS, "OK", t0, "\n".join(lines), findings)


def doh_query(name, rtype="TXT", do=False, timeout=8):
    """Query DNS-over-HTTPS Cloudflare untuk berbagai tipe record (CAA, NS, A, dll.)."""
    params = {"name": name, "type": rtype}
    if do:
        params["do"] = "true"
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
    # Alasan nosec B310: URL tetap https://cloudflare-dns.com
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def check_dnssec_caa(host, timeout=8):
    """Tes DNSSEC, CAA record (pembatas penerbit SSL), serta konfigurasi dasar NS."""
    t0 = time.time()
    domain = registrable_domain(host)
    if not domain:
        return skipped(M_DNSSEC, "Target berupa IP/hostname lokal; pemeriksaan DNSSEC & CAA dilewati.")

    findings, lines = [], [f"Domain: {domain}"]
    try:
        a_resp = doh_query(domain, "A", do=True, timeout=timeout)
        caa_resp = doh_query(domain, "CAA", do=False, timeout=timeout)
        ns_resp = doh_query(domain, "NS", do=False, timeout=timeout)
    except Exception as exc:
        return skipped(M_DNSSEC, f"Query DNS-over-HTTPS gagal ({type(exc).__name__}: {exc}); dilewati.")

    # 1. DNSSEC (AD flag = Authenticated Data)
    if bool(a_resp.get("AD")):
        lines.append("  [OK]      DNSSEC: Aktif & tervalidasi (AD=true)")
    else:
        lines.append("  [MISSING] DNSSEC: Tidak aktif / tidak tervalidasi")
        findings.append(mk(
            "LOW", M_DNSSEC,
            f"DNSSEC belum aktif pada domain {domain}",
            "Aktifkan DNSSEC di panel registrar/DNS (mis. Cloudflare/Namecheap) agar respons DNS tidak mudah dipalsukan (DNS spoofing)."
        ))

    # 2. CAA Record (type 257)
    caa_records = [ans.get("data", "") for ans in (caa_resp.get("Answer") or []) if ans.get("type") == 257]
    if caa_records:
        lines.append(f"  [OK]      CAA   : {', '.join(caa_records[:3])}")
    else:
        lines.append("  [MISSING] CAA   : Tidak ditemukan")
        findings.append(mk(
            "INFO", M_DNSSEC,
            f"Record DNS CAA tidak ditemukan untuk {domain}",
            "Tambahkan CAA record (mis. 0 issue \"letsencrypt.org\") untuk membatasi Certificate Authority yang boleh menerbitkan SSL bagi domain Anda."
        ))

    # 3. NS Record redundansi
    ns_records = [ans.get("data", "").rstrip(".") for ans in (ns_resp.get("Answer") or []) if ans.get("type") == 2]
    if ns_records:
        lines.append(f"  [INFO]    NS    : {', '.join(ns_records[:4])}")
        if len(ns_records) < 2:
            findings.append(mk(
                "LOW", M_DNSSEC,
                f"Hanya ditemukan {len(ns_records)} Name Server (NS) untuk {domain}",
                "Gunakan minimal 2 Name Server yang berbeda untuk menjaga ketersediaan DNS."
            ))

    return result(M_DNSSEC, "OK", t0, "\n".join(lines), findings)
