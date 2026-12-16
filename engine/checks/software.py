"""Versi perangkat lunak web: CMS yang terungkap, pustaka JavaScript usang, server/runtime EOL.

Semua keputusan memakai tabel kecil di file ini (tanpa akses jaringan selain halaman target).
Tabel sengaja pendek dan hanya berisi fakta yang pasti; untuk basis kerentanan lengkap pakai
nuclei/wpscan (mode web/full dengan --authorized).
"""

import re
import time
import urllib.parse
from collections import Counter

from engine import osv
from engine.config import M_SOFTWARE, SEVERITY_RANK
from engine.http_client import fetch_url, mk, result


def _ver(text):
    """'3.4.1' -> (3, 4, 1); kurang dari 3 bagian diisi 0."""
    parts = [int(p) for p in re.findall(r"\d+", text)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


# --- Pustaka JavaScript: (nama, regex versi pada URL aset, fungsi penilai -> teks masalah atau None)
def _jquery(v):
    if v < (3, 5, 0):
        return "rentan XSS (CVE-2020-11022, CVE-2020-11023) pada versi di bawah 3.5.0", "Perbarui ke jQuery 3.5.0 atau lebih baru."


def _bootstrap(v):
    if v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1):
        return "rentan XSS pada tooltip/popover (CVE-2019-8331 dan sebelumnya)", \
               "Perbarui ke Bootstrap 3.4.1+, 4.3.1+, atau 5.x."


def _angularjs(v):
    if v[0] == 1:
        return "AngularJS 1.x sudah tidak dirawat (dukungan resmi berakhir Desember 2021)", \
               "Migrasi ke Angular modern atau framework lain yang masih dirawat."


def _lodash(v):
    if v < (4, 17, 21):
        return "rentan prototype pollution dan command injection pada versi di bawah 4.17.21", "Perbarui ke lodash 4.17.21 atau lebih baru."


def _moment(v):
    if v < (2, 29, 4):
        return "rentan path traversal dan ReDoS pada versi di bawah 2.29.4", "Perbarui ke moment 2.29.4 atau lebih baru."


NAMA_NPM = {"jQuery": "jquery", "Bootstrap": "bootstrap", "AngularJS": "angular", "lodash": "lodash", "moment": "moment"}

PUSTAKA = [
    ("jQuery", re.compile(r"jquery(?:[.-]|/)(\d+\.\d+(?:\.\d+)?)(?:\.min)?(?:\.js|/)", re.I), _jquery),
    ("Bootstrap", re.compile(r"bootstrap(?:[@/.-])v?(\d+\.\d+(?:\.\d+)?)", re.I), _bootstrap),
    ("AngularJS", re.compile(r"angular(?:js)?(?:\.js)?(?:[@/.-])(1\.\d+\.\d+)", re.I), _angularjs),
    ("lodash", re.compile(r"lodash(?:\.min)?(?:[@/.-])v?(\d+\.\d+\.\d+)", re.I), _lodash),
    ("moment", re.compile(r"moment(?:\.min)?(?:[@/.-])v?(\d+\.\d+\.\d+)", re.I), _moment),
]

# --- Server/runtime: pola pada header Server / X-Powered-By -> (nama, batas minimal yang masih didukung, catatan)
EOL_SERVER = [
    ("Apache", re.compile(r"Apache/(\d+\.\d+(?:\.\d+)?)", re.I), (2, 4, 0), "Apache 2.2 dan lebih lama sudah EOL sejak 2017"),
    ("PHP", re.compile(r"PHP/(\d+\.\d+(?:\.\d+)?)", re.I), (8, 1, 0), "PHP 8.0 dan lebih lama tidak lagi menerima perbaikan keamanan"),
    ("Microsoft-IIS", re.compile(r"Microsoft-IIS/(\d+\.\d+)", re.I), (10, 0, 0),
     "IIS di bawah 10 berjalan di Windows Server yang sudah EOL"),
    ("OpenSSL", re.compile(r"OpenSSL/(\d+\.\d+\.\d+)", re.I), (1, 1, 1), "OpenSSL 1.0.x dan lebih lama sudah EOL"),
]

_DIGIT_PRODUCT = re.compile(r"([A-Za-z][A-Za-z0-9.+_-]*)/(\d[\w.\-]*)")


def _aset(body, base_url):
    urls = re.findall(r"<(?:script|link)\b[^>]*?(?:src|href)=[\"']([^\"']+)[\"']", body, re.I)
    return [urllib.parse.urljoin(base_url, u) for u in urls]


_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_ABAIKAN_EMAIL = re.compile(r"(\.(png|jpe?g|gif|webp|svg|css|js)$|@(example|domain|email|yourdomain|sentry|wixpress)\b|^(you|your|name)@)", re.I)


def _cari_email(body):
    return {e.lower() for e in _EMAIL.findall(body or "") if not _ABAIKAN_EMAIL.search(e)}


def _enum_wp_users(base, timeout, custom_headers):
    """Baca daftar slug pengguna dari /wp-json/wp/v2/users; kosong bila endpoint tertutup."""
    import json
    try:
        r = fetch_url(urllib.parse.urljoin(base, "wp-json/wp/v2/users?per_page=10"), timeout=min(timeout, 8),
                      headers=custom_headers)
        if r.status == 200 and (r.body or "").lstrip().startswith("["):
            return [str(u.get("slug")) for u in json.loads(r.body) if isinstance(u, dict) and u.get("slug")]
    except Exception:
        pass
    return []


def check_software_versions(host, base_url, timeout=10, custom_headers=None):
    t0 = time.time()
    try:
        r = fetch_url(base_url, timeout=timeout, headers=custom_headers)
    except Exception as exc:
        return result(M_SOFTWARE, "ERROR", t0, f"<{type(exc).__name__} {exc}>")

    findings, lines, dikenal = [], [f"URL diperiksa: {r.url} (HTTP {r.status})"], []
    body = (r.body or "")[:400000]
    h = r.headers

    # 1. Header server/runtime
    sig = " ".join(filter(None, [h.get("Server"), h.get("X-Powered-By")]))
    for m in _DIGIT_PRODUCT.finditer(sig):
        dikenal.append(f"{m.group(1)} {m.group(2)}")
    for nama, rx, minimum, catatan in EOL_SERVER:
        m = rx.search(sig)
        if not m:
            continue
        if _ver(m.group(1)) < minimum:
            lines.append(f"  [EOL]     {nama} {m.group(1)}")
            findings.append(mk("MEDIUM", M_SOFTWARE,
                               f"{nama} {m.group(1)} tidak lagi didukung: {catatan}",
                               f"Perbarui {nama} ke versi yang masih menerima patch keamanan."))
        else:
            lines.append(f"  [OK]      {nama} {m.group(1)} masih didukung")

    # 2. meta generator (CMS)
    gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", body, re.I) or \
        re.search(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator[\"']", body, re.I)
    if gen and re.search(r"\d", gen.group(1)):
        teks = gen.group(1).strip()[:80]
        dikenal.append(teks)
        lines.append(f"  [WARN]    meta generator: {teks}")
        findings.append(mk("LOW", M_SOFTWARE, f"Versi perangkat lunak terungkap lewat meta generator: {teks}",
                           "Hapus tag meta generator (WordPress: remove_action('wp_head', 'wp_generator'))."))

    # 3. Versi WordPress dari parameter ?ver= pada aset inti (tetap bocor walau generator dihapus)
    wp = Counter(re.findall(r"wp-(?:includes|admin)/[^\"'\s>]*\?ver=(\d+\.\d+(?:\.\d+)?)", body))
    if wp and not (gen and "wordpress" in gen.group(1).lower()):
        ver = wp.most_common(1)[0][0]
        dikenal.append(f"WordPress {ver}")
        lines.append(f"  [WARN]    versi WordPress dari aset: {ver}")
        findings.append(mk("LOW", M_SOFTWARE, f"Versi WordPress {ver} terungkap lewat parameter ?ver= pada aset inti",
                           "Sembunyikan versi dari URL aset (mis. plugin pengamanan) dan jaga WordPress tetap terbaru; "
                           "cek kerentanan lengkap dengan wpscan."))

    # 4. Pustaka JavaScript/CSS
    terlihat = set()
    for url in _aset(body, r.url):
        for nama, rx, nilai in PUSTAKA:
            m = rx.search(url)
            if not m or (nama, m.group(1)) in terlihat:
                continue
            terlihat.add((nama, m.group(1)))
            dikenal.append(f"{nama} {m.group(1)}")
            masalah = nilai(_ver(m.group(1)))
            vulns = osv.cari_kerentanan(NAMA_NPM[nama], m.group(1)) if nama in NAMA_NPM else None
            if vulns:
                ids = ", ".join((v["alias"][0] if v["alias"] else v["id"]) for v in vulns[:4])
                sev = max((v["severity"] for v in vulns), key=lambda x: SEVERITY_RANK[x])
                cwe = sorted({c for v in vulns for c in v["cwe"]})
                lines.append(f"  [VULN]    {nama} {m.group(1)}: {len(vulns)} kerentanan (OSV): {ids}")
                f = mk(sev, M_SOFTWARE,
                       f"Pustaka usang: {nama} {m.group(1)} memiliki {len(vulns)} kerentanan tercatat di OSV ({ids})",
                       f"Perbarui {nama} ke versi terbaru. Rincian: https://osv.dev/list?q={NAMA_NPM[nama]}")
                if cwe:
                    f["cwe"] = cwe[0]
                findings.append(f)
            elif masalah:
                lines.append(f"  [VULN]    {nama} {m.group(1)}: {masalah[0]}")
                findings.append(mk("MEDIUM", M_SOFTWARE, f"Pustaka usang: {nama} {m.group(1)} ({masalah[0]})", masalah[1]))
            else:
                lines.append(f"  [OK]      {nama} {m.group(1)}")

    # 5. Alamat email yang terlihat di halaman (bahan panen spam/phishing)
    email = _cari_email(body)
    if email:
        contoh = ", ".join(sorted(email)[:3])
        lines.append(f"  [INFO]    {len(email)} alamat email terlihat: {contoh}")
        findings.append(mk("INFO", M_SOFTWARE, f"Alamat email terbuka di halaman ({len(email)}): {contoh}",
                           "Samarkan alamat email (form kontak atau obfuscation) agar tidak mudah dipanen bot spam."))

    # 6. Enumerasi pengguna WordPress lewat REST API publik (hanya bila situs terdeteksi WordPress)
    if re.search(r"wp-(?:content|includes)/", body):
        lines.append("  [CMS]     WordPress terdeteksi")
        users = _enum_wp_users(r.url, timeout, custom_headers)
        if users:
            lines.append(f"  [WARN]    pengguna WordPress terlihat: {', '.join(users[:5])}")
            # INFO saja: endpoint yang sama sudah dihitung (dengan penalti) oleh modul file sensitif,
            # sehingga skor tidak dikenai penalti dua kali untuk satu penyebab.
            findings.append(mk("INFO", M_SOFTWARE,
                               f"Username WordPress dapat dienumerasi lewat REST API: {', '.join(users[:5])} "
                               "(penalti dihitung di modul file sensitif)",
                               "Batasi endpoint /wp-json/wp/v2/users untuk pengunjung anonim (plugin keamanan atau filter rest_endpoints)."))
        else:
            lines.append("  [OK]      daftar pengguna WordPress tidak terbuka")

    # 7. Ringkasan teknologi
    uniq = sorted(set(dikenal))
    if uniq:
        findings.append(mk("INFO", M_SOFTWARE, f"Teknologi terdeteksi: {', '.join(uniq[:12])}",
                           "Informasi ini terlihat oleh siapa pun; pastikan semuanya versi terbaru."))
    elif len(lines) == 1:
        lines.append("  [OK]      Tidak ada versi perangkat lunak yang terungkap.")

    res = result(M_SOFTWARE, "OK", t0, "\n".join(lines), findings)
    res["http_status"] = r.status
    return res
