"""sqlmap: parser hasil dan penjalan modul SQL Injection."""

import re
import time

from engine.config import CONFIG
from engine.http_client import KEYAKINAN_TERVERIFIKASI, mk, result

from .jalankan import run_external_tool


def parse_sqlmap(out):
    lower = out.lower()
    hit = ("sqlmap identified the following injection point" in lower
           or re.search(r"parameter '[^']+' is vulnerable", out, re.I)
           or re.search(r"parameter '[^']+' appears to be '.+' injectable", out, re.I))
    if not hit:
        return []
    params = sorted(set(p.strip() for p in re.findall(r"^Parameter: (.+)$", out, re.M)))
    detail = "SQL Injection terkonfirmasi oleh sqlmap"
    if params:
        detail += f" ({'; '.join(params[:5])})"
    dbms = re.search(r"back-end DBMS:\s*(.+)", out)
    if dbms:
        detail += f", DBMS {dbms.group(1).strip()[:40]}"
    return [mk("CRITICAL", "", detail,
               "Gunakan prepared statement/parameterized query dan validasi input; jangan menyusun SQL dari string.",
               confidence=KEYAKINAN_TERVERIFIKASI)]


def aksi_form_dari_output(out):
    """URL action form yang diuji sqlmap (--forms), dibaca dari baris 'Form:' lalu 'GET|POST <url>'.

    Penting agar temuan dicatat pada endpoint form sebenarnya, bukan pada halaman tempat form kebetulan tampil.
    """
    return list(dict.fromkeys(u_.split("?")[0] for _m, u_ in re.findall(r"Form:\s*\n(GET|POST)\s+(\S+)", out)))


def run_sqlmap_module(target_url, cookie=None, extra_headers=None, level=1, risk=1, timeout=180):
    cmd = ["sqlmap", "-u", target_url, "--batch", "--crawl=1", "--forms",
           f"--level={level}", f"--risk={risk}", "--smart"]
    if cookie:
        cmd.extend(["--cookie", cookie])
    if CONFIG.get("proxy"):
        cmd.extend(["--proxy", CONFIG["proxy"]])
    other = {k: v for k, v in (extra_headers or {}).items() if k.lower() != "cookie"}
    if other:
        cmd.extend(["--headers", "\n".join(f"{k}: {v}" for k, v in other.items())])
    return run_external_tool("SQL Injection Audit (sqlmap)", cmd, timeout=timeout, parser=parse_sqlmap)


def _opsi_umum(level, risk, cookie, extra_headers):
    # --technique=BEUT: tanpa stacked queries (S) agar tidak ada eksekusi perintah tulis; risk dibatasi maks 2.
    opsi = ["--batch", "--smart", "--random-agent", "--flush-session", "--threads=1", "--technique=BEUT",
            f"--level={level}", f"--risk={min(risk, 2)}"]
    if cookie:
        opsi += ["--cookie", cookie]
    if CONFIG.get("proxy"):
        opsi += ["--proxy", CONFIG["proxy"]]
    other = {k: v for k, v in (extra_headers or {}).items() if k.lower() != "cookie"}
    if other:
        opsi += ["--headers", "\n".join(f"{k}: {v}" for k, v in other.items())]
    return opsi


def run_sqlmap_terarah(base_url, url_berparameter, halaman_form, cookie=None, extra_headers=None, level=2, risk=1, timeout=600):
    """sqlmap diarahkan ke URL berparameter dan halaman form hasil crawler (bukan hanya halaman utama).

    Tanpa target dari crawler, kembali ke perilaku lama (crawl dari halaman utama).
    """
    if not url_berparameter and not halaman_form:
        return run_sqlmap_module(base_url, cookie=cookie, extra_headers=extra_headers, level=level, risk=risk, timeout=timeout)
    t0, nama = time.time(), "SQL Injection Audit (sqlmap)"
    opsi = _opsi_umum(level, risk, cookie, extra_headers)
    # Satu eksekusi per target: mode multi-target (-m) sqlmap MELEWATI target berikutnya setelah satu target terbukti rentan.
    target = [(u_, []) for u_ in url_berparameter] + [(u_, ["--forms"]) for u_ in halaman_form]
    jatah = max(45, timeout // len(target))
    findings, keluaran, status = [], [], "OK"
    for url, extra in target:
        if time.time() - t0 > timeout:
            keluaran.append(f"[dilewati: waktu habis] {url}")
            status = "ERROR"
            continue
        r = run_external_tool(nama, ["sqlmap", "-u", url] + extra + opsi, timeout=jatah, parser=parse_sqlmap)
        aksi = aksi_form_dari_output(r["output"] or "") if extra else []
        for f in r["findings"]:
            if len(aksi) == 1:
                f["detail"] += f" di {aksi[0]} (form pada {url})"
            elif aksi:
                f["detail"] += f" di salah satu form {', '.join(aksi[:3])} (halaman {url})"
            else:
                f["detail"] += f" di {url}"
        findings += r["findings"]
        keluaran.append(f"[{'form' if extra else 'url'}] {url} -> {len(r['findings'])} temuan ({r['status']}, {r['duration']}s)")
        if r["status"] != "OK":
            status = r["status"]
    unik, terlihat = [], set()
    for f in findings:  # temuan identik (detail sama persis) dari target berbeda cukup dicatat sekali
        if f["detail"] in terlihat:
            continue
        terlihat.add(f["detail"])
        f["module"] = nama
        unik.append(f)
    return result(nama, status, t0, "\n".join(keluaran), unik)
