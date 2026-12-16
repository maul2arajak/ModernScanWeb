"""Burp Suite: impor laporan XML (aman dari XXE) dan scan lewat REST API (butuh Burp Pro)."""

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
# Alasan nosec B405: input dibatasi ukuran dan ENTITY ditolak (parse_burp_xml)
import xml.etree.ElementTree as ET  # nosec B405

from engine.config import SEVERITY_RANK, USER_AGENT
from engine.http_client import mk, result

from .bantu import strip_html


BURP_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
            "information": "INFO", "info": "INFO"}


M_BURP_IMPORT = "Burp Suite (impor laporan XML)"


M_BURP_API = "Burp Suite Scan (REST API)"


def parse_burp_xml(path):
    """Baca ekspor XML Burp ('Report issues' -> XML). Menolak deklarasi ENTITY (XXE / billion laughs)."""
    limit = 100_000_000
    with open(path, "rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("File XML terlalu besar (>100 MB)")
    if re.search(rb"<!ENTITY", raw, re.I):
        raise ValueError("XML ditolak: mengandung deklarasi ENTITY")
    # Alasan nosec B314: ENTITY sudah ditolak di atas; DOCTYPE Burp hanya berisi ELEMENT
    root = ET.fromstring(raw)  # nosec B314
    findings = []
    for issue in root.iter("issue"):
        def t(tag):
            el = issue.find(tag)
            return (el.text or "").strip() if el is not None and el.text else ""
        name = t("name") or "Burp issue"
        where = f"{t('host')}{t('path') or t('location')}"
        sev = BURP_SEV.get(t("severity").lower(), "LOW")
        conf = t("confidence")
        fix = strip_html(t("remediationDetail") or t("remediationBackground")) or "Lihat latar belakang isu di Burp."
        detail = f"[Burp] {name} @ {where}" + (f" (confidence: {conf})" if conf else "")
        findings.append(mk(sev, M_BURP_IMPORT, detail, fix))
    return findings


def import_burp_report(path):
    t0 = time.time()
    if not os.path.isfile(path):
        return result(M_BURP_IMPORT, "ERROR", t0, f"File tidak ditemukan: {path}")
    try:
        findings = parse_burp_xml(path)
    except (ET.ParseError, ValueError) as exc:
        return result(M_BURP_IMPORT, "ERROR", t0, f"Gagal membaca {path}: {exc}")
    top = sorted(findings, key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))[:100]
    out = f"{len(findings)} isu dari {os.path.basename(path)}\n" + "\n".join(f"[{f['severity']}] {f['detail']}" for f in top)
    return result(M_BURP_IMPORT, "OK", t0, out, findings)


def _local_request(method, url, data=None, timeout=15):
    """Request langsung (tanpa proxy) ke API lokal, mis. Burp REST API."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.getcode(), resp.headers, resp.read(5_000_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as he:
        try:
            return he.code, he.headers, he.read(100_000).decode("utf-8", errors="replace")
        finally:
            he.close()


def run_burp_scan(api_url, api_key, target_url, timeout=900, poll=5):
    """Jalankan scan Burp Suite Professional lewat REST API (butuh Burp Pro + REST API aktif)."""
    t0 = time.time()
    base = api_url.rstrip("/")
    if api_key:
        base += "/" + urllib.parse.quote(api_key, safe="")
    base += "/v0.1"
    payload = {"urls": [target_url],
               "scope": {"include": [{"rule": target_url}], "type": "SimpleScope"}}
    try:
        status, headers, body = _local_request("POST", base + "/scan", json.dumps(payload).encode())
        if status not in (200, 201):
            return result(M_BURP_API, "ERROR", t0, f"Burp REST API menolak scan (HTTP {status}): {body[:300]}")
        task_id = (headers.get("Location") or "").strip().strip("/").split("/")[-1]
        if not task_id:
            return result(M_BURP_API, "ERROR", t0, "Burp tidak mengembalikan ID scan (header Location kosong).")
        data, finished = {}, False
        deadline = time.time() + timeout
        while time.time() < deadline:
            status, _, body = _local_request("GET", f"{base}/scan/{task_id}")
            if status != 200:
                return result(M_BURP_API, "ERROR", t0, f"Gagal membaca status scan (HTTP {status}): {body[:300]}")
            data = json.loads(body)
            if data.get("scan_status") in ("succeeded", "failed"):
                finished = True
                break
            time.sleep(poll)
        findings = []
        for ev in data.get("issue_events") or []:
            iss = ev.get("issue") or {}
            if not iss:
                continue
            sev = BURP_SEV.get(str(iss.get("severity", "low")).lower(), "LOW")
            fix = strip_html(iss.get("remediation_detail") or iss.get("remediation_background")
                              or iss.get("remediation")) or "Lihat latar belakang isu di Burp."
            findings.append(mk(sev, M_BURP_API,
                               f"[Burp] {iss.get('name', 'issue')} @ {iss.get('origin', '')}{iss.get('path', '')}", fix))
        if data.get("scan_status") == "failed":
            return result(M_BURP_API, "ERROR", t0, "Scan Burp berakhir dengan status 'failed'.", findings)
        note = "" if finished else f"\n[!] Batas waktu {timeout}s tercapai; hasil di bawah bersifat parsial."
        out = f"Status: {data.get('scan_status', '?')} | {len(findings)} isu{note}\n" + "\n".join(
            f"[{f['severity']}] {f['detail']}" for f in findings[:100])
        return result(M_BURP_API, "OK" if finished else "ERROR", t0, out, findings)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return result(M_BURP_API, "ERROR", t0,
                      f"Tidak bisa menghubungi Burp REST API di {api_url}: {exc}\n"
                      "Aktifkan di Burp Pro: Settings -> Suite -> REST API.")
