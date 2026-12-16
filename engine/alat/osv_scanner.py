"""osv-scanner: dependensi rentan dari lockfile/manifest, memakai database OSV.dev (butuh internet)."""

import json

from engine.http_client import mk

from .jalankan import run_external_tool


def _tingkat(skor):
    try:
        n = float(skor)
    except (TypeError, ValueError):
        return "MEDIUM"  # advisory tanpa skor CVSS
    return "CRITICAL" if n >= 9 else "HIGH" if n >= 7 else "MEDIUM" if n >= 4 else "LOW"


def parse_osv_scanner(out):
    if not out.strip():
        return []
    findings = []
    for res in json.loads(out).get("results") or []:
        sumber = (res.get("source") or {}).get("path", "")
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            for g in p.get("groups") or []:
                ids = ", ".join((g.get("ids") or [])[:3])
                findings.append(mk(_tingkat(g.get("max_severity")), "", f"{ids} di {pkg.get('name')} {pkg.get('version')} ({sumber})",
                                   "Upgrade ke versi yang sudah diperbaiki (lihat https://osv.dev)."))
    return findings


def run_osv_scanner(path, timeout=300):
    cmd = ["osv-scanner", "scan", "source", "--format", "json", "--recursive", path]
    # exit 1 = ada kerentanan, 128 = tidak ada paket; selain itu gagal (mis. api.osv.dev tak terjangkau).
    return run_external_tool("Dependency Scan (osv-scanner)", cmd, timeout=timeout, parser=parse_osv_scanner, raw=False,
                             ok_codes=(0, 1, 128), hint="Pasang osv-scanner: https://google.github.io/osv-scanner/")
