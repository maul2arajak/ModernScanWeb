"""Pencarian kerentanan pustaka lewat OSV.dev (gratis, tanpa API key).

Bila jaringan tidak tersedia atau MODERNSCAN_OSV=0, fungsi mengembalikan None dan pemanggil
memakai tabel kecil bawaan sebagai cadangan, jadi tidak ada setting yang wajib diisi.
"""

import json
import os
import urllib.request

OSV_URL = "https://api.osv.dev/v1/query"
_CACHE = {}

_SEV = {"CRITICAL": "HIGH", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}


def aktif():
    return os.getenv("MODERNSCAN_OSV", "1").strip().lower() not in ("0", "false", "no", "off")


def cari_kerentanan(nama_npm, versi, timeout=5):
    """Kembalikan list {id, alias, ringkasan, severity, cwe} atau None bila OSV tidak bisa dipakai."""
    if not aktif():
        return None
    kunci = (nama_npm, versi)
    if kunci in _CACHE:
        return _CACHE[kunci]
    try:
        body = json.dumps({"package": {"name": nama_npm, "ecosystem": "npm"}, "version": versi}).encode()
        req = urllib.request.Request(OSV_URL, data=body, headers={"Content-Type": "application/json"})
        # Alasan nosec B310: URL tetap https://api.osv.dev
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            data = json.loads(resp.read(2_000_000).decode("utf-8", "replace"))
    except Exception:
        return None
    hasil = []
    for v in data.get("vulns", [])[:20]:
        db = v.get("database_specific") or {}
        alias = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
        hasil.append({
            "id": v.get("id", ""),
            "alias": alias,
            "ringkasan": (v.get("summary") or "")[:120],
            "severity": _SEV.get(str(db.get("severity", "")).upper(), "MEDIUM"),
            "cwe": list(db.get("cwe_ids") or []),
        })
    _CACHE[kunci] = hasil
    return hasil
