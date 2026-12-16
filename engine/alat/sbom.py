"""syft (daftar komponen / SBOM CycloneDX) dan grype (kerentanan komponen), untuk folder kode atau image container."""

import json
import os
import re
import shutil

from engine.http_client import mk

from .bantu import map_sev
from .bantu_file import baca
from .jalankan import run_external_tool

_SEV = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "NEGLIGIBLE": "INFO"}


def parse_syft(teks):
    komponen = [c for c in json.loads(teks).get("components") or [] if c.get("type") != "file"]
    return [mk("INFO", "", f"SBOM: {len(komponen)} komponen tercatat")]


def parse_grype(out):
    findings, seen = [], set()
    for m in json.loads(out).get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        detail = f"{v.get('id')} di {a.get('name')} {a.get('version')}"
        if detail in seen:
            continue
        seen.add(detail)
        fix = (v.get("fix") or {}).get("versions") or []
        findings.append(mk(map_sev(v.get("severity"), _SEV), "", detail,
                           f"Upgrade ke {', '.join(fix)}" if fix else "Belum ada versi perbaikan; pantau advisory."))
    return findings


def _sumber(target, image):
    # Awalan eksplisit supaya nama image tidak ditafsirkan sebagai path/opsi.
    if not image:
        return f"dir:{target}"
    return f"docker:{target}" if shutil.which("docker") else f"registry:{target}"


def run_syft(target, reports_dir, timeout=300, image=False):
    os.makedirs(reports_dir, exist_ok=True)
    label = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.basename(target.rstrip("/")) or "kode")[:60]
    path = os.path.join(reports_dir, f"sbom_{'image' if image else 'kode'}_{label}.cdx.json")
    r = run_external_tool("Component Inventory / SBOM (syft)", ["syft", _sumber(target, image), "-o", f"cyclonedx-json={path}", "-q"],
                          timeout=timeout, parser=lambda _o: parse_syft(baca(path)), raw=False, ok_codes=(0,),
                          hint="Pasang syft: https://github.com/anchore/syft")
    if r["status"] == "OK":
        r["output"] += f"\nSBOM disimpan: {path}"
    return r


def run_grype(target, timeout=600, image=False):
    nama = "Container Image Vulnerability (grype)" if image else "Component Vulnerability (grype)"
    return run_external_tool(nama, ["grype", _sumber(target, image), "-o", "json", "-q"], timeout=timeout, parser=parse_grype,
                             raw=False, ok_codes=(0,), hint="Pasang grype: https://github.com/anchore/grype")
