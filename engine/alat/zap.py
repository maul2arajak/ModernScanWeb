"""OWASP ZAP (baseline via Docker): parser laporan JSON dan penjalannya."""

import json
import os
import shutil
import tempfile

from engine.http_client import mk

from .bantu import strip_html
from .jalankan import run_external_tool


def parse_zap_file(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    risk = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
    out = []
    for site in data.get("site") or []:
        for a in site.get("alerts") or []:
            insts = a.get("instances") or []
            uri = insts[0].get("uri", "") if insts else site.get("@name", "")
            more = f" (+{len(insts) - 1} lokasi lain)" if len(insts) > 1 else ""
            out.append(mk(risk.get(str(a.get("riskcode", "1")), "LOW"), "",
                          f"[ZAP] {a.get('name') or a.get('alert')} @ {uri}{more}",
                          strip_html(a.get("solution")) or "Lihat referensi alert ZAP terkait."))
    return out


def run_zap_baseline(target_url, timeout=600):
    name = "Baseline Scan (OWASP ZAP via Docker)"
    # Induk dibuat 0700 oleh mkdtemp: pengguna lain di mesin ini tidak bisa masuk.
    # Hanya subfolder kerja yang dibuka lebar agar user non-root di dalam container bisa menulis.
    parent = tempfile.mkdtemp(prefix="zap_")
    workdir = os.path.join(parent, "wrk")
    try:
        os.mkdir(workdir)
        # Alasan nosec B103: aman: induk 0700, lihat komentar di atas
        os.chmod(workdir, 0o777)  # nosec B103
        cmd = ["docker", "run", "--rm", "-v", f"{workdir}:/zap/wrk/:rw", "-t",
               "ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py", "-t", target_url, "-J", "zap.json", "-I"]
        return run_external_tool(name, cmd, timeout=timeout,
                                 parser=lambda _o: parse_zap_file(os.path.join(workdir, "zap.json")),
                                 raw=False, hint="Pasang Docker: https://docs.docker.com/engine/install/",
                                 fail_if=r"docker API|docker daemon|permission denied while trying to connect|Unable to find image|pull access denied")
    finally:
        shutil.rmtree(parent, ignore_errors=True)
