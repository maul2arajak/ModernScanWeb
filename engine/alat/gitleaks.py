"""gitleaks: parser secret di source code dan penjalannya."""

import json
import os
import tempfile

from engine.http_client import mk

from .jalankan import run_external_tool


def parse_gitleaks_file(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f) or []
    # Nilai secret SENGAJA tidak ikut dilaporkan agar laporan tidak membocorkannya lagi.
    return [mk("HIGH", "", f"Potensi secret ({d.get('RuleID')}) di {d.get('File')}:{d.get('StartLine')}",
               "Hapus dari kode DAN riwayat git, rotasi secret, simpan di secret manager/CI secrets.") for d in data]


def run_gitleaks(path, timeout=180):
    tmp = tempfile.NamedTemporaryFile(prefix="gitleaks_", suffix=".json", delete=False)
    tmp.close()
    cmd = ["gitleaks", "detect", "--source", path, "--no-banner", "--exit-code", "0",
           "--report-format", "json", "--report-path", tmp.name]
    if not os.path.isdir(os.path.join(path, ".git")):
        cmd.append("--no-git")
    try:
        return run_external_tool("Secret Scan (gitleaks)", cmd, timeout=timeout,
                                 parser=lambda _out: parse_gitleaks_file(tmp.name), raw=False,
                                 hint="Pasang gitleaks: https://github.com/gitleaks/gitleaks")
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
