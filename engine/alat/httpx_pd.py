"""httpx (ProjectDiscovery): cek host hidup, judul, server, dan teknologi.

Nama binary bentrok dengan CLI pustaka Python `httpx`; di Kali namanya `httpx-toolkit`.
"""

import os
import shutil
import subprocess

from engine.http_client import mk, skipped

from .bantu_file import baris_json
from .jalankan import run_external_tool

NAMA = "Host & Tech Probe (httpx)"


def cari_httpx():
    folder = os.environ.get("PATH", "").split(os.pathsep) + [os.path.expanduser("~/go/bin")]
    for nama, lokasi in [(n, f) for n in ("httpx-toolkit", "httpx") for f in folder if f]:
        path = shutil.which(nama, path=lokasi)
        if not path:
            continue
        try:
            p = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if "current version" in (p.stdout + p.stderr).lower():
            return path
    return None


def parse_httpx(out):
    findings = []
    for d in baris_json(out):
        if d.get("failed"):
            continue
        info = [f"status {d.get('status_code')}"]
        if d.get("title"):
            info.append(f"judul '{str(d['title'])[:80]}'")
        if d.get("webserver"):
            info.append(f"server {d['webserver']}")
        if d.get("tech"):
            info.append("teknologi " + ", ".join(d["tech"][:10]))
        findings.append(mk("INFO", "", f"httpx: {d.get('url')} hidup ({'; '.join(info)})"))
    return findings


def run_httpx_module(base_url, timeout=120, headers=None, proxy=None):
    binari = cari_httpx()
    if not binari:
        return skipped(NAMA, "httpx ProjectDiscovery belum terinstal (paket Kali: httpx-toolkit). Jalankan ./install_tools.sh.")
    cmd = [binari, "-u", base_url, "-json", "-silent", "-title", "-tech-detect", "-status-code", "-web-server", "-disable-update-check"]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    if proxy:
        cmd += ["-http-proxy", proxy]
    return run_external_tool(NAMA, cmd, timeout=timeout, parser=parse_httpx, raw=False, ok_codes=(0,))
