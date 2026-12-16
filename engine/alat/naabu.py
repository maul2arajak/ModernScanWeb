"""naabu: port scan cepat (TCP connect, tanpa root). Port terbuka diteruskan ke nmap untuk identifikasi layanan."""

from engine.http_client import mk

from .bantu_file import baris_json
from .jalankan import run_external_tool

NAMA = "Fast Port Scan (naabu)"


def port_naabu(out):
    return sorted({int(d["port"]) for d in baris_json(out) if d.get("port")})


def run_naabu_module(host, timeout=300):
    cmd = ["naabu", "-host", host, "-top-ports", "1000", "-s", "c", "-json", "-silent", "-rate", "500", "-disable-update-check"]
    ports = []

    def parser(out):
        ports.extend(port_naabu(out))
        return [mk("INFO", "", f"naabu: {len(ports)} port TCP terbuka: {', '.join(map(str, ports[:40]))}")] if ports else []

    r = run_external_tool(NAMA, cmd, timeout=timeout, parser=parser, raw=False, ok_codes=(0,))
    r["port_terbuka"] = ports
    return r
