"""feroxbuster: fuzzing direktori rekursif (alternatif ffuf)."""

from urllib.parse import urlparse

from engine.http_client import mk

from .bantu_file import baca, baris_json, file_sementara
from .jalankan import run_external_tool

NAMA = "Recursive Directory Fuzzing (feroxbuster)"


def parse_feroxbuster(teks):
    findings, seen = [], set()
    for d in baris_json(teks):
        if d.get("type") != "response" or d.get("status") not in (200, 204, 301, 302, 307, 401, 403) or d.get("url") in seen:
            continue
        seen.add(d["url"])
        if urlparse(d["url"]).path in ("", "/"):
            continue
        findings.append(mk("INFO", "", f"feroxbuster: {d['url']} (status {d['status']}, {d.get('content_length', 0)} byte)",
                           "Periksa apakah path ini memang boleh diakses publik."))
    return findings[:100]


def run_feroxbuster_module(base_url, wordlist, timeout=300, headers=None, proxy=None, kedalaman=2):
    with file_sementara(".jsonl") as path:
        cmd = ["feroxbuster", "-u", base_url, "-w", wordlist, "--json", "-o", path, "--silent", "--no-state", "-k",
               "-d", str(kedalaman), "-t", "20", "--rate-limit", "50", "--time-limit", f"{max(30, timeout - 20)}s",
               "--dont-scan", "logout|signout|delete"]
        for k, v in (headers or {}).items():
            cmd += ["-H", f"{k}: {v}"]
        if proxy:
            cmd += ["-p", proxy]
        return run_external_tool(NAMA, cmd, timeout=timeout, parser=lambda _o: parse_feroxbuster(baca(path)), raw=False,
                                 ok_codes=(0,), hint="Pasang: apt install feroxbuster")
