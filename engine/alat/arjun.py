"""arjun: cari parameter tersembunyi di endpoint. Parameter yang ditemukan diteruskan ke dalfox dan sqlmap."""

import json
import os
import time
from urllib.parse import urlencode, urlparse

from engine.http_client import mk, result, skipped

from .bantu_file import baca, file_sementara
from .jalankan import run_external_tool

NAMA = "Hidden Parameter Discovery (arjun)"


def parse_arjun(teks):
    """Kembalikan {url: [parameter]}."""
    return {url: d.get("params") or [] for url, d in json.loads(teks).items()}


def pilih_endpoint(base_url, urls, batas=10):
    """Halaman utama + endpoint unik (per path) hasil crawl."""
    situs, hasil = urlparse(base_url).netloc, {}
    for u in [base_url, *urls]:
        p = urlparse(u)
        if p.netloc == situs:
            hasil.setdefault(p.path.rstrip("/"), u.split("?")[0].split("#")[0])
    return list(hasil.values())[:batas]


def run_arjun_module(endpoints, timeout=300, headers=None):
    t0 = time.time()
    jatah = max(30, timeout // max(1, len(endpoints)))
    findings, urls, keluaran, status = [], [], [], "OK"
    for url in endpoints:
        sisa = timeout - (time.time() - t0)
        if sisa < 1:
            keluaran.append(f"[dilewati: waktu habis] {url}")
            status = "ERROR"
            continue
        with file_sementara() as path:
            cmd = ["arjun", "-u", url, "-oJ", path, "-t", "5"]
            if headers:
                cmd += ["--headers", "\n".join(f"{k}: {v}" for k, v in headers.items())]
            temuan = {}

            def parser(_out, path=path, temuan=temuan):
                # arjun tidak membuat file bila tidak menemukan apa pun.
                if os.path.exists(path):
                    temuan.update(parse_arjun(baca(path)))
                return []

            r = run_external_tool(NAMA, cmd, timeout=min(jatah, max(1, int(sisa))), parser=parser, ok_codes=(0,))
        if r["status"] == "SKIPPED":
            return skipped(NAMA, r["output"])
        if r["status"] != "OK":
            status = "ERROR"
        for u, params in temuan.items():
            if params:
                findings.append(mk("INFO", NAMA, f"arjun: parameter tersembunyi di {u}: {', '.join(params[:10])}",
                                   "Pastikan parameter ini memang boleh publik dan inputnya divalidasi."))
                urls.append(u + "?" + urlencode({p: "1" for p in params[:5]}))
        keluaran.append(f"{url}: {r['status']}, {sum(len(p) for p in temuan.values())} parameter")
    res = result(NAMA, status, t0, "\n".join(keluaran), findings)
    res["url_parameter_baru"] = urls
    return res
