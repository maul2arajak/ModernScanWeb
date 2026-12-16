"""schemathesis: uji API dari spesifikasi OpenAPI (URL atau file).

Default HANYA method GET supaya data tidak terubah/terhapus; --api-all-methods untuk menguji semuanya (pakai di staging).
"""

import os
import re
import xml.etree.ElementTree as ET

from engine.http_client import mk

from .bantu_file import baca, file_sementara
from .jalankan import run_external_tool

NAMA = "API Test from OpenAPI (schemathesis)"


def parse_junit(teks):
    findings = []
    for kasus in ET.fromstring(teks).iter("testcase"):
        for gagal in [*kasus.findall("failure"), *kasus.findall("error")]:
            pesan = gagal.get("message", "") + "\n" + (gagal.text or "")
            judul = list(dict.fromkeys(re.findall(r"^- (?:ST\d+ )?(.+)$", pesan, re.M)))
            sev = "MEDIUM" if re.search(r"server error|\[5\d\d\]", pesan, re.I) else "LOW"
            findings.append(mk(sev, "", f"schemathesis: {kasus.get('name')}: {', '.join(judul[:4]) or pesan.strip()[:160]}",
                               "Validasi input dan samakan respons API dengan spesifikasi OpenAPI."))
    return findings


def run_schemathesis(spec, base_url, timeout=600, headers=None, proxy=None, semua_method=False, contoh=20):
    with file_sementara(".xml") as path:
        cmd = ["schemathesis", "run", spec, "--checks", "all", "--max-examples", str(contoh), "--request-timeout", "10",
               "--report", "junit", "--report-junit-path", path, "--no-color"]
        if os.path.isfile(spec):
            cmd += ["--url", base_url]
        if not semua_method:
            cmd += ["--include-method", "GET"]
        for k, v in (headers or {}).items():
            cmd += ["-H", f"{k}: {v}"]
        if proxy:
            cmd += ["--proxy", proxy]
        # exit 0 = lulus, 1 = ada kegagalan; selain itu spesifikasi/koneksi bermasalah.
        return run_external_tool(NAMA, cmd, timeout=timeout, parser=lambda _o: parse_junit(baca(path)), ok_codes=(0, 1),
                                 hint="Pasang: pipx install schemathesis")
