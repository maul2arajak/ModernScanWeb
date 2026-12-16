"""subfinder: parser daftar subdomain."""

import re

from engine.http_client import mk


def parse_subfinder(out):
    subs = sorted({ln.strip().lower() for ln in out.splitlines()
                   if re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}", ln.strip().lower())})
    if not subs:
        return []
    shown = ", ".join(subs[:15]) + (" ..." if len(subs) > 15 else "")
    return [mk("INFO", "", f"{len(subs)} subdomain ditemukan: {shown}",
               "Tinjau semua subdomain; hapus DNS record layanan yang sudah tidak dipakai (cegah subdomain takeover).")]
