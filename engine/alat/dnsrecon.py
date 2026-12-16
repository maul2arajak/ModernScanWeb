"""dnsrecon: parser zone transfer (AXFR)."""

import re

from engine.http_client import mk


def parse_dnsrecon(out):
    if re.search(r"zone transfer was successful", out, re.I):
        return [mk("HIGH", "", "dnsrecon: zone transfer (AXFR) berhasil",
                   "Batasi AXFR hanya ke secondary nameserver tepercaya (allow-transfer).")]
    return []
