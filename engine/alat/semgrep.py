"""semgrep: parser SAST (analisis statis source code)."""

import json

from engine.http_client import mk

from .bantu import map_sev


def parse_semgrep(out):
    data = json.loads(out)
    findings = []
    for r in data.get("results", []) or []:
        extra = r.get("extra", {})
        sev = map_sev(extra.get("severity"), {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"})
        findings.append(mk(sev, "", f"{r.get('check_id', '?').split('.')[-1]} di {r.get('path')}:{r.get('start', {}).get('line', '?')}"
                                    f" - {(extra.get('message') or '').strip()[:160]}",
                           "Perbaiki sesuai penjelasan aturan Semgrep terkait."))
    return findings
