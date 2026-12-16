"""trivy: parser kerentanan dependensi, secret, dan misconfig IaC."""

import json

from engine.http_client import mk

from .bantu import map_sev


def parse_trivy(out):
    data = json.loads(out)
    findings = []
    for res in data.get("Results", []) or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities", []) or []:
            fixed = v.get("FixedVersion")
            findings.append(mk(map_sev(v.get("Severity"), {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}),
                               "", f"{v.get('VulnerabilityID')} di {v.get('PkgName')} {v.get('InstalledVersion')} ({target})",
                               f"Upgrade ke {fixed}" if fixed else "Belum ada versi perbaikan; pantau advisory/ganti paket."))
        for s in res.get("Secrets", []) or []:
            findings.append(mk(map_sev(s.get("Severity"), {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM"}, "HIGH"),
                               "", f"Secret terdeteksi: {s.get('Title') or s.get('RuleID')} di {target}:{s.get('StartLine', '?')}",
                               "Hapus dari kode, rotasi secret, dan simpan di secret manager."))
        for m in res.get("Misconfigurations", []) or []:
            findings.append(mk(map_sev(m.get("Severity"), {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}),
                               "", f"Misconfig {m.get('ID')}: {m.get('Title')} ({target})",
                               m.get("Resolution") or "Lihat dokumentasi Trivy untuk ID terkait."))
    return findings
