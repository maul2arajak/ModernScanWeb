"""Ekspor temuan ke format SARIF 2.1.0 (dipakai GitHub Code Scanning, VS Code, dan banyak alat CI)."""

from engine.config import VERSION
from engine.cwe import NAMA, tambah_cwe

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "warning", "INFO": "note"}
# Skala 0-10 untuk properti security-severity (dipakai GitHub untuk menyortir).
_SKOR = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "0.5"}


def _rule_id(f):
    if f.get("test_id"):
        return f["test_id"]
    modul = "".join(c if c.isalnum() else "-" for c in (f.get("module") or "lain").lower())
    return "msw-" + "-".join(p for p in modul.split("-") if p)[:40]


def ke_sarif(target, findings):
    """Bangun dokumen SARIF (dict) dari daftar temuan (dict dengan severity, module, detail, fix/recommendation)."""
    findings = tambah_cwe([dict(f) for f in findings])
    rules, hasil = {}, []
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        rid = _rule_id(f)
        if rid not in rules:
            tags = ["security"]
            if f.get("cwe"):
                tags.append("external/cwe/" + f["cwe"].lower())
            rule = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": (f.get("module") or rid)[:120]},
                "properties": {"tags": tags, "security-severity": _SKOR.get(sev, "0.5")},
            }
            if f.get("cwe"):
                rule["fullDescription"] = {"text": f"{f['cwe']}: {NAMA.get(f['cwe'], '')}".strip(": ")}
            rules[rid] = rule
        saran = f.get("fix") or f.get("recommendation") or ""
        teks = f["detail"] + (f" Saran: {saran}" if saran else "")
        hasil.append({
            "ruleId": rid,
            "level": _LEVEL.get(sev, "note"),
            "message": {"text": teks},
            "locations": [{"logicalLocations": [{"name": target, "kind": "url"}]}],
            "properties": {"severity": sev, "module": f.get("module", ""), "category": f.get("category", "")},
        })
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ModernScanWeb", "version": VERSION,
                "informationUri": "https://github.com/maul2arajak/ModernScanWeb",
                "rules": list(rules.values()),
            }},
            "results": hasil,
        }],
    }
