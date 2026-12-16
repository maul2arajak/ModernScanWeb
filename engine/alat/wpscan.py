"""wpscan: parser audit WordPress (versi, plugin, tema, enumerasi user)."""

import json

from engine.http_client import mk


def parse_wpscan(out):
    data = json.loads(out)
    findings = []

    def ver(obj):
        return ((obj or {}).get("version") or {}).get("number", "?")

    v = data.get("version") or {}
    for vuln in v.get("vulnerabilities") or []:
        findings.append(mk("HIGH", "", f"WordPress {v.get('number', '?')}: {vuln.get('title')}",
                           "Update WordPress ke versi terbaru."))
    if v.get("status") in ("insecure", "outdated"):
        findings.append(mk("HIGH" if v.get("status") == "insecure" else "MEDIUM", "",
                           f"Versi WordPress {v.get('number', '?')} berstatus {v.get('status')}",
                           "Update WordPress ke versi terbaru dan aktifkan auto-update."))
    groups = []
    groups += [("Plugin", s, p) for s, p in (data.get("plugins") or {}).items()]
    groups += [("Tema", s, p) for s, p in (data.get("themes") or {}).items()]
    if data.get("main_theme"):
        groups.append(("Tema", (data["main_theme"] or {}).get("slug", "main"), data["main_theme"]))
    for kind, slug, p in groups:
        for vuln in (p or {}).get("vulnerabilities") or []:
            fixed = vuln.get("fixed_in")
            findings.append(mk("HIGH", "", f"{kind} {slug} {ver(p)}: {vuln.get('title')}",
                               f"Update {kind.lower()} {slug} ke >= {fixed}" if fixed else
                               f"Update/hapus {kind.lower()} {slug}."))
        if (p or {}).get("outdated"):
            findings.append(mk("LOW", "", f"{kind} {slug} {ver(p)} sudah usang",
                               f"Update {kind.lower()} {slug} ke versi terbaru."))
    users = data.get("users") or {}
    if users:
        findings.append(mk("LOW", "", f"{len(users)} username WordPress dapat dienumerasi: {', '.join(list(users)[:5])}",
                           "Batasi REST API users dan author archives; gunakan 2FA dan pembatas login."))
    return findings
