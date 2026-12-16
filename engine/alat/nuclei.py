"""Nuclei: parser output JSONL (satu temuan per baris)."""

import json

from engine.config import SEVERITY_RANK
from engine.http_client import mk


def parse_nuclei(out):
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        info = d.get("info", {})
        sev = str(info.get("severity", "info")).upper()
        sev = sev if sev in SEVERITY_RANK else "LOW"
        findings.append(mk(sev, "", f"[{d.get('template-id', '?')}] {info.get('name', '')} @ {d.get('matched-at', '')}",
                           (info.get("remediation") or "Lihat referensi template nuclei terkait.").strip()))
    return findings


# Teknologi terdeteksi -> tag template nuclei (dipakai bila tidak memakai -as).
TAG_TEKNOLOGI = {"WordPress": "wordpress", "Drupal": "drupal", "Joomla": "joomla", "nginx": "nginx", "Apache": "apache",
                 "PHP": "php", "Laravel": "laravel", "Django": "django", "Tomcat": "tomcat", "Spring": "springboot"}


def bangun_perintah_nuclei(target_args, teliti=False, techs=(), proxy=None, headers=None):
    """Susun perintah nuclei. Mode teliti: scan otomatis berdasarkan teknologi (-as), retry, severity info ikut,
    tes DoS/intrusif dikecualikan. Flag sesuai dokumentasi resmi nuclei (-as, -etags, -retries, -rl, -c)."""
    cmd = ["nuclei"] + list(target_args) + ["-jsonl", "-silent", "-etags", "dos,intrusive"]
    if teliti:
        cmd += ["-severity", "info,low,medium,high,critical", "-as", "-retries", "2", "-rl", "50", "-c", "15", "-timeout", "15"]
    else:
        tags = sorted({TAG_TEKNOLOGI[t] for t in techs if t in TAG_TEKNOLOGI})
        cmd += ["-severity", "low,medium,high,critical", "-rl", "50", "-timeout", "10"]
        if tags:
            cmd += ["-tags", ",".join(tags + ["exposure", "misconfig", "cve"])]
    if proxy:
        cmd += ["-proxy", proxy]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    return cmd
