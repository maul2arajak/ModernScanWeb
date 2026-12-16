"""Pembuat laporan JSON, Markdown, HTML, dan ringkasan di terminal."""

import datetime
import html
import json
import os
import re
import sys
import urllib.request

from engine.config import M_HTTP, SEVERITY_RANK, VERSION
from engine.katalog import INFORMASI, KRITIS, LULUS, PERINGATAN, DILEWATI, rangkum_kategori
from engine.skor import grade_from_score, score_from_findings
from engine.sarif import ke_sarif
from engine.panduan_solusi import render_guide_html, render_guide_md

class Color:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

    @classmethod
    def disable(cls):
        for attr in ("CYAN", "GREEN", "YELLOW", "RED", "MAGENTA", "BOLD", "DIM", "RESET"):
            setattr(cls, attr, "")

STATUS_LABEL = {KRITIS: "Kritis", PERINGATAN: "Peringatan", INFORMASI: "Informasi", LULUS: "Lulus", DILEWATI: "Dilewati"}


def _skor_total(findings):
    skor = score_from_findings(findings)
    return skor, grade_from_score(skor)


def _md_kategori(cats):
    md = ["", "## Hasil per Kategori", "", "| Kategori | Nilai | Skor | Kritis | Peringatan | Info | Lulus | Dilewati |",
          "|---|---|---|---|---|---|---|---|"]
    for c in cats:
        j = c["jumlah"]
        md.append(f"| {c['nama']} | {c['nilai'] or '-'} | {'-' if c['skor'] is None else c['skor']} | {j[KRITIS]} | "
                  f"{j[PERINGATAN]} | {j[INFORMASI]} | {j[LULUS]} | {j[DILEWATI]} |")
    for c in cats:
        md += ["", f"### {c['nama']}", f"_{c['deskripsi']}_", ""]
        for t in c["tes"]:
            md.append(f"- **[{STATUS_LABEL[t['status']]}]** {t['judul']}: {t['bukti']}"
                      + (f"\n  - Saran: {t['saran']}" if t["saran"] else ""))
        for f in c["temuan_lain"]:
            md.append(f"- **[{f['severity']}]** {f['detail']}{_yakin(f)}" + (f"\n  - Saran: {f['fix']}" if f.get("fix") else ""))
    return md


def _html_kategori(cats, skor, nilai):
    out = [f"<section class='ringkas'><div class='grade g-{html.escape(nilai[0].lower())}'>{html.escape(nilai)}</div>"
           f"<div><div class='skor'>{skor}<small>/100</small></div><div class='muted'>Skor keamanan keseluruhan</div></div></section>",
           "<h2>Hasil per Kategori</h2>"]
    for c in cats:
        j = c["jumlah"]
        buka = " open" if j[KRITIS] or j[PERINGATAN] else ""
        chips = "".join(f"<span class='chip {s}'>{j[s]} {STATUS_LABEL[s].lower()}</span>"
                        for s in (KRITIS, PERINGATAN, INFORMASI, LULUS, DILEWATI) if j[s])
        nl = c["nilai"] or "-"
        rows = ""
        for t in c["tes"]:
            saran = f"<div class='saran'>Saran: {html.escape(t['saran'])}</div>" if t["saran"] else ""
            rows += (f"<li class='tes'><span class='chip {t['status']}'>{STATUS_LABEL[t['status']]}</span>"
                     f"<div><b>{html.escape(t['judul'])}</b><div class='muted'>{html.escape(t['bukti'])}</div>{saran}</div></li>")
        for f in c["temuan_lain"]:
            saran = f"<div class='saran'>Saran: {html.escape(f['fix'])}</div>" if f.get("fix") else ""
            rows += (f"<li class='tes'><span class='chip {f['status']}'>{html.escape(f['severity'])}</span>"
                     f"<div><b>{html.escape(f['detail'])}</b>{_yakin(f, True)}{saran}</div></li>")
        out.append(f"<details class='kat'{buka}><summary><span class='kat-nama'>{html.escape(c['nama'])}</span>"
                   f"<span class='kat-chips'>{chips}</span><span class='kat-nilai g-{html.escape(nl[0].lower())}'>{html.escape(nl)}</span></summary>"
                   f"<div class='muted pad'>{html.escape(c['deskripsi'])}</div><ul class='tes-list'>{rows}</ul></details>")
    return "\n".join(out)


def send_webhook(webhook_url, target, findings, duration):
    if not webhook_url.lower().startswith("https://"):
        print("[!] Webhook diabaikan: URL harus diawali https://")
        return
    counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for item in findings:
        sev = item.get("severity", "LOW").upper()
        if sev in counts:
            counts[sev] += 1
    text = (
        f"**ModernScanWeb v{VERSION} Security Report**\n"
        f"**Target:** `{target}`\n"
        f"**Durasi:** {duration:.2f}s | **Total Temuan:** {len(findings)}\n"
        f"- CRITICAL: {counts['CRITICAL']}\n- HIGH: {counts['HIGH']}\n"
        f"- MEDIUM: {counts['MEDIUM']}\n- LOW: {counts['LOW']}\n- INFO: {counts['INFO']}"
    )
    payload = json.dumps({"content": text, "text": text}).encode("utf-8")
    req = urllib.request.Request(webhook_url, data=payload,
                                 headers={"Content-Type": "application/json", "User-Agent": f"ModernScanWeb-v{VERSION}"})
    try:
        # Alasan nosec B310: skema https divalidasi di awal send_webhook
        with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
            print(f"[+] Webhook terkirim (HTTP {resp.status}).")
    except Exception as exc:
        print(f"[!] Gagal mengirim webhook: {exc}")


def check_ci_threshold(findings, fail_on):
    if not fail_on:
        return
    min_rank = SEVERITY_RANK[fail_on]
    triggered = [f for f in findings if SEVERITY_RANK.get(f.get("severity", "").upper(), 0) >= min_rank]
    if triggered:
        print(f"[!] CI/CD Gate Failed: Ditemukan {len(triggered)} temuan >= {fail_on}.")
        sys.exit(1)


_LABEL_YAKIN = {"terverifikasi": "terverifikasi", "dari-tool": "dari tool", "perlu-verifikasi": "perlu verifikasi manual"}


def _yakin(f, html_mode=False):
    """Label tingkat keyakinan temuan (kosong bila modul tidak memberinya)."""
    label = _LABEL_YAKIN.get(f.get("confidence", ""))
    if not label:
        return ""
    return f" <span class='muted'>[{html.escape(label)}]</span>" if html_mode else f" _[{label}]_"


def _urut_durasi(modules):
    return sorted((m for m in modules if m.get("status") != "SKIPPED"), key=lambda m: -m.get("duration", 0))


def print_durations(modules, total):
    """Rekap durasi tiap modul/tool (waktu nyata per modul; modul berjalan paralel sehingga jumlahnya bisa > total)."""
    rows = _urut_durasi(modules)
    if not rows:
        return
    print(f"\n{Color.BOLD}=== Rekap durasi per tool/modul ==={Color.RESET}")
    for m in rows:
        col = Color.GREEN if m["status"] == "OK" else Color.RED
        print(f"  {m.get('duration', 0):>8.2f}s  {col}{m['status']:<7}{Color.RESET} {m['name']}")
    skip = sum(1 for m in modules if m.get("status") == "SKIPPED")
    jumlah = sum(m.get("duration", 0) for m in rows)
    print(f"  {Color.DIM}Total waktu nyata: {total:.2f}s | jumlah durasi modul: {jumlah:.2f}s (paralel) | dilewati: {skip}{Color.RESET}")


def generate_reports(reports_dir, host, base_url, mode, duration, modules, findings, fmt):
    os.makedirs(reports_dir, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", host or "code")
    base_name = f"report_{safe_host}_{ts}"
    n = 1
    while any(os.path.exists(os.path.join(reports_dir, base_name + ext)) for ext in (".md", ".html", ".json", ".sarif")):
        n += 1
        base_name = f"report_{safe_host}_{ts}_{n}"
    ok_count = sum(1 for m in modules if m["status"] == "OK")
    skip_count = sum(1 for m in modules if m["status"] == "SKIPPED")
    err_count = sum(1 for m in modules if m["status"] == "ERROR")
    unreachable = any(m["name"] == M_HTTP and m["status"] == "ERROR" for m in modules)
    empty_note = ("Target tidak terjangkau: pemeriksaan tidak berjalan, hasil ini BUKAN tanda aman."
                  if unreachable else "Tidak ada temuan.")
    md_path = os.path.join(reports_dir, f"{base_name}.md")
    html_path = os.path.join(reports_dir, f"{base_name}.html")
    json_path = os.path.join(reports_dir, f"{base_name}.json")
    sarif_path = os.path.join(reports_dir, f"{base_name}.sarif")
    created = []
    target_label = f"{host} ({base_url})" if host else "(audit kode / impor laporan Burp)"

    cats = rangkum_kategori(modules, findings)
    skor, nilai = _skor_total(findings)

    if fmt in ("all", "json"):
        payload = {
            "tool": f"ModernScanWeb v{VERSION}",
            "target": {"host": host, "url": base_url},
            "mode": mode,
            "generated_at": datetime.datetime.now().isoformat(),
            "duration_seconds": duration,
            "summary": {"total_modules": len(modules), "ok": ok_count, "skipped": skip_count,
                        "errors": err_count, "total_findings": len(findings),
                        "score": skor, "grade": nilai},
            "categories": cats,
            "findings": findings,
            "modules": modules,
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        created.append(json_path)

    if fmt in ("all", "sarif"):
        with open(sarif_path, "w", encoding="utf-8") as f:
            json.dump(ke_sarif(base_url or host or "-", findings), f, indent=2, ensure_ascii=False)
        created.append(sarif_path)

    if fmt in ("all", "md"):
        md = [
            f"# ModernScanWeb v{VERSION} Security Report",
            f"- **Target:** {target_label}",
            f"- **Mode:** `{mode}` | **Durasi:** `{duration:.2f}s`",
            f"- **Ringkasan Modul:** Total `{len(modules)}` | OK `{ok_count}` | Skipped `{skip_count}` | Error `{err_count}`",
            f"- **Total Temuan:** `{len(findings)}`",
            f"- **Skor:** `{skor}/100` (nilai `{nilai}`)",
        ]
        md += _md_kategori(cats)
        md += ["", "## Temuan"]
        if findings:
            for it in findings:
                fix = f"\n  - Saran: {it['fix']}" if it.get("fix") else ""
                md.append(f"- **[{it['severity']}]** `{it['module']}`: {it['detail']}{_yakin(it)}{fix}")
        else:
            md.append(f"- {empty_note}")
        md += render_guide_md(findings)
        md += ["", "## Durasi per Modul", "", "| Modul | Status | Durasi (detik) |", "|---|---|---|"]
        md += [f"| {m['name']} | {m['status']} | {m.get('duration', 0)} |" for m in _urut_durasi(modules)]
        md += ["", "## Detail Modul"]
        for mod in modules:
            md += [f"### {mod['name']} (`{mod['status']}`, `{mod['duration']}s`)", "```text", mod["output"], "```", ""]
        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(md))
        created.append(md_path)

    if fmt in ("all", "html"):
        rows = ""
        for it in findings:
            sev = html.escape(it["severity"])
            rows += (f"<tr><td><span class='badge {sev.lower()}'>{sev}</span></td><td>{html.escape(it['module'])}</td>"
                     f"<td>{html.escape(it['detail'])}{_yakin(it, True)}</td><td>{html.escape(it.get('fix', ''))}</td></tr>")
        if not rows:
            rows = f"<tr><td colspan='4'>{empty_note}</td></tr>"
        cards = ""
        for mod in modules:
            st = mod["status"]
            cls = "ok" if st == "OK" else ("skip" if st == "SKIPPED" else "err")
            cards += f"""
            <div class="card">
              <div class="card-head"><span>{html.escape(mod['name'])}</span>
              <span>{mod['duration']}s <span class="pill {cls}">{html.escape(st)}</span></span></div>
              <pre>{html.escape(mod['output'])}</pre>
            </div>"""
        guide_html = render_guide_html(findings)
        kategori_html = _html_kategori(cats, skor, nilai)
        doc = f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="UTF-8">
<title>ModernScanWeb v{VERSION} - {html.escape(host or 'code')}</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 24px; }}
  h1 {{ color: #38bdf8; margin-bottom: 6px; }}
  .meta {{ color: #94a3b8; margin-bottom: 20px; font-size: 14px; }}
  .stats {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }}
  .stat-box {{ background: #111c33; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; }}
  .stat-num {{ font-size: 24px; font-weight: bold; color: #38bdf8; }}
  table {{ width: 100%; border-collapse: collapse; background: #111c33; margin-bottom: 24px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1e293b; text-align: left; font-size: 13px; vertical-align: top; }}
  th {{ background: #16233d; color: #cbd5e1; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-weight: bold; font-size: 11px; }}
  .badge.info {{ background: #475569; color: #fff; }}
  .badge.low {{ background: #3b82f6; color: #fff; }}
  .badge.medium {{ background: #f59e0b; color: #0b1220; }}
  .badge.high {{ background: #ef4444; color: #fff; }}
  .badge.critical {{ background: #7f1d1d; color: #fff; }}
  .card {{ background: #111c33; border: 1px solid #1e293b; border-radius: 8px; margin-bottom: 14px; overflow: hidden; }}
  details.card summary {{ cursor: pointer; }}
  h4 {{ margin: 12px 0 4px; color: #93c5fd; }}
  .card-head {{ display: flex; justify-content: space-between; padding: 12px 16px; background: #16233d; font-weight: bold; }}
  .pill {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; margin-left: 6px; }}
  .pill.ok {{ background: #16a34a; color: #fff; }}
  .pill.skip {{ background: #ca8a04; color: #0b1220; }}
  .pill.err {{ background: #dc2626; color: #fff; }}
  .muted {{ color: #94a3b8; font-size: 12px; margin-top: 2px; }}
  .pad {{ padding: 0 16px 8px; }}
  .ringkas {{ display: flex; align-items: center; gap: 20px; margin-bottom: 18px; }}
  .grade {{ width: 84px; height: 84px; border-radius: 12px; display: grid; place-items: center; font-size: 36px; font-weight: 800; color: #0b1220; }}
  .skor {{ font-size: 34px; font-weight: 700; }} .skor small {{ font-size: 14px; color: #94a3b8; margin-left: 2px; }}
  .g-a {{ background: #22c55e; }} .g-b {{ background: #84cc16; }} .g-c {{ background: #f59e0b; }} .g-d {{ background: #f97316; }} .g-f {{ background: #ef4444; color: #fff; }} .g--{{ background: #475569; color: #fff; }}
  details.kat {{ background: #111c33; border: 1px solid #1e293b; border-radius: 8px; margin-bottom: 10px; }}
  details.kat summary {{ display: flex; align-items: center; gap: 12px; padding: 12px 16px; cursor: pointer; }}
  .kat-nama {{ font-weight: 700; flex: 1; }} .kat-chips {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .kat-nilai {{ min-width: 38px; text-align: center; padding: 4px 8px; border-radius: 6px; font-weight: 800; color: #0b1220; }}
  .tes-list {{ list-style: none; margin: 0; padding: 0 16px 12px; }}
  .tes {{ display: flex; gap: 12px; padding: 9px 0; border-top: 1px solid #1e293b; font-size: 13px; }}
  .chip {{ display: inline-block; align-self: flex-start; min-width: 74px; text-align: center; white-space: nowrap; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .chip.kritis {{ background: #7f1d1d; color: #fff; }} .chip.peringatan {{ background: #f59e0b; color: #0b1220; }}
  .chip.informasi {{ background: #334155; color: #e2e8f0; }} .chip.lulus {{ background: #166534; color: #fff; }}
  .chip.dilewati {{ background: #1e293b; color: #94a3b8; }}
  .saran {{ color: #93c5fd; margin-top: 4px; }}
  pre {{ margin: 0; padding: 14px 16px; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1; }}
</style></head>
<body>
  <h1>ModernScanWeb v{VERSION} Security Dashboard</h1>
  <div class="meta">Target: {html.escape(target_label)} | Mode: {html.escape(mode)} | Waktu: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
  <div class="stats">
    <div class="stat-box"><div class="stat-num">{len(modules)}</div><div>Total Modul</div></div>
    <div class="stat-box"><div class="stat-num">{ok_count}</div><div>Berhasil (OK)</div></div>
    <div class="stat-box"><div class="stat-num">{skip_count}</div><div>Dilewati</div></div>
    <div class="stat-box"><div class="stat-num">{len(findings)}</div><div>Total Temuan</div></div>
    <div class="stat-box"><div class="stat-num">{duration:.1f}s</div><div>Total Durasi</div></div>
  </div>
  {kategori_html}
  <h2>Semua Temuan</h2>
  <table><thead><tr><th>Severity</th><th>Modul</th><th>Detail</th><th>Saran Perbaikan</th></tr></thead>
  <tbody>{rows}</tbody></table>
  {guide_html}
  <h2>Hasil Modul</h2>
  {cards}
</body></html>
"""
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(doc)
        created.append(html_path)
    return created

def print_summary(findings):
    total = len(findings)
    shown = [f for f in findings if f["severity"] != "INFO"]
    if not shown:
        print(f"{Color.GREEN}[+] Tidak ada temuan LOW ke atas.{Color.RESET}")
        return
    print(f"\n{Color.YELLOW}{Color.BOLD}=== Ringkasan Temuan ({len(shown)} dari {total}; INFO ada di laporan) ==={Color.RESET}")
    for f in shown[:40]:
        col = Color.RED if f["severity"] in ("CRITICAL", "HIGH") else Color.YELLOW if f["severity"] == "MEDIUM" else Color.CYAN
        print(f"  {col}[{f['severity']:<8}]{Color.RESET} {f['detail']}{(' [' + _LABEL_YAKIN[f['confidence']] + ']') if f.get('confidence') in _LABEL_YAKIN else ''}")
    if len(shown) > 40:
        print(f"  ... dan {len(shown) - 40} lainnya (lihat laporan)")


def print_kategori(modules, findings):
    """Papan skor per kategori di terminal. Kategori yang seluruh tesnya dilewati tampil '-'."""
    cats = rangkum_kategori(modules, findings)
    skor, nilai = _skor_total(findings)
    print(f"\n{Color.BOLD}=== Skor per Kategori (total {skor}/100, nilai {nilai}) ==={Color.RESET}")
    for c in cats:
        j = c["jumlah"]
        col = Color.DIM if c["skor"] is None else Color.GREEN if c["skor"] >= 90 else Color.YELLOW if c["skor"] >= 65 else Color.RED
        print(f"  {col}{(c['nilai'] or '-'):<2}{Color.RESET} {c['nama']:<36} "
              f"kritis {j[KRITIS]} | peringatan {j[PERINGATAN]} | info {j[INFORMASI]} | lulus {j[LULUS]} | dilewati {j[DILEWATI]}")
