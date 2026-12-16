"""Alur utama scan: pilih target -> fase 1 (modul bawaan) -> fase 2 (tool eksternal) -> laporan.

Dipecah per tugas supaya mudah dijelaskan:
  cli_argumen.py   argumen CLI            daftar_tugas.py  modul/tool apa saja yang dijalankan
  eksekusi.py      jalan paralel + simpan sementara          laporan.py   JSON/MD/HTML + rekap durasi
Nama-nama lama (parse_args, execute, build_*_tasks, dst.) tetap bisa diimpor dari sini.
"""

import os
import re
import sys
import time
import urllib.parse

from engine.cli_argumen import parse_args  # noqa: F401  (diteruskan untuk kompatibilitas)
from engine.config import CONFIG, M_HTTP, SEVERITY_RANK, VERSION
from engine.daftar_tugas import (  # noqa: F401
    INTRUSIVE_MSG,
    build_builtin_tasks,
    build_discovery_tasks,
    build_external_tasks,
    build_offline_tasks,
)
from engine.eksekusi import PARTIAL_NAME, execute, partial_saver  # noqa: F401
from engine.checks.crawler.perayap import kumpulkan_target_uji
from engine.http_client import normalize_target
from engine.katalog import anotasi_temuan
from engine.laporan import (
    Color,
    check_ci_threshold,
    generate_reports,
    print_durations,
    print_kategori,
    print_summary,
    send_webhook,
)


def finalize(args, host, base_url, modules, t_start):
    findings, seen = [], set()
    for mod in modules:
        for f in mod.get("findings", []):
            key = (f["severity"], f["module"], f["detail"])
            if key not in seen:
                seen.add(key)
                findings.append(f)
    findings.sort(key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))
    anotasi_temuan(findings)
    total = round(time.time() - t_start, 2)
    reports = generate_reports(args.reports_dir, host, base_url, args.mode, total, modules, findings, args.format)
    try:
        os.remove(os.path.join(args.reports_dir, PARTIAL_NAME))
    except OSError:
        pass
    print_summary(findings)
    print_kategori(modules, findings)
    print_durations(modules, total)
    print(f"\n{Color.GREEN}{Color.BOLD}[+] Selesai dalam {total:.2f}s | Total temuan: {len(findings)}{Color.RESET}")
    for rp in reports:
        print(f"    -> {rp}")
    if args.webhook:
        send_webhook(args.webhook, base_url or "audit kode / impor laporan", findings, total)
    return findings


def gabung_penemuan(modules, crawled, target_uji):
    """Gabungkan URL (katana), parameter (arjun), dan port (naabu) ke masukan tool pengujian."""
    katana = [u for m in modules for u in m.get("crawled_urls", [])]
    semua = list(dict.fromkeys(list(crawled) + katana))
    berparameter = [u for m in modules for u in m.get("url_parameter_baru", [])]
    berparameter += target_uji.get("url_berparameter", []) + [u for u in katana if "?" in u]
    halaman = [{"url": u, "forms_count": 0, "is_login_or_auth": False} for u in berparameter]
    uji = {"url_berparameter": kumpulkan_target_uji(halaman)["url_berparameter"], "halaman_form": target_uji.get("halaman_form", [])}
    ports = sorted({p for m in modules for p in m.get("port_terbuka", [])})
    return semua, uji, ports


def alamat_awal(raw_target, base_url):
    """Bila pengguna mengetik halaman tertentu (mis. contoh.com/toko), halaman itu ikut diperiksa."""
    raw = raw_target.strip()
    u = urllib.parse.urlparse(raw if re.match(r"^https?://", raw, re.I) else "https://" + raw)
    if u.path in ("", "/") and not u.query:
        return ()
    return (base_url + (u.path or "/") + (f"?{u.query}" if u.query else ""),)


def scan_web_target(args, raw_target, custom_headers):
    host, base_url, scheme, port = normalize_target(raw_target)
    print(f"\n{Color.BOLD}Target:{Color.RESET} {host} ({base_url}) | Mode: {args.mode}"
          + (f" | Proxy: {args.proxy}" if args.proxy else ""))
    print("-" * 65)
    t_start = time.time()
    print(f"{Color.CYAN}[*]{Color.RESET} Fase 1: modul bawaan")
    save = partial_saver(args.reports_dir)
    modules = execute(build_builtin_tasks(args, host, base_url, scheme, port, custom_headers,
                                          alamat_awal(raw_target, base_url)), args.threads, save)
    techs = set()
    for m in modules:
        techs.update(m.get("techs", []))
    crawled = [u for m in modules for u in m.get("crawled_urls", [])]
    target_uji = {k: [u for m in modules for u in m.get("target_uji", {}).get(k, [])] for k in ("url_berparameter", "halaman_form")}
    if techs:
        print(f"{Color.MAGENTA}[i]{Color.RESET} Teknologi terdeteksi: {', '.join(sorted(techs))}")
    if crawled:
        print(f"{Color.MAGENTA}[i]{Color.RESET} Crawler menemukan {len(crawled)} halaman")
    if not args.builtin_only:
        found = []
        discovery = build_discovery_tasks(args, host, base_url, custom_headers, crawled)
        if discovery:
            print(f"{Color.CYAN}[*]{Color.RESET} Fase 2: tool penemuan")
            found = execute(discovery, args.threads, save)
            modules += found
        crawled, target_uji, ports = gabung_penemuan(found, crawled, target_uji)
        ext = build_external_tasks(args, host, base_url, scheme, port, custom_headers, techs, crawled, target_uji, ports)
        if ext:
            print(f"{Color.CYAN}[*]{Color.RESET} Fase 3: tool pengujian")
            modules += execute(ext, args.threads, save)
    findings = finalize(args, host, base_url, modules, t_start)
    reachable = not any(m["name"] == M_HTTP and m["status"] == "ERROR" for m in modules)
    return findings, reachable


def scan_offline(args):
    print(f"\n{Color.BOLD}Audit kode / impor laporan{Color.RESET}")
    print("-" * 65)
    t_start = time.time()
    modules = execute(build_offline_tasks(args), args.threads)
    return finalize(args, None, None, modules, t_start)


def collect_targets(args):
    targets = [args.target] if args.target else []
    if args.target_list:
        if not os.path.isfile(args.target_list):
            print(f"{Color.RED}[!] File target tidak ditemukan: {args.target_list}{Color.RESET}")
            sys.exit(2)
        with open(args.target_list, encoding="utf-8") as f:
            targets += [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    seen, uniq = set(), []
    for t in targets:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def main(argv=None):
    args = parse_args(argv)
    if args.no_color or not sys.stdout.isatty():
        Color.disable()
    CONFIG["proxy"] = args.proxy
    print(f"{Color.CYAN}{Color.BOLD}=== ModernScanWeb v{VERSION} | Audit keamanan untuk developer ==={Color.RESET}")
    print("Gunakan hanya pada sistem milik sendiri atau dengan izin tertulis.")

    custom_headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            custom_headers[k.strip()] = v.strip()
    if args.cookie and "cookie" not in {k.lower() for k in custom_headers}:
        custom_headers["Cookie"] = args.cookie

    all_findings, rows, unreachable, ran_any = [], [], False, False
    targets = collect_targets(args)
    try:
        for raw in targets:
            try:
                findings, reachable = scan_web_target(args, raw, custom_headers)
            except ValueError as exc:
                print(f"{Color.RED}[!] {exc}{Color.RESET}")
                unreachable = True
                continue
            ran_any = ran_any or reachable
            unreachable = unreachable or not reachable
            all_findings += findings
            rows.append((raw, findings, reachable))
        if args.code or args.burp_import or args.image:
            ran_any = True
            all_findings += scan_offline(args)
    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}[!] Dihentikan oleh pengguna.{Color.RESET}")
        sys.exit(130)

    if len(rows) > 1:
        print(f"\n{Color.BOLD}=== Ringkasan semua target ==={Color.RESET}")
        for raw, findings, reachable in rows:
            c = {s: sum(1 for f in findings if f["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
            flag = "" if reachable else "  [TIDAK TERJANGKAU]"
            print(f"  {raw:<40} C:{c['CRITICAL']} H:{c['HIGH']} M:{c['MEDIUM']} L:{c['LOW']}{flag}")

    check_ci_threshold(all_findings, args.fail_on)
    if unreachable and (args.fail_on or not ran_any):
        print(f"{Color.RED}[!] Target tidak valid/tidak terjangkau; scan tidak dianggap lolos (exit 2).{Color.RESET}")
        sys.exit(2)
