"""Daftar tugas scan: modul bawaan (fase 1), tool eksternal (fase 2), dan audit offline (kode/Burp)."""

import os
import shutil
import tempfile

from engine.alat import (
    M_BURP_API,
    pilih_endpoint,
    run_arjun_module,
    run_dalfox_module,
    run_feroxbuster_module,
    run_grype,
    run_httpx_module,
    run_katana_module,
    run_naabu_module,
    run_osv_scanner,
    run_schemathesis,
    run_syft,
    run_trufflehog,
    import_burp_report,
    parse_dnsrecon,
    parse_nmap,
    parse_nmap_vuln,
    bangun_perintah_nuclei,
    parse_nuclei,
    parse_semgrep,
    parse_sslscan,
    parse_subfinder,
    parse_trivy,
    parse_wpscan,
    pick_wordlist,
    run_burp_scan,
    run_external_tool,
    run_gitleaks,
    run_nikto_module,
    run_nmap_dua_tahap,
    run_nmap_xml_module,
    run_sqlmap_terarah,
    run_testssl_module,
    run_wapiti_module,
    run_sslyze_module,
    run_zap_baseline,
)
from engine.checks import (
    check_cloaking_googlebot,
    check_compliance_indicators,
    check_cors_methods,
    check_crawler,
    check_dnssec_caa,
    check_email_dns,
    check_external_content,
    check_forms_mixed_ratelimit,
    check_google_dork_exposure,
    check_http_basics,
    check_error_handling,
    check_search_exposure,
    check_sensitive_paths,
    check_software_versions,
    check_ssl_tls,
    registrable_domain,
)
from engine.http_client import skipped
from engine.laporan import Color


INTRUSIVE_MSG = "Modul intrusif dilewati: tambahkan --authorized untuk mengonfirmasi Anda berwenang memindai target ini."


def build_builtin_tasks(args, host, base_url, scheme, port, custom_headers, awal=()):
    t = args.timeout
    tasks = [
        ("headers", lambda: check_http_basics(host, base_url, timeout=t, custom_headers=custom_headers)),
        ("ssl", lambda: check_ssl_tls(host, port, scheme, timeout=t)),
        ("cors", lambda: check_cors_methods(base_url, timeout=t, custom_headers=custom_headers)),
        ("paths", lambda: check_sensitive_paths(base_url, timeout=min(t, 8), custom_headers=custom_headers)),
        ("software", lambda: check_software_versions(host, base_url, timeout=t, custom_headers=custom_headers)),
        ("external", lambda: check_external_content(host, base_url, timeout=t, custom_headers=custom_headers)),
        ("forms", lambda: check_forms_mixed_ratelimit(base_url, timeout=t, custom_headers=custom_headers)),
        ("errors", lambda: check_error_handling(base_url, timeout=t, custom_headers=custom_headers)),
        ("compliance", lambda: check_compliance_indicators(base_url, scheme, timeout=t, custom_headers=custom_headers)),
        ("cloaking", lambda: check_cloaking_googlebot(base_url, timeout=t, custom_headers=custom_headers)),
        ("seo", lambda: check_search_exposure(base_url, timeout=t, custom_headers=custom_headers)),
        ("dork", lambda: check_google_dork_exposure(host, base_url, timeout=min(t, 8), custom_headers=custom_headers)),
    ]
    if not args.no_crawl:
        login = None
        if args.login_url and args.login_user and args.login_pass:
            if args.authorized:
                login = {"url": args.login_url, "username": args.login_user, "password": args.login_pass}
            else:
                print(f"{Color.YELLOW}[!] Login terautentikasi dilewati: tambahkan --authorized untuk mengonfirmasi akun & target milik Anda.{Color.RESET}")
        elif args.login_url:
            print(f"{Color.YELLOW}[!] --login-url butuh --login-user dan --login-pass (atau env MODERNSCAN_LOGIN_USER/PASS).{Color.RESET}")
        tasks.append(("crawler", lambda: check_crawler(host, base_url, timeout=min(t, 8), custom_headers=custom_headers,
                                                       max_pages=args.crawl_pages, max_depth=args.crawl_depth, login=login,
                                                       awal=awal, batas_detik=args.crawl_time)))
    if not args.no_dns:
        tasks.append(("dns", lambda: check_email_dns(host)))
        tasks.append(("dnssec", lambda: check_dnssec_caa(host)))
    return tasks


LUAS = ("web", "full", "teliti")


def build_discovery_tasks(args, host, base_url, custom_headers, crawled=None):
    """Fase 2a: tool penemuan (port, URL, parameter). Hasilnya dipakai tool uji di fase 2b."""
    tasks, tt, px = [], args.tool_timeout, args.proxy
    luas = args.mode in LUAS

    def gate(name, runner):
        return runner if args.authorized else (lambda: skipped(name, INTRUSIVE_MSG))

    if args.mode in ("fast", *LUAS) or args.httpx:
        tasks.append(("httpx", lambda: run_httpx_module(base_url, timeout=min(tt, 120), headers=custom_headers, proxy=px)))
    if luas or args.naabu:
        tasks.append(("naabu", gate("Fast Port Scan (naabu)", lambda: run_naabu_module(host, timeout=tt))))
    if luas or args.katana:
        tasks.append(("katana", gate("JavaScript-aware Crawl (katana)", lambda: run_katana_module(
            base_url, timeout=tt, headers=custom_headers, proxy=px))))
    if luas or args.arjun:
        tasks.append(("arjun", gate("Hidden Parameter Discovery (arjun)", lambda: run_arjun_module(
            pilih_endpoint(base_url, crawled or []), timeout=tt, headers=custom_headers))))
    return tasks


def build_external_tasks(args, host, base_url, scheme, port, custom_headers, techs, crawled=None, target_uji=None, ports=()):
    tasks, tt, px = [], args.tool_timeout, args.proxy
    teliti = args.mode == "teliti"
    target_uji = target_uji or {}
    domain = registrable_domain(host)

    def gate(name, runner):
        return runner if args.authorized else (lambda: skipped(name, INTRUSIVE_MSG))

    def need_domain(name, runner):
        return runner if domain else (lambda: skipped(name, "Target berupa IP/hostname lokal; modul domain dilewati."))

    web_like = args.mode in ("fast", "web", "full", "teliti")
    if web_like:
        tasks.append(("waf", lambda: run_external_tool("WAF Detection (wafw00f)", ["wafw00f", base_url], timeout=min(tt, 120))))
        tasks.append(("whatweb", lambda: run_external_tool(
            "Tech Stack (whatweb)", ["whatweb", "-a", "1", "--color=never", base_url], timeout=tt)))
        if teliti:
            # Semua port + versi lengkap + script default/vuln/TLS/metode HTTP, dibaca dari XML (lama tapi akurat).
            tasks.append(("nmap", gate("Nmap Full Ports + Scripts (XML)", lambda: run_nmap_dua_tahap(
                host, timeout=tt, scripts="default,vuln,ssl-enum-ciphers,http-methods"))))
        else:
            tasks.append(("nmap", lambda: run_nmap_xml_module(
                host, penuh=False, timeout=tt, name="Nmap Services (port dari naabu)" if ports else "Nmap Top 100 Ports & Services",
                scripts="ssl-enum-ciphers,ssl-cert,http-methods", ports=",".join(map(str, sorted({port, *ports[:200]}))) if ports else None)))
        if scheme == "https":
            sslt = host if port == 443 else f"{host}:{port}"
            tasks.append(("sslscan", lambda: run_external_tool(
                "SSL/TLS Deep Audit (sslscan)", ["sslscan", "--no-colour", sslt], timeout=tt, parser=parse_sslscan)))
            tasks.append(("sslyze", lambda: run_sslyze_module(host, port, timeout=tt)))
            if args.testssl or teliti:
                tasks.append(("testssl", lambda: run_testssl_module(host, port, timeout=max(tt, 300))))
    if args.mode in ("web", "full", "teliti"):
        tasks.append(("subfinder", need_domain("Subdomain Recon (subfinder)", lambda: run_external_tool(
            "Subdomain Recon (subfinder)", ["subfinder", "-d", domain, "-silent"], timeout=tt,
            parser=parse_subfinder, raw=False))))
        tasks.append(("nikto", gate("Web Server Scan (nikto)", lambda: run_nikto_module(
            base_url, timeout=tt if teliti else min(tt, 300), proxy=px, headers=custom_headers))))

        def _ffuf():
            wl = pick_wordlist(args.wordlist)
            if not wl:
                return skipped("Directory Fuzzing (ffuf)",
                               "Wordlist tidak ditemukan. Pasang paket 'dirb'/'seclists' atau berikan --wordlist.")
            cmd = ["ffuf", "-u", f"{base_url.rstrip('/')}/FUZZ", "-w", wl, "-mc", "200,204,301,302,307,401,403",
                   "-t", "20", "-s", "-ac"] + (["-x", px] if px else [])
            return run_external_tool("Directory Fuzzing (ffuf)", cmd, timeout=min(tt, 180))
        # feroxbuster: dipakai bila diminta, atau otomatis sebagai pengganti saat ffuf tidak terpasang.
        ferox_saja = not shutil.which("ffuf") and bool(shutil.which("feroxbuster"))
        if not ferox_saja:
            tasks.append(("ffuf", gate("Directory Fuzzing (ffuf)", _ffuf)))

        if "WordPress" in techs:
            def _wpscan():
                cmd = ["wpscan", "--url", base_url, "--enumerate", "vp,vt,u", "--no-banner",
                       "--disable-tls-checks", "--format", "json"]
                if args.wpscan_token:
                    cmd += ["--api-token", args.wpscan_token]
                if px:
                    cmd += ["--proxy", px]
                return run_external_tool("WordPress Audit (wpscan)", cmd, timeout=tt, parser=parse_wpscan, raw=False,
                                         hint="Pasang wpscan (gem install wpscan / apt install wpscan).")
            tasks.append(("wpscan", gate("WordPress Audit (wpscan)", _wpscan)))
    if args.feroxbuster or (args.mode in LUAS and not shutil.which("ffuf") and shutil.which("feroxbuster")):
        def _ferox():
            wl = pick_wordlist(args.wordlist)
            if not wl:
                return skipped("Recursive Directory Fuzzing (feroxbuster)",
                               "Wordlist tidak ditemukan. Pasang paket 'dirb'/'seclists' atau berikan --wordlist.")
            return run_feroxbuster_module(base_url, wl, timeout=tt, headers=custom_headers, proxy=px)
        tasks.append(("feroxbuster", gate("Recursive Directory Fuzzing (feroxbuster)", _ferox)))
    if args.dalfox or args.mode in LUAS:
        tasks.append(("dalfox", gate("XSS Deep Scan (dalfox)", lambda: run_dalfox_module(
            target_uji.get("url_berparameter", []), timeout=tt, headers=custom_headers, proxy=px))))
    if args.openapi:
        tasks.append(("schemathesis", gate("API Test from OpenAPI (schemathesis)", lambda: run_schemathesis(
            args.openapi, base_url, timeout=tt, headers=custom_headers, proxy=px, semua_method=args.api_all_methods,
            contoh=100 if teliti else 20))))
    if args.wapiti or teliti:
        tasks.append(("wapiti", gate("Web Vulnerability Scan (wapiti)", lambda: run_wapiti_module(
            base_url, timeout=tt, headers=custom_headers, proxy=px))))
    if args.nuclei or args.mode in ("web", "full", "teliti"):
        def _nuclei():
            name = "Template Vulnerability Scan (nuclei)"
            # Bila crawler menemukan banyak halaman, pindai semuanya (-l), bukan hanya halaman utama (-u).
            urls = list(dict.fromkeys([base_url] + list(crawled or [])))[:100]
            tmp = None
            try:
                if len(urls) > 1:
                    tmp = tempfile.NamedTemporaryFile("w", prefix="nuclei_urls_", suffix=".txt", delete=False)
                    tmp.write("\n".join(urls) + "\n")
                    tmp.close()
                    target_args = ["-l", tmp.name]
                else:
                    target_args = ["-u", base_url]
                return run_external_tool(
                    name, bangun_perintah_nuclei(target_args, teliti=teliti, techs=techs, proxy=px, headers=custom_headers),
                    timeout=tt, parser=parse_nuclei, raw=False,
                    hint="Pasang nuclei: https://github.com/projectdiscovery/nuclei")
            finally:
                if tmp:
                    try:
                        os.unlink(tmp.name)
                    except OSError:
                        pass
        tasks.append(("nuclei", gate("Template Vulnerability Scan (nuclei)", _nuclei)))
    if args.sqlmap or args.mode in ("sqlmap", "full", "teliti"):
        tasks.append(("sqlmap", gate("SQL Injection Audit (sqlmap)", lambda: run_sqlmap_terarah(
            base_url, target_uji.get("url_berparameter", []), target_uji.get("halaman_form", []),
            cookie=args.cookie, extra_headers=custom_headers, level=args.sqlmap_level, risk=args.sqlmap_risk, timeout=tt))))
    if args.mode == "full":
        tasks.append(("nmap-vuln", gate("Nmap Vulnerability Scripts", lambda: run_external_tool(
            "Nmap Vulnerability Scripts", ["nmap", "-sV", "--script", "vuln", "-T4", "--max-retries", "1", host], timeout=tt,
            parser=lambda o: parse_nmap(o) + parse_nmap_vuln(o)))))
        tasks.append(("dnsrecon", need_domain("DNS Recon (dnsrecon)", gate("DNS Recon (dnsrecon)", lambda: run_external_tool(
            "DNS Recon (dnsrecon)", ["dnsrecon", "-d", domain], timeout=tt, parser=parse_dnsrecon)))))
    if args.zap or args.mode == "full":
        tasks.append(("zap", gate("Baseline Scan (OWASP ZAP via Docker)", lambda: run_zap_baseline(base_url, timeout=max(tt, 300)))))
    if args.burp_api:
        tasks.append(("burp-api", gate(M_BURP_API, lambda: run_burp_scan(
            args.burp_api, args.burp_key, base_url, timeout=max(tt, 300)))))
    return tasks


def _gabung(nama, hasil):
    """Satukan beberapa hasil (folder + riwayat git) menjadi satu modul laporan."""
    status = next((s for s in ("ERROR", "SKIPPED", "OK") if any(r["status"] == s for r in hasil)), "OK")
    findings = [dict(f, module=nama) for r in hasil for f in r["findings"]]
    return {"name": nama, "status": status, "duration": round(sum(r["duration"] for r in hasil), 2),
            "output": "\n\n".join(f"{r['name']}: {r['output']}" for r in hasil), "findings": findings}


def build_offline_tasks(args):
    tasks = []
    if args.code:
        path = os.path.abspath(args.code)
        if not os.path.isdir(path):
            tasks.append(("code", lambda: skipped("Code Audit", f"Folder tidak ditemukan: {path}")))
        else:
            tt = args.tool_timeout
            tasks.append(("gitleaks", lambda: run_gitleaks(path, timeout=tt)))
            tasks.append(("trivy", lambda: run_external_tool(
                "Dependency/IaC/Secret Scan (trivy)",
                ["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,secret,misconfig", path],
                timeout=tt, parser=parse_trivy, raw=False, hint="Pasang trivy: https://trivy.dev")))
            tasks.append(("semgrep", lambda: run_external_tool(
                "SAST (semgrep)",
                ["semgrep", "scan", "--config", "auto", "--json", "--quiet", "--metrics", "off", path],
                timeout=max(tt, 600), parser=parse_semgrep, raw=False, hint="Pasang: pip install semgrep")))
            tasks.append(("trufflehog", lambda: _gabung("Secret Scan (trufflehog)", run_trufflehog(path, timeout=tt))))
            tasks.append(("osv-scanner", lambda: run_osv_scanner(path, timeout=tt)))
            tasks.append(("syft", lambda: run_syft(path, args.reports_dir, timeout=tt)))
            tasks.append(("grype", lambda: run_grype(path, timeout=max(tt, 600))))
    if args.image:
        tt = args.tool_timeout
        tasks.append(("syft-image", lambda: run_syft(args.image, args.reports_dir, timeout=max(tt, 600), image=True)))
        tasks.append(("grype-image", lambda: run_grype(args.image, timeout=max(tt, 900), image=True)))
    for i, path in enumerate(args.burp_import):
        tasks.append((f"burp-import-{i}", lambda p=path: import_burp_report(p)))
    return tasks
