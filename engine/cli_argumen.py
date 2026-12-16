"""Argumen baris perintah (CLI) ModernScanWeb."""

import argparse
import os
import re

from engine.config import VERSION


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="modernscan",
        description=f"ModernScanWeb v{VERSION} - Web Security Audit, Burp/ZAP Integration, Code Audit & DevSecOps Runner")
    p.add_argument("target", nargs="?", default=None, help="Domain atau URL target (opsional bila memakai -l / --code / --burp-import)")
    p.add_argument("-l", "--list", dest="target_list", metavar="FILE", help="File berisi daftar target (1 per baris, # = komentar)")
    p.add_argument("--version", action="version", version=f"ModernScanWeb {VERSION}")
    p.add_argument("-m", "--mode", choices=["fast", "web", "sqlmap", "full", "teliti"], default="fast",
                   help="fast: wafw00f,whatweb,nmap,sslscan,sslyze | web: +subfinder,nuclei,nikto,ffuf,wpscan | "
                        "sqlmap | full: semuanya + nmap-vuln,dnsrecon,ZAP | "
                        "teliti: LAMA tapi akurat (nmap semua port + script, nikto terverifikasi, wapiti, testssl, nuclei -as, sqlmap level 3)")
    p.add_argument("--builtin-only", action="store_true", help="Lewati semua tool eksternal untuk target web")
    p.add_argument("--authorized", action="store_true",
                   help="Konfirmasi Anda berwenang memindai target. WAJIB untuk modul intrusif "
                        "(sqlmap, ffuf, nikto, nuclei, wpscan, nmap-vuln, dnsrecon, ZAP, Burp scan)")
    p.add_argument("--sqlmap", action="store_true", help="Aktifkan sqlmap (butuh --authorized)")
    p.add_argument("--nuclei", action="store_true", help="Aktifkan nuclei (butuh --authorized)")
    p.add_argument("--zap", action="store_true", help="Aktifkan OWASP ZAP baseline via Docker (butuh --authorized)")
    p.add_argument("--wapiti", action="store_true", help="Aktifkan wapiti: scan injeksi XSS/SQLi/XXE/SSRF (butuh --authorized)")
    p.add_argument("--testssl", action="store_true", help="Aktifkan testssl.sh: audit TLS paling teliti")
    for nama, ket in (("httpx", "cek host/teknologi/judul"), ("katana", "crawler + endpoint JavaScript"),
                      ("naabu", "port scan cepat sebelum nmap"), ("arjun", "parameter tersembunyi"), ("dalfox", "uji XSS mendalam"),
                      ("feroxbuster", "fuzzing direktori rekursif")):
        p.add_argument(f"--{nama}", action="store_true", help=f"Aktifkan {nama}: {ket} (selain httpx butuh --authorized)")
    p.add_argument("--openapi", metavar="URL|FILE", default=None, help="Uji API dari spesifikasi OpenAPI dengan schemathesis (butuh --authorized)")
    p.add_argument("--api-all-methods", action="store_true",
                   help="schemathesis menguji semua method termasuk POST/PUT/DELETE (BISA MENGUBAH DATA; pakai di staging)")
    p.add_argument("--image", metavar="NAMA:TAG", default=None, help="Audit image container: syft (SBOM) + grype")
    p.add_argument("--sqlmap-level", type=int, default=None, choices=[1, 2, 3, 4, 5],
                   help="Level sqlmap (default 2; mode teliti 3)")
    p.add_argument("--sqlmap-risk", type=int, default=1, choices=[1, 2, 3])
    p.add_argument("--wordlist", default=None, help="Wordlist kustom untuk ffuf")
    p.add_argument("--wpscan-token", default=os.environ.get("WPSCAN_API_TOKEN"),
                   help="API token wpscan (atau env WPSCAN_API_TOKEN) agar data kerentanan plugin/tema terisi")
    p.add_argument("--proxy", default=None,
                   help="HTTP proxy, mis. Burp Suite: http://127.0.0.1:8080 (modul bawaan + nuclei/ffuf/nikto/wpscan/sqlmap)")
    p.add_argument("--burp-api", metavar="URL", default=None,
                   help="Burp Suite Professional REST API, mis. http://127.0.0.1:1337 (butuh --authorized)")
    p.add_argument("--burp-key", default=os.environ.get("BURP_API_KEY"), help="API key Burp REST API (atau env BURP_API_KEY)")
    p.add_argument("--burp-import", action="append", default=[], metavar="XML",
                   help="Impor hasil Burp (Report issues -> XML) ke laporan; boleh diulang")
    p.add_argument("--code", metavar="PATH", default=None,
                   help="Audit source code lokal: gitleaks/trufflehog (secret), trivy/osv-scanner/grype (dependensi), syft (SBOM), semgrep (SAST)")
    p.add_argument("--no-crawl", action="store_true", help="Lewati crawler halaman (deteksi login/auth & daftar URL untuk nuclei)")
    p.add_argument("--crawl-pages", type=int, default=300, help="Maks halaman yang di-crawl (default 300)")
    p.add_argument("--crawl-time", type=int, default=240, help="Batas waktu crawl (detik, default 240)")
    p.add_argument("--crawl-depth", type=int, default=5, help="Kedalaman crawl dari halaman utama (default 5)")
    p.add_argument("--login-url", default=None, metavar="PATH", help="Path/URL halaman login untuk scan terautentikasi (mis. /login). Butuh --authorized")
    p.add_argument("--login-user", default=os.environ.get("MODERNSCAN_LOGIN_USER"), help="Username/email akun uji MILIK ANDA (atau env MODERNSCAN_LOGIN_USER)")
    p.add_argument("--login-pass", default=os.environ.get("MODERNSCAN_LOGIN_PASS"),
                   help="Password akun uji (disarankan lewat env MODERNSCAN_LOGIN_PASS agar tidak tersimpan di history shell)")
    p.add_argument("--no-dns", action="store_true", help="Lewati cek SPF/DMARC (query ke Cloudflare DNS-over-HTTPS)")
    p.add_argument("--cookie", default=None, help="Session cookie untuk authenticated scan")
    p.add_argument("--header", action="append", default=[], help="Custom header (format: 'Nama: Nilai')")
    p.add_argument("-t", "--threads", type=int, default=5, help="Jumlah worker paralel")
    p.add_argument("--timeout", type=int, default=10, help="Timeout koneksi HTTP modul bawaan (detik)")
    p.add_argument("--tool-timeout", type=int, default=None, help="Timeout per tool eksternal (detik); default 300, mode teliti 1200")
    p.add_argument("-f", "--format", choices=["all", "html", "md", "json", "sarif"], default="all", help="Format laporan")
    p.add_argument("-o", "--reports-dir", "--output-dir", dest="reports_dir", default="reports", help="Folder laporan")
    p.add_argument("--webhook", default=None, help="URL Webhook Discord/Slack (https)")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None,
                   help="Exit code 1 (CI/CD gate) jika ada temuan >= level ini; exit 2 jika target tak terjangkau")
    p.add_argument("--no-color", action="store_true", help="Nonaktifkan warna ANSI")
    args = p.parse_args(argv)
    if not (args.target or args.target_list or args.code or args.burp_import or args.image):
        p.error("Berikan target, -l FILE, --code PATH, --image NAMA, atau --burp-import XML")
    if args.proxy and not re.match(r"^https?://\S+$", args.proxy):
        p.error("--proxy harus berformat http://host:port")
    if args.burp_api and not re.match(r"^https?://\S+$", args.burp_api):
        p.error("--burp-api harus berformat http://host:port")
    if args.image and not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$", args.image):
        p.error("--image harus berupa nama image, mis. nginx:1.27")
    if args.openapi and args.openapi.startswith("-"):
        p.error("--openapi harus berupa URL atau path file")
    if args.tool_timeout is None:
        args.tool_timeout = 1200 if args.mode == "teliti" else 300
    if args.sqlmap_level is None:
        args.sqlmap_level = 3 if args.mode == "teliti" else 2
    return args
