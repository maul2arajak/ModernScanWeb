"""Penghubung ke tool eksternal. Satu file = satu tool, supaya mudah dijelaskan dan dites terpisah.

File           Isi                                              Tool
-------------  -----------------------------------------------  ----------------------------
jalankan.py    run_external_tool (timeout, durasi, hasil parsial)  (dipakai semua tool)
bantu.py       map_sev, strip_html                              (fungsi kecil bersama)
nmap.py        parse_nmap(_xml), parse_nmap_vuln, run_nmap_xml_module  nmap
nikto.py       parse_nikto, run_nikto_module (verifikasi silang)  nikto
verifikasi.py  Verifikator: buang false positive (404/soft-404)    (dipakai nikto dll)
testssl.py     parse_testssl_json, run_testssl_module             testssl.sh
wapiti.py      parse_wapiti_json, run_wapiti_module               wapiti
nuclei.py      parse_nuclei                                     nuclei
sqlmap.py      parse_sqlmap, run_sqlmap_module                  sqlmap
sslscan.py     parse_sslscan                                    sslscan
sslyze.py      parse_sslyze_json, run_sslyze_module             sslyze
subfinder.py   parse_subfinder                                  subfinder
wpscan.py      parse_wpscan                                     wpscan
dnsrecon.py    parse_dnsrecon                                   dnsrecon
ffuf.py        pick_wordlist                                    ffuf
zap.py         parse_zap_file, run_zap_baseline                 OWASP ZAP (Docker)
burp.py        import_burp_report, run_burp_scan                Burp Suite
trivy.py       parse_trivy                                      trivy
semgrep.py     parse_semgrep                                    semgrep
gitleaks.py    parse_gitleaks_file, run_gitleaks                gitleaks
httpx_pd.py    run_httpx_module                                 httpx (ProjectDiscovery)
katana.py      run_katana_module                                katana
naabu.py       run_naabu_module                                 naabu
arjun.py       run_arjun_module                                 arjun
dalfox.py      run_dalfox_module                                dalfox
feroxbuster.py run_feroxbuster_module                           feroxbuster
trufflehog.py  run_trufflehog                                   trufflehog
osv_scanner.py run_osv_scanner                                  osv-scanner
sbom.py        run_syft, run_grype                              syft, grype
schemathesis.py run_schemathesis                                schemathesis
bantu_file.py  file sementara & JSONL                           (dipakai bersama)

Tool eksternal tidak dijalankan di Mode Aman.
"""

from engine.alat.bantu import map_sev, strip_html
from engine.alat.burp import (
    BURP_SEV, M_BURP_API, M_BURP_IMPORT, import_burp_report, parse_burp_xml, run_burp_scan,
)
from engine.alat.dnsrecon import parse_dnsrecon
from engine.alat.ffuf import pick_wordlist
from engine.alat.gitleaks import parse_gitleaks_file, run_gitleaks
from engine.alat.jalankan import run_external_tool
from engine.alat.nikto import parse_nikto, run_nikto_module
from engine.alat.nmap import parse_nmap, parse_nmap_vuln, parse_nmap_xml, run_nmap_dua_tahap, run_nmap_xml_module
from engine.alat.nuclei import bangun_perintah_nuclei, parse_nuclei
from engine.alat.semgrep import parse_semgrep
from engine.alat.sqlmap import parse_sqlmap, run_sqlmap_module, run_sqlmap_terarah
from engine.alat.sslscan import ANSI_RE, parse_sslscan
from engine.alat.sslyze import parse_sslyze_json, run_sslyze_module
from engine.alat.subfinder import parse_subfinder
from engine.alat.testssl import parse_testssl_json, run_testssl_module
from engine.alat.trivy import parse_trivy
from engine.alat.verifikasi import Verifikator
from engine.alat.wapiti import parse_wapiti_json, run_wapiti_module
from engine.alat.wpscan import parse_wpscan
from engine.alat.zap import parse_zap_file, run_zap_baseline
from engine.alat.arjun import pilih_endpoint, run_arjun_module, parse_arjun
from engine.alat.dalfox import parse_dalfox, run_dalfox_module
from engine.alat.feroxbuster import parse_feroxbuster, run_feroxbuster_module
from engine.alat.httpx_pd import parse_httpx, run_httpx_module
from engine.alat.katana import url_dari_katana, run_katana_module
from engine.alat.naabu import port_naabu, run_naabu_module
from engine.alat.osv_scanner import parse_osv_scanner, run_osv_scanner
from engine.alat.sbom import parse_grype, parse_syft, run_grype, run_syft
from engine.alat.schemathesis import parse_junit, run_schemathesis
from engine.alat.trufflehog import parse_trufflehog, run_trufflehog

__all__ = [
    "pilih_endpoint", "run_arjun_module", "parse_arjun", "parse_dalfox", "run_dalfox_module", "parse_feroxbuster", "run_feroxbuster_module", "parse_httpx", "run_httpx_module", "url_dari_katana", "run_katana_module", "port_naabu", "run_naabu_module", "parse_osv_scanner", "run_osv_scanner", "parse_grype", "parse_syft", "run_grype", "run_syft", "parse_junit", "run_schemathesis", "parse_trufflehog", "run_trufflehog",
    "ANSI_RE", "Verifikator", "bangun_perintah_nuclei", "parse_nikto", "parse_nmap_xml", "parse_testssl_json", "parse_wapiti_json",
    "run_nikto_module", "run_nmap_dua_tahap", "run_nmap_xml_module", "run_sqlmap_terarah", "run_testssl_module", "run_wapiti_module", "BURP_SEV", "M_BURP_API", "M_BURP_IMPORT",
    "import_burp_report", "map_sev", "parse_burp_xml", "parse_dnsrecon", "parse_gitleaks_file", "parse_nmap",
    "parse_nmap_vuln", "parse_nuclei", "parse_semgrep", "parse_sqlmap", "parse_sslscan", "parse_sslyze_json",
    "parse_subfinder", "parse_trivy", "parse_wpscan", "parse_zap_file", "pick_wordlist", "run_burp_scan",
    "run_external_tool", "run_gitleaks", "run_sqlmap_module", "run_sslyze_module", "run_zap_baseline", "strip_html",
]
