"""Paket pemeriksaan bawaan (pasif). Satu file = satu topik, mudah dijelaskan dan dites terpisah.

Modul        Fungsi utama                         Topik
-----------  -----------------------------------  ---------------------------------------
http_headers check_http_basics                    Header keamanan, cookie, teknologi, SRI
tls          check_ssl_tls                        Sertifikat, TLS usang, redirect HTTPS
cors         check_cors_methods                   CORS dan metode HTTP berisiko
crawler      check_crawler                        Crawling halaman, deteksi login/auth, form login
paths        check_sensitive_paths                File/endpoint sensitif (.env, .git, dll.)
dns_checks   check_email_dns, check_dnssec_caa    SPF, DMARC, DNSSEC, CAA, NS
forms        check_forms_mixed_ratelimit          CSRF form, mixed content, rate limit
compliance   check_compliance_indicators          Indikasi GDPR / PCI DSS
cloaking     check_cloaking_googlebot             Browser vs Googlebot
seo          check_search_exposure, ...dork       robots.txt, sitemap, noindex, directory listing
external     check_external_content               Host pihak ketiga, SRI stylesheet, iframe, noopener
software     check_software_versions              Versi CMS/pustaka terungkap, pustaka usang, server EOL
"""

from engine.checks.cloaking import check_cloaking_googlebot
from engine.checks.compliance import check_compliance_indicators
from engine.checks.cors import check_cors_methods
from engine.checks.crawler import check_crawler
from engine.checks.dns_checks import check_dnssec_caa, check_email_dns, registrable_domain
from engine.checks.errors import check_error_handling
from engine.checks.external import check_external_content
from engine.checks.forms import check_forms_mixed_ratelimit
from engine.checks.http_headers import check_http_basics
from engine.checks.paths import check_sensitive_paths
from engine.checks.software import check_software_versions
from engine.checks.seo import check_google_dork_exposure, check_search_exposure
from engine.checks.tls import check_ssl_tls

__all__ = [
    "check_cloaking_googlebot",
    "check_compliance_indicators",
    "check_cors_methods",
    "check_crawler",
    "check_dnssec_caa",
    "check_external_content",
    "check_email_dns",
    "check_error_handling",
    "check_forms_mixed_ratelimit",
    "check_google_dork_exposure",
    "check_http_basics",
    "check_search_exposure",
    "check_sensitive_paths",
    "check_software_versions",
    "check_ssl_tls",
    "registrable_domain",
]
