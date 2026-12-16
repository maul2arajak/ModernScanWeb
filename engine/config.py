"""Konstanta yang dipakai bersama."""

VERSION = "1.7.0"
CONFIG = {"proxy": None}  # diisi dari --proxy (mis. Burp Suite)
USER_AGENT = f"Mozilla/5.0 (X11; Linux x86_64) ModernScanWeb/{VERSION}"
MAX_BODY = 1_000_000

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

M_HTTP = "HTTP Headers, Cookies & Tech Audit (Built-in)"
M_TLS = "SSL/TLS, Certificate & HTTPS Redirect Audit (Built-in)"
M_ERRORS = "Penanganan Error - OWASP A10 (Built-in)"
M_CORS = "CORS & HTTP Methods Audit (Built-in)"
M_PATHS = "Sensitive Files & Endpoint Probe (Built-in)"
M_DNS = "Email Spoofing Protection - SPF/DMARC (Built-in)"
M_DNSSEC = "DNSSEC & DNS Configuration Audit (Built-in)"
M_FORMS = "Form/CSRF, Mixed Content & Rate Limit Audit (Built-in)"
M_COMPLIANCE = "Indikasi Awal Kepatuhan GDPR & PCI DSS (Built-in)"
M_CLOAKING = "Googlebot vs Browser / Cloaking Audit (Built-in)"
M_SEO = "Eksposur Mesin Pencari - robots.txt & Sitemap (Built-in)"
M_DORK = "Eksposur Indeks Google & Directory Listing (Built-in)"
M_EXTERNAL = "Konten Eksternal & Pihak Ketiga - SRI, iframe (Built-in)"
M_SOFTWARE = "Versi Perangkat Lunak Web & Pustaka Usang (Built-in)"
M_CRAWLER = "Crawler Halaman & Deteksi Login/Auth (Built-in)"

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
]

RISKY_PORTS = {
    21: ("FTP", "MEDIUM"),
    23: ("Telnet", "HIGH"),
    445: ("SMB", "HIGH"),
    3306: ("MySQL", "HIGH"),
    3389: ("RDP", "HIGH"),
    5432: ("PostgreSQL", "HIGH"),
    6379: ("Redis", "HIGH"),
    9200: ("Elasticsearch", "HIGH"),
    11211: ("Memcached", "HIGH"),
    27017: ("MongoDB", "HIGH"),
}

SECOND_LEVEL_SUFFIXES = {
    "co.id", "go.id", "ac.id", "or.id", "web.id", "sch.id", "my.id", "net.id",
    "co.uk", "org.uk", "com.au", "co.jp", "com.br", "co.in", "com.sg", "com.my",
}

