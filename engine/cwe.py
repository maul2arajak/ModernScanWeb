"""Pemetaan temuan ke CWE (Common Weakness Enumeration).

Dipakai untuk label di laporan JSON dan ekspor SARIF. Pemetaan per tes bersifat perkiraan terdekat,
bukan klaim bahwa temuan itu pasti memenuhi seluruh definisi CWE. Tes tanpa padanan yang wajar
(mis. cloaking, security.txt) sengaja tidak diberi CWE.
"""

import re

NAMA = {
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-209": "Generation of Error Message Containing Sensitive Information",
    "CWE-290": "Authentication Bypass by Spoofing",
    "CWE-295": "Improper Certificate Validation",
    "CWE-298": "Improper Validation of Certificate Expiration",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-353": "Missing Support for Integrity Check",
    "CWE-359": "Exposure of Private Personal Information to an Unauthorized Actor",
    "CWE-538": "Insertion of Sensitive Information into Externally-Accessible File or Directory",
    "CWE-548": "Exposure of Information Through Directory Listing",
    "CWE-614": "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-749": "Exposed Dangerous Method or Function",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "CWE-1021": "Improper Restriction of Rendered UI Layers or Frames (Clickjacking)",
    "CWE-1022": "Use of Web Link to Untrusted Target with window.opener Access",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1275": "Sensitive Cookie with Improper SameSite Attribute",
}

PER_TES = {
    "err-bocor": "CWE-209",
    "tls-https": "CWE-319", "tls-sertifikat": "CWE-295", "tls-masa-berlaku": "CWE-298", "tls-protokol": "CWE-327",
    "tls-cipher": "CWE-327", "tls-redirect": "CWE-319", "tls-form": "CWE-319",
    "hdr-hsts": "CWE-319", "hdr-csp": "CWE-693", "hdr-csp-kuat": "CWE-693", "hdr-clickjacking": "CWE-1021",
    "hdr-nosniff": "CWE-693", "hdr-referrer": "CWE-200", "hdr-permissions": "CWE-693", "hdr-usang": "CWE-693",
    "hdr-cors": "CWE-942", "hdr-metode": "CWE-749", "hdr-ratelimit": "CWE-770",
    "ck-httponly": "CWE-1004", "ck-secure": "CWE-614", "ck-samesite": "CWE-1275", "ck-samesite-none": "CWE-1275",
    "ext-sri-script": "CWE-353", "ext-sri-css": "CWE-353", "ext-mixed-aktif": "CWE-319", "ext-mixed-pasif": "CWE-319",
    "ext-iframe": "CWE-1021", "ext-noopener": "CWE-1022", "ext-waf": "CWE-770",
    "sw-versi-server": "CWE-200", "sw-powered": "CWE-200", "sw-generator": "CWE-200", "sw-pustaka": "CWE-1104",
    "sw-eol": "CWE-1104", "sw-csrf": "CWE-352", "sw-email": "CWE-200", "sw-enum-user": "CWE-200",
    "fd-sensitif": "CWE-538", "fd-listing": "CWE-548",
    "em-spf": "CWE-290", "em-dmarc": "CWE-290", "em-dkim": "CWE-290", "em-mtasts": "CWE-319",
    "dns-dnssec": "CWE-345", "dns-caa": "CWE-295",
    "gp-pci": "CWE-319", "gp-privasi": "CWE-359", "gp-cookie": "CWE-359", "gp-tracker": "CWE-359",
    "se-robots": "CWE-200", "se-sitemap": "CWE-200", "se-dork": "CWE-200",
}

# Untuk temuan tool eksternal (tanpa test_id): cocokkan kata kunci pada teks temuan.
POLA_TEKS = [
    (re.compile(r"sql ?injection|sqlmap", re.I), "CWE-89"),
    (re.compile(r"\bxss\b|cross-site scripting", re.I), "CWE-79"),
    (re.compile(r"csrf", re.I), "CWE-352"),
]


def cwe_untuk(temuan):
    """Kembalikan ID CWE untuk satu temuan (dict), atau None."""
    if temuan.get("cwe"):
        return temuan["cwe"]
    tid = temuan.get("test_id")
    if tid in PER_TES:
        return PER_TES[tid]
    if not tid:
        for rx, cwe in POLA_TEKS:
            if rx.search(temuan.get("detail", "")):
                return cwe
    return None


def tambah_cwe(findings):
    """Isi 'cwe' dan 'cwe_nama' pada tiap temuan (in-place)."""
    for f in findings:
        cwe = cwe_untuk(f)
        if cwe:
            f["cwe"] = cwe
            f["cwe_nama"] = NAMA.get(cwe, "")
    return findings
