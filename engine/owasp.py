"""Ringkasan OWASP Top 10:2025: hasil otomatis (sebagian) ditambah checklist manual."""

# (kode, nama, awalan id tes, CWE temuan tool eksternal, checklist manual)
OWASP = [
    ("A01", "Broken Access Control", ("fd-", "sw-csrf"), ("CWE-352",), "Coba buka data milik pengguna lain dengan akun biasa (IDOR)."),
    ("A02", "Security Misconfiguration", ("hdr-", "ck-"), (), "Pastikan akun bawaan dan mode debug sudah dimatikan."),
    ("A03", "Software Supply Chain Failures", ("sw-pustaka", "sw-eol"), (), "Periksa dependensi dan sumber paket saat build."),
    ("A04", "Cryptographic Failures", ("tls-",), (), "Pastikan kata sandi di-hash dan data sensitif dienkripsi."),
    ("A05", "Injection", (), ("CWE-89", "CWE-79"), "Uji form dan parameter; pastikan query memakai parameter."),
    ("A06", "Insecure Design", ("hdr-ratelimit",), (), "Tinjau alur penting, misalnya reset sandi dan pembayaran."),
    ("A07", "Authentication Failures", ("ck-",), (), "Periksa MFA, batas percobaan login, dan masa berlaku sesi."),
    ("A08", "Software or Data Integrity Failures", ("ext-sri",), (), "Pastikan pembaruan dan rilis diverifikasi."),
    ("A09", "Security Logging and Alerting Failures", (), (), "Pastikan login gagal dicatat dan ada peringatan."),
    ("A10", "Mishandling of Exceptional Conditions", ("err-",), (), "Pastikan saat terjadi error akses tetap ditolak."),
]


def rangkum_owasp(categories):
    tes = [t for c in categories for t in c.get("tes", [])]
    lain = [f for c in categories for f in c.get("temuan_lain", [])]
    hasil = []
    for kode, nama, awalan, cwe, manual in OWASP:
        cocok = [t for t in tes if awalan and t["id"].startswith(awalan)]
        masalah = [t["judul"] for t in cocok if t["status"] in ("kritis", "peringatan")]
        masalah += [f["detail"] for f in lain if f.get("cwe") in cwe and f.get("severity") != "INFO"]
        if masalah:
            status = "Ada temuan"
        elif any(t["status"] == "lulus" for t in cocok):
            status = "Tidak ada temuan otomatis, cek manual tetap perlu"
        else:
            status = "Belum diperiksa, cek manual"
        hasil.append({"kode": kode, "nama": nama, "status": status, "temuan": masalah, "manual": manual})
    return hasil
