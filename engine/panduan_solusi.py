"""Panduan perbaikan untuk tiap jenis temuan."""

import html
import re

GUIDE_RULES = [
    ("headers", r"Header keamanan hilang|HSTS max-age|CSP mengizinkan|clickjacking|X-Content-Type-Options"),
    ("cookies", r"Cookie '"),
    ("tls", r"protokol usang|protokol (SSLv|TLSv|TLS 1)|TLS 1\.[01]|Sertifikat|sertifikat|cipher (TLS )?lemah|cipher TLS terlemah"),
    ("redirect", r"tidak diarahkan ke HTTPS|tanpa enkripsi"),
    ("files", r"File/endpoint sensitif terbuka|nikto:.*(phpinfo|backup|\.sql|\.git|\.env|config|admin|directory index)|wapiti \[(Backup file|Potentially dangerous file|Htaccess)"),
    ("cors", r"CORS"),
    ("tokens", r"Versi server terungkap|X-Powered-By"),
    ("methods", r"TRACE|Metode HTTP berisiko"),
    ("email", r"SPF|DMARC"),
    ("sri", r"SRI|Mixed content"),
    ("sqli", r"SQL Injection|sql-injection|SQL injection"),
    ("xss", r"Cross Site Scripting|\bXSS\b|dom-xss"),
    ("csrf", r"CSRF|Cross Site Request Forgery"),
    ("secrets", r"[Ss]ecret"),
    ("deps", r"CVE-\d{4}-"),
    ("ports", r"Port \d+/"),
]

GUIDE = {
    "headers": ("Pasang security headers", "Uji dulu dengan Content-Security-Policy-Report-Only di staging agar situs tidak rusak.", [
        ("Nginx", "nginx", r'''add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'self'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'''),
        ("Apache", "apache", r'''Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'self'"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"'''),
        ("Node.js / Express", "javascript", r'''// npm install helmet
const helmet = require('helmet');
app.use(helmet()); // sesuaikan CSP dengan sumber script/style yang Anda pakai'''),
    ]),
    "cookies": ("Amankan cookie", "Terapkan HttpOnly, Secure, dan SameSite pada cookie sesi.", [
        ("Express (express-session)", "javascript", r'''app.use(session({
  cookie: { httpOnly: true, secure: true, sameSite: 'lax' }
}));'''),
        ("Django (settings.py)", "python", r'''SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = True'''),
        ("Laravel (config/session.php)", "php", r''''secure' => true,
'http_only' => true,
'same_site' => 'lax','''),
        ("PHP (php.ini)", "ini", r'''session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Lax'''),
    ]),
    "tls": ("Perkuat TLS dan sertifikat", "Gunakan sertifikat gratis dari Let's Encrypt dengan pembaruan otomatis.", [
        ("Nginx", "nginx", r'''ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;'''),
        ("Apache", "apache", r'''SSLProtocol -all +TLSv1.2 +TLSv1.3'''),
        ("Sertifikat otomatis (certbot)", "bash", r'''sudo certbot --nginx -d contoh.com -d www.contoh.com
sudo certbot renew --dry-run   # pastikan pembaruan otomatis berjalan'''),
    ]),
    "redirect": ("Paksa HTTPS", "Semua trafik HTTP harus dialihkan ke HTTPS.", [
        ("Nginx", "nginx", r'''server {
    listen 80;
    server_name contoh.com www.contoh.com;
    return 301 https://$host$request_uri;
}'''),
        ("Apache (.htaccess)", "apache", r'''RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]'''),
    ]),
    "files": ("Tutup file sensitif yang terbuka", "PENTING: bila .env/backup pernah terbuka, anggap isinya bocor. Ganti (rotasi) semua password/API key di dalamnya.", [
        ("Nginx", "nginx", r'''location ~ /\.(?!well-known) { deny all; }
location ~* \.(sql|bak|zip|tar|gz|env|log)$ { deny all; }'''),
        ("Apache", "apache", r'''<FilesMatch "^\.">
    Require all denied
</FilesMatch>
RedirectMatch 404 /\.git'''),
        ("Praktik terbaik", "text", r'''- Simpan .env di luar webroot; jangan deploy folder .git.
- Hapus phpinfo.php, dump database, dan backup dari server.
- Tambahkan file tersebut ke .gitignore.'''),
    ]),
    "cors": ("Batasi CORS dengan allowlist", "Jangan merefleksikan header Origin begitu saja, terutama bila memakai credentials.", [
        ("Express (cors)", "javascript", r'''const cors = require('cors');
const allowed = ['https://app.contoh.com'];
app.use(cors({ origin: (o, cb) => cb(null, !o || allowed.includes(o)), credentials: true }));'''),
    ]),
    "tokens": ("Sembunyikan versi server", "Mengurangi informasi yang membantu penyerang memilih eksploit.", [
        ("Nginx", "nginx", "server_tokens off;"),
        ("Apache", "apache", "ServerTokens Prod\nServerSignature Off"),
        ("PHP (php.ini)", "ini", "expose_php = Off"),
        ("Express", "javascript", "app.disable('x-powered-by');"),
    ]),
    "methods": ("Nonaktifkan metode HTTP berisiko", "TRACE tidak diperlukan; batasi PUT/DELETE hanya pada endpoint yang butuh.", [
        ("Apache", "apache", "TraceEnable Off"),
        ("Nginx", "nginx", r'''if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) { return 405; }'''),
    ]),
    "email": ("Cegah pemalsuan email domain (SPF/DMARC)", "Ganti nilai sesuai penyedia email Anda. Naikkan DMARC bertahap dari p=none ke quarantine lalu reject.", [
        ("Record DNS (TXT)", "text", r'''contoh.com.         TXT  "v=spf1 include:_spf.penyedia-email.com -all"
_dmarc.contoh.com.  TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@contoh.com"'''),
    ]),
    "sri": ("Pakai SRI dan hindari mixed content", "Pastikan semua resource dimuat lewat HTTPS dan script pihak ketiga diberi hash.", [
        ("Buat hash SRI", "bash", r'''curl -s https://cdn.contoh.net/lib.js | openssl dgst -sha384 -binary | openssl base64 -A'''),
        ("HTML", "html", r'''<script src="https://cdn.contoh.net/lib.js"
        integrity="sha384-HASH_DARI_PERINTAH_DI_ATAS"
        crossorigin="anonymous"></script>'''),
    ]),
    "sqli": ("Perbaiki SQL Injection", "Jangan pernah menyusun query dari string input. Gunakan parameterized query/ORM, dan beri user database hak akses minimal.", [
        ("Python", "python", r'''cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))'''),
        ("Node.js (pg)", "javascript", r'''await client.query('SELECT * FROM users WHERE id = $1', [id]);'''),
        ("PHP (PDO)", "php", r'''$st = $pdo->prepare('SELECT * FROM users WHERE id = :id');
$st->execute(['id' => $id]);'''),
    ]),
    "xss": ("Perbaiki Cross-Site Scripting (XSS)", "Escape SEMUA data pengguna saat ditampilkan, sesuai konteks (HTML, atribut, JavaScript, URL). Lapisi dengan Content-Security-Policy.", [
        ("Python (Jinja2/Django)", "python", r'''# Jinja2/Django mengescape otomatis: JANGAN pakai |safe atau mark_safe pada input pengguna.
{{ q }}            {# aman #}
{{ q|safe }}       {# BERBAHAYA #}'''),
        ("Node.js (EJS / Express)", "javascript", r'''// <%= q %> mengescape; <%- q %> TIDAK. Gunakan <%= %>.
// Untuk HTML dari pengguna, bersihkan dulu: const clean = require('dompurify')(window).sanitize(html);'''),
        ("PHP", "php", r'''echo htmlspecialchars($q, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');'''),
        ("Nginx (lapisan tambahan: CSP)", "nginx", r'''add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'" always;'''),
    ]),
    "csrf": ("Lindungi form dari CSRF", "Setiap form/permintaan yang mengubah data harus membawa token anti-CSRF yang diverifikasi server, ditambah cookie SameSite.", [
        ("Django", "python", r'''<form method="post">{% csrf_token %} ... </form>   # middleware CsrfViewMiddleware aktif secara default'''),
        ("Laravel", "php", r'''<form method="POST">@csrf ... </form>'''),
        ("Express (csrf-csrf)", "javascript", r'''const { doubleCsrf } = require('csrf-csrf');
const { doubleCsrfProtection, generateToken } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET });
app.use(doubleCsrfProtection);   // kirim generateToken(req, res) ke template form'''),
        ("Semua stack: cookie sesi", "text", "Set-Cookie: sessionid=...; HttpOnly; Secure; SameSite=Lax"),
    ]),
    "secrets": ("Tangani secret yang bocor", "Menghapus file saja tidak cukup: secret tetap ada di riwayat git dan harus dianggap bocor.", [
        ("Langkah", "text", r'''1. ROTASI secret (buat yang baru, cabut yang lama) - lakukan ini lebih dulu.
2. Hapus dari kode; pindahkan ke environment variable / secret manager / CI secrets.
3. Bersihkan riwayat git (git filter-repo) bila repo pernah publik.
4. Cegah terulang: pasang pre-commit hook gitleaks.'''),
    ]),
    "deps": ("Perbarui dependensi rentan", "Aktifkan Dependabot/Renovate agar pembaruan keamanan otomatis.", [
        ("Perintah", "bash", r'''npm audit fix           # Node.js
pip-audit --fix         # Python
composer update         # PHP
bundle update           # Ruby'''),
    ]),
    "ports": ("Tutup port yang tidak perlu terbuka", "Database dan cache tidak boleh terbuka ke internet.", [
        ("UFW", "bash", r'''sudo ufw default deny incoming
sudo ufw allow 22/tcp && sudo ufw allow 80,443/tcp
sudo ufw enable'''),
        ("Praktik terbaik", "text", r'''- Bind MySQL/PostgreSQL/Redis ke 127.0.0.1 atau jaringan privat.
- Akses admin lewat VPN atau SSH tunnel.'''),
    ]),
}


def guide_keys(findings):
    text = "\n".join(f.get("detail", "") for f in findings)
    return [key for key, rx in GUIDE_RULES if re.search(rx, text)]


def render_guide_md(findings):
    keys = guide_keys(findings)
    if not keys:
        return []
    md = ["", "## Panduan Perbaikan untuk Developer",
          "> Uji setiap perubahan di staging sebelum production, dan simpan laporan ini dengan aman: "
          "isinya detail kerentanan yang hanya boleh dibagikan kepada pemilik/tim keamanan situs."]
    for i, key in enumerate(keys, 1):
        title, note, blocks = GUIDE[key]
        md += ["", f"### {i}. {title}", note]
        for label, lang, code in blocks:
            md += ["", f"**{label}**", f"```{lang}", code, "```"]
    return md


def render_guide_html(findings):
    keys = guide_keys(findings)
    if not keys:
        return ""
    parts = ["<h2>Panduan Perbaikan untuk Developer</h2>",
             "<p class='meta'>Uji setiap perubahan di staging sebelum production. Simpan laporan ini dengan aman dan "
             "bagikan hanya kepada pemilik/tim keamanan situs.</p>"]
    for i, key in enumerate(keys, 1):
        title, note, blocks = GUIDE[key]
        inner = f"<p>{html.escape(note)}</p>"
        for label, _lang, code in blocks:
            inner += f"<h4>{html.escape(label)}</h4><pre>{html.escape(code)}</pre>"
        parts.append(f"<details class='card'><summary class='card-head'>{i}. {html.escape(title)}</summary>"
                     f"<div style='padding:0 16px 12px'>{inner}</div></details>")
    return "\n".join(parts)
