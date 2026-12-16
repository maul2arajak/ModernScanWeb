// Daftar solusi perbaikan untuk tiap jenis temuan.

window.MODERNSCAN_SOLUSI = [
  {
    key: "headers",
    match: /header keamanan hilang|hsts|csp|clickjacking|x-content-type-options/i,
    title: "Pasang HTTP Security Headers",
    risk: "Tanpa header keamanan, website lebih mudah diserang lewat XSS, clickjacking, atau penurunan koneksi HTTPS.",
    snippet: `# Nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
  },
  {
    key: "cookies",
    match: /cookie/i,
    title: "Amankan Pengaturan Cookie Sesi",
    risk: "Cookie tanpa HttpOnly, Secure, dan SameSite berisiko dicuri lewat JavaScript (XSS) atau disalahgunakan (CSRF).",
    snippet: `// Express (Node.js)
app.use(session({ cookie: { httpOnly: true, secure: true, sameSite: 'lax' } }));

// Laravel (config/session.php)
'secure' => true, 'http_only' => true, 'same_site' => 'lax',`,
  },
  {
    key: "tls",
    match: /tls|sertifikat|https|cipher/i,
    title: "Perkuat Enkripsi SSL/TLS & Alihkan ke HTTPS",
    risk: "Protokol TLS versi lama (1.0/1.1) atau akses HTTP biasa membuka peluang penyadapan data di jaringan.",
    snippet: `# Nginx: paksa TLS 1.2/1.3 dan alihkan HTTP -> HTTPS
ssl_protocols TLSv1.2 TLSv1.3;
server {
    listen 80;
    server_name domain-anda.com;
    return 301 https://$host$request_uri;
}`,
  },
  {
    key: "files",
    match: /sensitif terbuka|\.env|\.git|backup\.sql|phpinfo/i,
    title: "Tutup Akses File Sensitif & Ganti Password/Secret",
    risk: "File .env atau folder .git yang bisa dibuka dari browser dapat membocorkan password database dan kode sumber.",
    snippet: `# Nginx: blokir dotfile dan file backup
location ~ /\.(?!well-known) { deny all; }
location ~* \.(env|sql|bak|log|zip)$ { deny all; }
# PENTING: segera ganti password & API key jika .env sempat terbuka.`,
  },
  {
    key: "cors",
    match: /cors|trace|metode http/i,
    title: "Batasi CORS dengan Daftar Domain Resmi & Matikan TRACE",
    risk: "CORS yang menerima semua origin bersama credentials memungkinkan website asing membaca data privat pengguna.",
    snippet: `// Express (cors)
const allowed = ['https://app.domain-anda.com'];
app.use(cors({ origin: (o, cb) => cb(null, !o || allowed.includes(o)), credentials: true }));`,
  },
  {
    key: "dns",
    match: /spf|dmarc/i,
    title: "Pasang Record DNS SPF & DMARC",
    risk: "Tanpa SPF dan DMARC, orang lain bisa memalsukan alamat email menggunakan nama domain Anda (phishing).",
    snippet: `domain-anda.com.        TXT "v=spf1 include:_spf.penyedia-email.com -all"
_dmarc.domain-anda.com. TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@domain-anda.com"`,
  },
  {
    key: "tokens",
    match: /versi server|x-powered-by/i,
    title: "Sembunyikan Informasi Versi Server",
    risk: "Menampilkan versi server/framework memudahkan penyerang mencari celah yang cocok dengan versi tersebut.",
    snippet: `# Nginx
server_tokens off;
# Apache
ServerTokens Prod
ServerSignature Off`,
  },
  {
    key: "dnssec",
    match: /dnssec|caa|name server/i,
    title: "Aktifkan DNSSEC & Tambahkan Record CAA",
    risk: "Tanpa DNSSEC dan CAA, domain lebih rentan terhadap pemalsuan DNS dan penerbitan sertifikat SSL tidak sah.",
    snippet: `; Contoh CAA record di panel DNS (batasi hanya Let's Encrypt)
domain-anda.com.  CAA  0 issue "letsencrypt.org"
; Lalu aktifkan toggle DNSSEC di dashboard Cloudflare / registrar domain Anda.`,
  },
  {
    key: "csrf_mixed",
    match: /csrf|mixed content|rate limit|form yang mengirim/i,
    title: "Tambahkan CSRF Token, Hapus Mixed Content & Aktifkan Rate Limit",
    risk: "Form tanpa CSRF token, aset HTTP di halaman HTTPS, atau tanpa rate limit rawan dibajak maupun kena brute-force.",
    snippet: `<!-- Laravel Blade: wajib di dalam setiap <form method="POST"> -->
@csrf

# Nginx: rate limiting dasar (10 request/detik per IP)
limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;
limit_req zone=one burst=20 nodelay;`,
  },
  {
    key: "compliance",
    match: /gdpr|pci dss|kebijakan privasi|persetujuan cookie/i,
    title: "Lengkapi Indikasi Kepatuhan GDPR & PCI DSS",
    risk: "Website yang mengumpulkan data pengguna atau pembayaran tanpa HTTPS dan kebijakan privasi berisiko melanggar regulasi.",
    snippet: `1. Paksa seluruh halaman memakai HTTPS (TLS 1.2/1.3).
2. Sediakan tautan "Kebijakan Privasi" (Privacy Policy) di footer.
3. Gunakan payment gateway tersertifikasi (mis. Midtrans/Stripe) agar data kartu tidak menyentuh server Anda.`,
  },
  {
    key: "cloaking_seo",
    match: /cloaking|googlebot|robots\.txt|sitemap\.xml/i,
    title: "Bersihkan Eksposur Mesin Pencari & Cek Cloaking",
    risk: "Path sensitif di robots.txt/sitemap.xml memudahkan penyerang memetakan folder admin; perbedaan respons Googlebot bisa menandakan injeksi SEO spam.",
    snippet: `# Jangan tulis path rahasia di robots.txt; lindungi langsung dengan autentikasi & header:
# Nginx: cegah pengindeksan area admin
location ^~ /admin {
    add_header X-Robots-Tag "noindex, nofollow" always;
}`,
  },
  {
    key: "dork_dirlist",
    match: /directory listing|indeks google|google dork/i,
    title: "Matikan Directory Listing & Bersihkan Indeks Google",
    risk: "Folder terbuka (Index of /) dan file backup yang terindeks Google bisa langsung ditemukan siapa saja lewat pencarian Google.",
    snippet: `# Apache (.htaccess)
Options -Indexes

# Nginx
autoindex off;

# Jika file sensitif terlanjur masuk Google: hapus file dari server, lalu ajukan penghapusan URL lewat Google Search Console.`,
  },
];
