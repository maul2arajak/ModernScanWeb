# Changelog

## Belum dirilis (setelah 1.7.0)

Penelusuran otomatis
- Default crawl 300 halaman, kedalaman 5, maks 240 detik (`--crawl-time`); membaca sitemap.xml; halaman yang diketik ikut diperiksa.
- Variasi URL berpola sama dibatasi 3 agar tidak menghabiskan jatah; laporan menyebut bila belum semua halaman tercakup.
- Batas waktu scan dari dashboard: 1800 detik.

Perbaikan bug
- dalfox/arjun bisa jauh melewati `--tool-timeout`; output non-UTF-8 dari tool membuat hasilnya hilang; port > 65535 diterima dashboard.

Tool tambahan
- httpx, naabu, katana, arjun, dalfox, feroxbuster, schemathesis, trufflehog, osv-scanner, syft, grype.
- Scan kini tiga fase: modul bawaan, tool penemuan (URL/parameter/port), lalu tool pengujian yang memakai hasilnya.
- Flag baru: `--httpx --naabu --katana --arjun --dalfox --feroxbuster --openapi --api-all-methods --image`.
- Perbaikan: nmap tidak lagi menerima `-p` bersamaan dengan `--top-ports`.

Mode `teliti` dan akurasi tool (lama tapi akurat)
- `-m teliti`: nmap semua port (`-p-`, `--version-all`, script default/vuln/TLS) dibaca dari XML, nikto dengan verifikasi silang,
  wapiti, testssl.sh, nuclei `-as`, sqlmap level 3. Timeout default 1200 dtk (`--tool-timeout`). Butuh `--authorized`.
- Tool baru, satu file per tool: `alat/wapiti.py` (SQLi/XSS/XXE/SSRF/CRLF), `alat/testssl.py` (audit TLS; 181 baris mentah jadi
  temuan relevan), `alat/verifikasi.py` (buang false positive 404/soft-404/catch-all). Flag: `--wapiti`, `--testssl`.
- nmap dibaca dari XML (`parse_nmap_xml`): tahu metode deteksi (`table`=tebakan port, `probed`=banner terbaca), cek protokol TLS usang,
  sertifikat kedaluwarsa/self-signed, metode HTTP berisiko, dan hasil script `vuln` (VULNERABLE vs LIKELY).
- nikto: output teks diparse jadi temuan (sebelumnya tidak ada temuan sama sekali) lalu diverifikasi ke server; temuan 404/soft-404 dibuang.
- sqlmap diarahkan ke URL berparameter dan halaman form hasil crawler, satu eksekusi per target, `--technique=BEUT` (tanpa stacked
  queries), risk maks 2, level default 2 (mode teliti 3). Level 1 melewatkan parameter di dalam LIKE.
- Setiap temuan baru memuat tingkat keyakinan (terverifikasi / dari tool / perlu verifikasi manual) yang tampil di laporan.
- Panduan perbaikan baru untuk XSS dan CSRF (Django, Laravel, Express, PHP, Jinja2) dan aturan yang menjangkau temuan nikto/testssl/nmap.

Bug penting yang ditemukan lewat uji sungguhan
- nikto 2.1.5 (apt): `-Tuning 123bde` membuat nikto hanya memeriksa 0-21 dari 6.500+ item; sekarang `-Tuning x6` (semua kecuali DoS).
  `-maxtime 90s` (dengan akhiran s) juga tidak dikenali di versi itu. Format CSV/JSON nikto 2.1.5 rusak, jadi parser memakai output teks.
- sqlmap `-m` (multi target) melewati target berikutnya setelah satu target terbukti rentan (`skipping ...`): kini satu eksekusi per target.
- sqlmap `--forms` melaporkan SQLi yang sama berulang untuk setiap halaman (form pencarian di navbar). Kini form didedup berdasarkan method+action+nama field dan temuan dicatat pada URL action form yang sebenarnya.

Pemeriksaan seluruh situs
- Modul baru `engine/checks/crawler.py`: crawl satu situs (batas halaman/kedalaman), deteksi halaman login/auth,
  analisis form login (HTTP polos, GET, tanpa CSRF, clickjacking), dan temuan agregat atas SEMUA halaman
  (header keamanan, form POST tanpa CSRF, form HTTPS yang mengirim ke HTTP).
- Scan terautentikasi dengan akun uji milik sendiri: `--login-url /login --login-user U` + env `MODERNSCAN_LOGIN_PASS`
  (butuh `--authorized`). Crawl ulang setelah login, cek flag cookie sesi (HttpOnly/Secure/SameSite), dan cek halaman
  yang hanya terlihat setelah login tetapi bisa dibuka TANPA login (broken access control). Tidak ada brute force.
- URL hasil crawl (maks 100) ikut dipindai nuclei lewat `-l`, tidak lagi hanya halaman utama.
- Flag baru: `--no-crawl`, `--crawl-pages`, `--crawl-depth`. Dependensi baru: `requests`, `beautifulsoup4`.
- Rekap durasi per tool/modul di terminal dan di bagian "Durasi per Modul" pada laporan Markdown.

Perapian struktur kode (perilaku tidak berubah)
- `engine/alat_eksternal.py` (560 baris) dipecah jadi paket `engine/alat/`: satu file per tool (nmap.py, nuclei.py, sqlmap.py, ...).
- `engine/runner.py` dipecah: `cli_argumen.py`, `daftar_tugas.py`, `eksekusi.py`; `runner.py` tinggal alur utama.
- `checks/crawler.py` dipecah jadi paket `checks/crawler/` (perayap, login, analisis, modul).
- Nama lama (`engine.alat_eksternal`, `engine.runner`) tetap bisa diimpor.

Perbaikan bug
- `parse_nmap`: port `mysql?`/`tcpwrapped` (firewall/tarpit) kini INFO, bukan HIGH. Regex memakai `[ \t]` agar baris tanpa
  versi tidak menelan baris port berikutnya.
- `run_external_tool(fail_if=...)`: ZAP via Docker yang gagal start (daemon mati) kini ERROR, bukan "OK" tanpa temuan.

## 1.7.0

Semua tambahan berjalan otomatis tanpa setting, tanpa API key, dan tanpa verifikasi kepemilikan.

Pemeriksaan baru
- Deteksi WAF/CDN dari header dan cookie (Cloudflare, Akamai, Sucuri, Imperva, CloudFront, Fastly, Vercel, Netlify, dll.).
- Header keamanan usang (X-XSS-Protection, Expect-CT, Public-Key-Pins, Feature-Policy).
- Alamat email yang terpampang di halaman; hitung pelacak pihak ketiga (analitik/iklan) untuk indikasi GDPR.
- Enumerasi pengguna WordPress lewat REST API (hanya bila situs terdeteksi WordPress; dicatat INFO karena
  penaltinya sudah dihitung modul file sensitif).
- Pustaka JavaScript dicek ke OSV.dev (gratis, tanpa key). Bila offline atau `MODERNSCAN_OSV=0`, jatuh ke tabel bawaan.
  Pustaka yang dikenali ditambah lodash dan moment.
- TLS: cipher yang dinegosiasikan, forward secrecy, dan uji penerimaan cipher lemah (3DES/RC4/NULL/EXPORT).
- Cloaking: persentase selisih kata dan tautan, perbandingan H1. Penolakan 401/403/406/429/503 terhadap Googlebot palsu
  kini INFO (biasanya WAF memverifikasi Googlebot lewat IP), bukan peringatan.

Pelaporan
- Tiap temuan memuat `cwe` dan `cwe_nama` (pemetaan perkiraan terdekat, lihat `engine/cwe.py`).
- Ekspor SARIF 2.1.0: `modernscan -f sarif`, `GET /api/scans/{id}/export.sarif`, dan tombol SARIF di dashboard.
- Nama dan deskripsi 11 kategori ditulis ulang (ID kategori tidak berubah, jadi API tetap kompatibel).
- Katalog bertambah dari 56 menjadi 65 tes.

## 1.6.0

Hasil per kategori (mengikuti alur Website Security Test)
- Katalog 11 kategori dan 56 tes di `engine/katalog.py`. Tiap tes berstatus kritis, peringatan, informasi,
  lulus, atau dilewati. Tes yang tidak berlaku (mis. HSTS pada situs HTTP) atau yang modulnya gagal/dilewati
  tidak pernah ditampilkan sebagai "lulus".
- Skor dan nilai per kategori; kategori yang seluruh tesnya dilewati tidak diberi skor.
- Nilai huruf kini A+ sampai F (A+ untuk skor 97 ke atas). Logika skor dipindah ke `engine/skor.py`.
- Laporan JSON/MD/HTML dan terminal dikelompokkan per kategori; JSON memuat `categories`, `summary.score`, `summary.grade`;
  tiap temuan memuat `category`, `test_id`, `status`.
- Web: panel "Hasil per Kategori" dan endpoint baru `GET /api/scans/{id}/categories`.

Pemeriksaan baru
- Modul Konten Eksternal: host pihak ketiga, SRI pada stylesheet (Google Fonts dikecualikan), iframe tanpa sandbox, `target=_blank` tanpa noopener.
- Modul Perangkat Lunak Web: versi CMS dari meta generator dan parameter `?ver=`, pustaka usang (jQuery < 3.5.0,
  Bootstrap < 3.4.1 / 4.0-4.3.0, AngularJS 1.x), server/runtime EOL (Apache < 2.4, PHP < 8.1, IIS < 10, OpenSSL < 1.1.1).
- Cookie: `SameSite=None` tanpa `Secure`.
- Email: DKIM (selector umum) dan MTA-STS, hanya untuk domain yang mengirim email.
- Mesin pencari: `noindex` (meta dan X-Robots-Tag) serta `Disallow: /` pada halaman utama.
- Cloaking: perbandingan tujuan redirect dan meta robots/canonical antara Browser dan Googlebot.

Dokumentasi
- `docs/PERBANDINGAN.md`: koreksi klaim keliru tentang DiagnoSEO dan tambah daftar padanan serta perbedaannya.

Tes
- 113 menjadi 138 tes.

## 1.5.0

Struktur
- `engine/cek_pasif.py` (856 baris) dipecah menjadi paket `engine/checks/` dengan satu file per topik:
  `http_headers`, `tls`, `cors`, `paths`, `dns_checks`, `forms`, `compliance`, `cloaking`, `seo`.
  `engine/cek_pasif.py` tetap ada sebagai shim kompatibilitas.
- Dokumen baru: `docs/ARSITEKTUR.md` (diagram dan panduan menambah modul) dan `docs/PERBANDINGAN.md`.
- Paket: `pyproject.toml` (perintah `modernscan`), template issue, `CODE_OF_CONDUCT.md`.

Perbaikan akurasi skor
- Satu akar masalah tidak lagi dihukum dua kali: "HTTP tanpa TLS" kini bernilai INFO di modul kepatuhan
  (penalti hanya di modul TLS), dan mixed content hanya dihitung di modul forms.
- Ringkasan CLI konsisten: "N dari TOTAL; INFO ada di laporan".

Pemeriksaan baru
- Referrer-Policy hilang (LOW) dan Permissions-Policy tidak diset (INFO).
- CSP terlalu longgar: wildcard `*`, `https:`, atau `data:` pada script-src/default-src (LOW).

Keamanan
- ZAP via Docker: folder induk privat (0700), hanya subfolder kerja yang writable; tidak lagi `chmod 0o777` pada folder induk.
- Anotasi `nosec` yang beralasan untuk parsing XML Burp (ENTITY sudah ditolak) dan URL tetap DNS-over-HTTPS.
- CI kini menjalankan Bandit (gagal bila ada severity High) dan batas cakupan tes 70%.

Tes
- 61 menjadi 113 tes. Modul keamanan inti kini dites: `app/security.py` 33% menjadi 93%
  (SSRF, DNS campuran publik+internal, rate limit), kontrol akses token, dan batas skor/nilai.
- Cakupan total 72% menjadi 75%.

## 1.4.0

Perbaikan
- Target yang tidak terjangkau ditandai gagal tanpa skor (sebelumnya bisa mendapat nilai A).
- Hasil dengan pemeriksaan gagal/dilewati diberi label "tidak lengkap".
- Hasil sebagian disimpan per modul; batas waktu default 900 detik (`.env` lama yang berisi 300 perlu diubah).
- Proses tool anak ikut dihentikan saat timeout.

Keamanan
- Akses dari perangkat lain wajib token otomatis; akses lokal tetap tanpa login.
- Redirect ke alamat internal diperiksa saat `ALLOW_LOCAL_LAB=false`.
- Docker Compose hanya membuka port ke 127.0.0.1 dan tidak lagi mewajibkan `.env`.

Catatan: fitur login/akun pada riwayat versi lama di bawah sudah tidak ada di edisi lokal.

## 1.3.0

Perbaikan Bug
- `app/scanner.py`: memperbaiki bug duplikasi temuan 2x saat membaca laporan JSON engine (yang sebelumnya membuat jumlah temuan ganda dan pengurangan skor 2x lipat).
- `app/scanner.py` & `app/config.py`: menyelaraskan `--tool-timeout` dengan `SCAN_TIMEOUT_SECONDS` (300 detik) agar mode `Cek Lengkap` tidak terputus sebelum laporan ditulis.
- `static/js/app.js`: mencegah tabel hasil menampilkan "Tidak ditemukan celah" saat scan masih berstatus `MEMINDAI`, serta menampilkan pesan error asli bila scan gagal/timeout.
- `tests/test_api_riwayat.py` & `tests/test_fitur_tim.py`: membersihkan sisa impor `User` dan endpoint login agar seluruh test sesuai versi lokal open-source.
- `run_demo.bat`: menghapus `--reload` untuk stabilitas eksekusi subprocess di Windows.

Fitur Baru
- Modul **Eksposur Indeks Google & Directory Listing** (`check_google_dork_exposure`): mengecek directory listing terbuka (`Index of /`) dan menghasilkan 5 query Google Dork siap pakai per domain.

## 1.1.0

Fitur
- Skor 0-100 dan nilai A-F per scan.
- Perbandingan dengan scan sebelumnya untuk target yang sama (baru, diperbaiki, perubahan skor).
- Ekspor temuan ke CSV (sel yang diawali `=`, `+`, `-`, `@` diamankan).
- Panel login/daftar dan panel domain di dashboard. Hapus domain lewat API dan UI.
- Unduhan laporan memakai token login, jadi laporan milik akun juga bisa diunduh.

Keamanan
- Password minimal 8 karakter.
- Login dan daftar dibatasi lajunya per IP.

## 1.0.1

Perbaikan
- `static/js/app.js`: dua error sintaks yang bikin dashboard tidak jalan.
- `/api/config` error karena salah tulis `app_cfg.app_cfg`.
- Waktu di riwayat bergeser beberapa jam (UTC dikirim tanpa zona).
- Scan yang menggantung saat server mati sekarang ditandai gagal waktu server start.
- Default `SAFE_ACADEMIC_MODE` di `.env.example` disamakan dengan `config.py` (`true`).
- Error 500 pada alamat IPv6 tertentu di cek anti-SSRF.
- Proses scan yang timeout sekarang ditunggu sampai benar-benar mati.

Keamanan
- `/api/config/mode` default mati, kalau dinyalakan hanya bisa dari 127.0.0.1.
- Riwayat dan laporan dibatasi per pemilik.
- Verifikasi domain diblokir dari alamat internal.
- `SECRET_KEY` kosong atau contoh diganti kunci acak.
- Tambah header keamanan (CSP, X-Frame-Options, nosniff), `onclick` inline dihapus.
- Opsi `REQUIRE_DOMAIN_VERIFICATION`.

Fitur
- Hapus riwayat satu per satu dan Hapus Semua.
- Test API baru di `tests/test_api_riwayat.py`.
