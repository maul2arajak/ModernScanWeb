```text
  __  __           _                  ____                  __        __   _     
 |  \/  | ___   __| | ___ _ __ _ __  / ___|  ___ __ _ _ __  \ \      / /__| |__  
 | |\/| |/ _ \ / _` |/ _ \ '__| '_ \ \___ \ / __/ _` | '_ \  \ \ /\ / / _ \ '_ \ 
 | |  | | (_) | (_| |  __/ |  | | | | ___) | (_| (_| | | | |  \ V  V /  __/ |_) |
 |_|  |_|\___/ \__,_|\___|_|  |_| |_||____/ \___\__,_|_| |_|   \_/\_/ \___|_.__/ 
 ================================================================================
                        Alat Cek Keamanan Website
```

# ModernScanWeb v1.7.0 (Open-Source Local Edition)

**ModernScanWeb** adalah alat audit keamanan website berbasis web & terminal (CLI) yang bersifat **open-source** dan dijalankan secara **lokal** (tanpa sistem login/akun). Seluruh mode pemindaian (**Cek Cepat**, **Cek Web**, **SQLMap**, **Cek Lengkap**) dan target lab lokal langsung aktif tanpa perlu setting `.env` manual.

## Apa yang Bisa dan Tidak Bisa Dilakukan
ModernScanWeb adalah **alat bantu pemeriksaan awal**, bukan pengganti pentest atau audit manual. Nilai A atau "tidak ada temuan" **bukan berarti website aman**. Temuan bisa salah (*false positive*) dan kerentanan bisa terlewat. Akurasinya belum diukur terhadap lab uji.

| OWASP Top 10:2025 | Pemeriksaan otomatis | Harus dicek manual |
|---|---|---|
| A01 Broken Access Control | Terbatas: berkas sensitif, token CSRF | Hak akses antar pengguna (IDOR) |
| A02 Security Misconfiguration | Header, cookie, CORS | Akun bawaan, mode debug |
| A03 Software Supply Chain Failures | Versi pustaka/server yang terlihat | Dependensi dan proses build |
| A04 Cryptographic Failures | TLS dan sertifikat | Hash kata sandi, enkripsi data |
| A05 Injection | Hanya lewat tool eksternal | Form dan parameter |
| A06 Insecure Design | Sangat terbatas: header rate limit | Alur bisnis |
| A07 Authentication Failures | Terbatas: atribut cookie | MFA, sesi, percobaan login |
| A08 Software or Data Integrity Failures | Terbatas: SRI | Verifikasi rilis dan pembaruan |
| A09 Security Logging and Alerting Failures | Tidak ada | Log dan peringatan |
| A10 Mishandling of Exceptional Conditions | Terbatas: kebocoran pesan error | Perilaku saat gagal (*fail open*) |

Checklist manual tampil di halaman hasil (belum tersimpan dan belum masuk laporan unduhan).

**Gunakan hanya pada website milik sendiri atau dengan izin tertulis.**

## Fitur Utama
* **Sistem Skor & Nilai (0–100 / A+ sampai F):** Skor keseluruhan dan skor per kategori dihitung otomatis setiap kali pemindaian selesai (`engine/skor.py`).
* **Hasil per 12 Kategori:** koneksi aman & sertifikat (TLS), header perlindungan browser, cookie & sesi, sumber pihak ketiga & proteksi bot (WAF/CDN), jejak perangkat lunak & pustaka rentan (via OSV.dev), berkas sensitif & folder terbuka, anti-pemalsuan email, integritas DNS, indikasi privasi & pembayaran (GDPR/PCI DSS), konsistensi bagi mesin pencari (cloaking), paparan di mesin pencari, dan penanganan error. Tiap temuan diberi label CWE. Tiap tes berstatus **kritis, peringatan, informasi, lulus**, atau **dilewati** (tidak pernah dianggap lulus bila tidak benar-benar diperiksa), lengkap dengan bukti dan saran (`engine/katalog.py`).
* **Perbandingan Otomatis (Diff):** Membandingkan hasil scan terbaru dengan scan sebelumnya pada website yang sama (temuan baru, sudah diperbaiki, dan perubahan skor).
* **Ekspor Laporan Lengkap:** Unduh hasil dalam format **HTML**, **JSON**, **CSV** (aman dari CSV injection), **SARIF 2.1.0** (untuk GitHub Code Scanning dan CI), dan **TXT**.
* **Riwayat Lokal SQLite:** Simpan, buka ulang, hapus satu per satu, atau hapus semua riwayat tanpa perlu server database tambahan.
* **Modular:** pemeriksaan bawaan dipecah per topik di `engine/checks/` (header, TLS, CORS, DNS, dll.). Menambah modul baru cukup satu file.
* **Tanpa Login & Semua Mode Langsung Aktif:** Siap pakai langsung di Kali Linux / Windows.

## Cara Menjalankan di Kali Linux / Ubuntu
```bash
git clone https://github.com/maul2arajak/ModernScanWeb.git
cd ModernScanWeb
chmod +x run_demo.sh modernscan.py install_tools.sh
./run_demo.sh
```
Buka di browser: **`http://127.0.0.1:8000`** *(atau `./run_demo.sh --lan` untuk akses dari browser Windows)*.

## Cara Menjalankan di Windows
Klik dua kali **`run_demo.bat`** lalu buka `http://127.0.0.1:8000`.

## Akses dari Perangkat Lain
Dibuka dari komputer server lewat `http://127.0.0.1:8000`: tanpa login. Dari HP, komputer lain, Docker, atau lewat reverse proxy: buka link `?token=...` yang tampil di terminal (atau `docker compose logs`). Token disimpan di `database/.access_token`; bisa juga ditentukan lewat `MODERNSCAN_TOKEN`. Koneksinya HTTP biasa, jadi jangan dipakai di jaringan yang tidak dipercaya atau dibuka ke internet tanpa HTTPS.

## Docker
`docker compose up --build`, lalu buka link bertoken dari `docker compose logs`. Port default hanya terbuka untuk komputer itu sendiri.

## Tool Eksternal (opsional)
Semua mode aktif sejak awal, tetapi tool seperti nmap, sqlmap, nuclei, dan ZAP harus terpasang sendiri (`./install_tools.sh`). Tool yang tidak ada akan **dilewati** dan hasil diberi label *tidak lengkap*.

## Penelusuran Otomatis
Setiap scan (CLI dan dashboard) menelusuri website sendiri: tautan internal dan `sitemap.xml`, sampai 300 halaman,
kedalaman 5, atau 240 detik. Variasi URL berpola sama (mis. `?id=1`, `?id=2`) diambil maksimal 3. Bila belum semua
halaman tercakup, laporan menyebutkannya. Ubah dengan `--crawl-pages`, `--crawl-depth`, `--crawl-time`.
File `.env` lama yang berisi `SCAN_TIMEOUT_SECONDS=900` perlu diubah menjadi `1800`.

## Tool Tambahan
| Tool | Kegunaan | Jalan otomatis di | Flag |
|---|---|---|---|
| httpx | host hidup, teknologi, judul | fast, web, full, teliti | `--httpx` |
| naabu | port scan cepat, hasilnya diteruskan ke nmap | web, full, teliti | `--naabu` |
| katana | crawl termasuk endpoint di JavaScript | web, full, teliti | `--katana` |
| arjun | parameter tersembunyi | web, full, teliti | `--arjun` |
| dalfox | XSS mendalam | web, full, teliti | `--dalfox` |
| feroxbuster | fuzzing direktori rekursif | bila ffuf tidak ada | `--feroxbuster` |
| schemathesis | uji API dari OpenAPI (default hanya GET) | bila diberi spesifikasi | `--openapi URL/FILE` |
| trufflehog, osv-scanner | secret dan dependensi rentan | `--code PATH` | - |
| syft, grype | SBOM dan kerentanan komponen/container | `--code PATH`, `--image NAMA` | - |

Semua selain httpx, trufflehog, osv-scanner, syft, dan grype butuh `--authorized`.
`--api-all-methods` membuat schemathesis juga mengirim POST/PUT/DELETE; bisa mengubah data, pakai di staging.
trufflehog dijalankan tanpa verifikasi online. osv-scanner dan grype butuh internet.
`--openapi`, `--image`, dan `--code` hanya tersedia di CLI, tidak di dashboard web.

## Batasan
* Ini pemeriksaan awal, bukan penetration test penuh. Verifikasi temuan secara manual.
* Skor A bukan jaminan aman.
* Pemblokiran alamat internal (`ALLOW_LOCAL_LAB=false`) berlaku untuk modul bawaan, belum untuk tool eksternal, dan belum melindungi dari DNS rebinding.
* Gunakan hanya pada sistem milik sendiri atau dengan izin tertulis.

## Struktur Proyek
```text
app/            Server web FastAPI (API, akses token, skor, database)
engine/
  checks/       Pemeriksaan bawaan, satu file per topik
  alat_eksternal.py   Pembungkus nmap, nuclei, sqlmap, ZAP, dll.
  runner.py     CLI dan penjadwal modul
static/         Dashboard (HTML, CSS, JS)
tests/          193 tes (pytest)
docs/           ARSITEKTUR.md dan PERBANDINGAN.md
```
Diagram dan cara menambah pemeriksaan: [`docs/ARSITEKTUR.md`](docs/ARSITEKTUR.md).

## Pemakaian CLI
```bash
pip install -e .
modernscan contoh.com --builtin-only              # hanya pemeriksaan bawaan (pasif)
modernscan contoh.com --authorized -m web         # tambah tool eksternal (wajib izin)
modernscan contoh.com --authorized -m teliti      # LAMA, lebih mendalam: nmap semua port, nikto terverifikasi, wapiti, testssl, nuclei -as, sqlmap level 3
MODERNSCAN_LOGIN_PASS='***' modernscan contoh.com --authorized -m web --login-url /login --login-user akunuji   # scan seluruh situs + area setelah login (akun uji milik sendiri)
modernscan contoh.com --builtin-only --fail-on HIGH   # untuk gerbang CI/CD
```

## Dibandingkan dengan Internet.nl, MDN Observatory, ImmuniWeb, DiagnoSEO
Lihat [`docs/PERBANDINGAN.md`](docs/PERBANDINGAN.md). Singkatnya: alat lokal terpadu yang lebih luas tetapi lebih
dangkal dibanding layanan khusus; bukan pengganti, melainkan pelengkap.

## Berkontribusi
Lihat [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), dan [`SECURITY.md`](SECURITY.md).

## Menjalankan Tes
```bash
pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt
pytest --cov=app --cov=engine
ruff check --select E9,F app engine tests
bandit -q -r app engine -lll
```
