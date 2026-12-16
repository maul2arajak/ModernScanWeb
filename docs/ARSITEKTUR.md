# Arsitektur ModernScanWeb

Proyek dibagi tiga lapis supaya mudah dijelaskan satu per satu.

```mermaid
flowchart LR
    B[Browser: static/] -->|REST| A[app/ FastAPI]
    CLI[modernscan.py CLI] --> E
    A -->|subprocess| E[engine/runner.py alur utama]
    E --> C[engine/checks/ pemeriksaan bawaan]
    E --> T[engine/alat/ satu file per tool: nmap, nuclei, sqlmap, ZAP]
    E --> R[engine/laporan.py HTML / JSON / MD]
    A --> D[(SQLite)]
    E --> K[engine/katalog.py 11 kategori, status tes]
    K --> SK[engine/skor.py skor 0-100, A+ sampai F]
    A --> SK
```

## 1. `app/` – server web (FastAPI)

| File | Tugas |
|---|---|
| `main.py` | Menyusun aplikasi, header keamanan, banner |
| `access.py` | Akses lokal tanpa login, perangkat lain wajib token |
| `security.py` | Validasi target (anti SSRF) dan rate limit |
| `routes/scans.py` | API mulai scan, riwayat, bandingkan, ekspor, hapus |
| `scanner.py` | Menjalankan engine sebagai proses anak, timeout, hasil sebagian |
| `scoring.py` | Pintu masuk ke `engine/skor.py` (skor 0-100, nilai A+ sampai F) |
| `models.py`, `database.py`, `schemas.py` | Data dan penyimpanan SQLite |

## 2. `engine/` – mesin audit (bisa dipakai tanpa web)

| File | Tugas |
|---|---|
| `runner.py` | **Alur utama**: target -> fase 1 (modul bawaan) -> fase 2 (tool eksternal) -> laporan |
| `cli_argumen.py` | Semua argumen baris perintah |
| `daftar_tugas.py` | Modul/tool apa yang dijalankan (bawaan, eksternal, audit offline) dan syarat `--authorized` |
| `eksekusi.py` | Menjalankan tugas paralel dan menyimpan hasil sementara (`partial.json`) |
| `checks/` | **Pemeriksaan bawaan, satu file per topik** (lihat tabel di bawah) |
| `alat/` | **Tool eksternal, satu file per tool** (lihat tabel di bawah) |
| `alat_eksternal.py` | Pintu kompatibilitas lama; meneruskan ke `alat/` |
| `http_client.py` | HTTP client dengan penjaga SSRF dan redirect |
| `katalog.py` | **11 kategori dan daftar tes**: mengelompokkan temuan, menentukan status tiap tes (kritis/peringatan/informasi/lulus/dilewati), skor per kategori |
| `skor.py` | Skor 0-100 dan nilai A+ sampai F (dipakai engine dan API) |
| `laporan.py`, `panduan_solusi.py` | Laporan (JSON/MD/HTML, per kategori), rekap durasi per tool, dan panduan perbaikan |

### Paket `engine/alat/` (satu file = satu tool)

| File | Tool | Isi |
|---|---|---|
| `jalankan.py` | semua | `run_external_tool`: cek terpasang, timeout (hasil parsial disimpan), ukur durasi |
| `verifikasi.py` | (bersama) | `Verifikator`: cek ulang path ke server, buang false positive 404/soft-404 |
| `nikto.py` | nikto | Parser output teks + severity + verifikasi silang |
| `testssl.py` | testssl.sh | Audit TLS paling teliti, noise cipher disaring |
| `wapiti.py` | wapiti | Scanner injeksi black-box (SQLi, XSS, XXE, SSRF, ...) |
| `nmap.py` | nmap | Parser XML (metode deteksi, TLS, sertifikat, script vuln) + parser teks lama; tarpit/`tcpwrapped` = INFO |
| `nuclei.py` | nuclei | Parser JSONL |
| `sqlmap.py` | sqlmap | Parser dan penjalan |
| `sslscan.py`, `sslyze.py` | sslscan, sslyze | Audit TLS |
| `subfinder.py`, `dnsrecon.py`, `wpscan.py` | subfinder, dnsrecon, wpscan | Subdomain, zone transfer, WordPress |
| `ffuf.py` | ffuf | Pemilihan wordlist |
| `zap.py`, `burp.py` | ZAP (Docker), Burp Suite | Baseline scan, impor XML, REST API |
| `trivy.py`, `semgrep.py`, `gitleaks.py` | trivy, semgrep, gitleaks | Audit kode: dependensi, SAST, secret |

### Paket `engine/checks/`

| Modul | Fungsi | Topik |
|---|---|---|
| `http_headers.py` | `check_http_basics` | Header keamanan, cookie, teknologi, SRI |
| `tls.py` | `check_ssl_tls` | Sertifikat, TLS 1.0/1.1, redirect ke HTTPS |
| `cors.py` | `check_cors_methods` | Refleksi Origin, metode TRACE/PUT/DELETE |
| `external.py` | `check_external_content` | Host pihak ketiga, SRI stylesheet, iframe tanpa sandbox, `target=_blank` |
| `software.py` | `check_software_versions` | Versi CMS yang terungkap, pustaka JS usang (jQuery/Bootstrap/AngularJS), server/PHP/OpenSSL yang sudah EOL |
| `paths.py` | `check_sensitive_paths` | `.env`, `.git`, dump SQL, phpinfo, dll. |
| `dns_checks.py` | `check_email_dns`, `check_dnssec_caa` | SPF, DMARC, DNSSEC, CAA, NS |
| `forms.py` | `check_forms_mixed_ratelimit` | CSRF form, mixed content, rate limit |
| `compliance.py` | `check_compliance_indicators` | Indikasi GDPR / PCI DSS |
| `cloaking.py` | `check_cloaking_googlebot` | Browser vs Googlebot |
| `seo.py` | `check_search_exposure`, `check_google_dork_exposure` | robots, sitemap, directory listing |
| `crawler/` | `check_crawler` | Crawl seluruh situs, halaman login, login terautentikasi, cookie sesi, akses tanpa login (`perayap.py`, `login.py`, `analisis.py`, `modul.py`) |

## Cara menambah pemeriksaan baru
1. Buat `engine/checks/nama.py` berisi fungsi `check_xxx(...)` yang mengembalikan `result(...)`.
2. Daftarkan di `engine/checks/__init__.py` dan `build_builtin_tasks` (`engine/daftar_tugas.py`).
3. Tambahkan konstanta `M_XXX` di `engine/config.py` dan tes di `tests/`.

## Prinsip skor
Satu akar masalah hanya boleh dihukum **sekali**. Bila dua modul melihat gejala yang sama,
satu modul memberi penalti dan yang lain memberi INFO (contoh: HTTP tanpa TLS).


## Menambah tes ke katalog kategori

Tes tidak menjalankan pemeriksaan sendiri; ia mengenali hasil modul. Cukup tambah satu baris `Tes(...)` di
`engine/katalog.py`: id, kategori, judul, modul sumber, dan `pola` (regex pada teks temuan yang menandakan masalah).
Bila tidak ada temuan yang cocok dan modul berhasil jalan, tes berstatus **lulus**. Bila tes hanya relevan pada
kondisi tertentu (mis. HSTS hanya untuk HTTPS), isi `syarat_output` agar tidak pernah "lulus palsu". Temuan dari
tool eksternal (nmap, nuclei, dll.) otomatis masuk kategori "Pemindaian Lanjutan".
