# Perbandingan dengan alat lain

ModernScanWeb **bukan pengganti** layanan di bawah. Posisinya: satu alat open source yang berjalan
lokal, menggabungkan cek bawaan dengan tool eksternal (nmap, nuclei, sqlmap, ZAP), berbahasa Indonesia,
dengan skor dan perbandingan antar-scan.

| Area | ModernScanWeb | Internet.nl | MDN HTTP Observatory | DiagnoSEO | ImmuniWeb |
|---|---|---|---|---|---|
| Fokus utama | Audit keamanan terpadu | Standar internet modern (TLS, DNSSEC, email, IPv6) | Header keamanan HTTP | Suite SEO; punya alat Website Security Test | Keamanan, kepatuhan, kerentanan |
| Header keamanan HTTP | Ya (HSTS, CSP, XFO, nosniff, Referrer, Permissions) | Ya | **Ya, paling lengkap** | Ya (Website Security Test) | Ya |
| TLS / sertifikat | Dasar bawaan, mendalam via sslscan/sslyze | **Ya, mendalam** | Tidak | Ya (validitas, kedaluwarsa, protokol lama) | Ya |
| DNSSEC / CAA | Ya | Ya (DNSSEC) | Tidak | Ya | Sebagian |
| SPF / DMARC | Ya, plus DKIM (selector umum) dan MTA-STS | **Ya, plus DKIM/DANE/STARTTLS** | Tidak | Ya (SPF, DMARC) | Sebagian |
| CVE / CMS | Versi usang bawaan (tabel kecil); CVE lengkap lewat nuclei / wpscan | Tidak | Tidak | Deteksi pengungkapan versi | Ya |
| GDPR / PCI DSS | Indikasi awal (regex) | Tidak | Tidak | Indikasi garis besar | Ya |
| SEO on-page | Tidak (hanya eksposur robots/sitemap/noindex) | Tidak | Tidak | **Ya (suite SEO lengkap)** | Tidak |
| Berjalan lokal / self-host | **Ya** | Bisa (open source) | Bisa (open source) | Tidak | Tidak |
| Lisensi | MIT | Open source | MPL 2.0 | Komersial | Komersial |

Catatan kejujuran:
- Kolom Internet.nl dan ImmuniWeb disusun dari pengetahuan umum; cek situs resminya untuk fitur terbaru.
- MDN HTTP Observatory dan DiagnoSEO diperiksa dari halaman publiknya pada Desember 2026 (halaman Website Security Test DiagnoSEO).
- DiagnoSEO adalah suite SEO komersial (ada paket gratis). Versi sebelumnya dokumen ini keliru menyebutnya "bukan alat keamanan"; alat Website Security Test-nya memang mengaudit HTTPS/TLS, header, cookie, file terbuka, SPF/DMARC, dan DNSSEC.
- Pemindaian ModernScanWeb adalah pemeriksaan awal, bukan penetration test. Skor A bukan jaminan aman.

## Padanan dengan Website Security Test DiagnoSEO (v1.7.0)

Sumber: halaman publik dan contoh hasil DiagnoSEO (Desember 2026); isi paket mereka bisa berubah.

Setara atau lebih lengkap di ModernScanWeb: header dan header usang, TLS (redirect, sertifikat, masa berlaku,
protokol, cipher), cookie, SRI, CORS, mixed content, deteksi versi dan pustaka rentan, email terbuka,
enumerasi pengguna WordPress, file sensitif dan directory listing, security.txt dan robots.txt,
SPF/DKIM/DMARC/MTA-STS, CAA, DNSSEC, deteksi WAF/CDN, indikasi GDPR (pelacak) dan PCI DSS, cloaking
Googlebot (kata, tautan, H1), serta skor 0-100 dengan nilai A+ sampai F.

Hanya di ModernScanWeb: tool eksternal (nmap, nuclei, sqlmap, ZAP), perbandingan antar-scan, CLI untuk CI/CD,
ekspor SARIF dan label CWE, mode lokal tanpa batas pemakaian, dan status "dilewati" yang tidak pernah dianggap lulus.

Belum ada, dengan alasan:
- **Pencarian eksposur Google sungguhan.** Butuh API key Google; ModernScanWeb hanya menyiapkan query dork.
- **Proxy premium** (melewati WAF/geo-blocking): layanan pihak ketiga berbayar. `--proxy` hanya untuk proxy milik sendiri.
- **Render JavaScript:** butuh browser headless; sengaja tidak disertakan agar instalasi tetap ringan.
- **Verifikasi kepemilikan situs.** Sengaja tidak dibuat agar alat langsung siap pakai. Probe sensitif tetap
  berada di balik centang izin; gunakan hanya pada sistem milik sendiri atau dengan izin tertulis.
- **Kedalaman probe `.env`/`.git`:** DiagnoSEO tidak mempublikasikan daftar path, sehingga tidak bisa dibandingkan.

## Batasan yang diketahui (roadmap)
- Hanya satu halaman, tanpa crawling dan tanpa render JavaScript.
- Pemeriksaan TLS bawaan dasar; analisis cipher penuh perlu sslscan/sslyze.
- Cek DKIM hanya mencoba selector umum (selector kustom tidak terdeteksi); DANE belum ada.
- Pemetaan CWE bersifat perkiraan terdekat per tes; SARIF memakai lokasi logis (URL), bukan file sumber.
