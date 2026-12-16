# Pedoman Demo

## Pengaman bawaan
- **Mode Aman** (`SAFE_ACADEMIC_MODE=true`): modul agresif seperti sqlmap dan mode `full` ditolak.
- **Anti-SSRF**: alamat 127.0.0.1 dan jaringan privat ditolak (kecuali `ALLOW_LOCAL_LAB=true`).
- **Tanpa shell**: scan dijalankan dengan `create_subprocess_exec`, input URL divalidasi.
- **Batas**: 10 permintaan per menit per IP, maksimal 3 scan bersamaan.
- **Riwayat**: semua scan dan temuan disimpan di `database/modernscan_web.db`.

## Target yang boleh dipakai
- Website atau server milik sendiri.
- Lab lokal seperti DVWA atau Juice Shop (set `ALLOW_LOCAL_LAB=true`, hanya untuk demo offline).
- Target latihan publik seperti `https://example.com` atau `http://testphp.vulnweb.com` (cek pasif saja).

Jangan scan situs pemerintah, kampus, bank, atau situs orang lain tanpa izin tertulis.

## Urutan demo (sekitar 5 menit)
1. Jalankan `./run_demo.sh`.
2. Buka http://127.0.0.1:8000 dan jelaskan cara kerjanya.
3. Coba target `http://127.0.0.1` saat `ALLOW_LOCAL_LAB=false`. Harusnya ditolak (403).
4. Scan target yang aman, centang pernyataan izin, klik **Mulai Cek**.
5. Tunjukkan tabel temuan, tombol **Solusi**, unduh laporan HTML/JSON.
6. Tunjukkan riwayat, lalu hapus satu riwayat.
