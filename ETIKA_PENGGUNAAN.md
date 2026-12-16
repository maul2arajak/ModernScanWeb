# Etika Penggunaan

1. **Minta izin dulu.** Scan hanya sistem milik sendiri atau yang memberi izin tertulis.
2. **Coba di staging**, bukan production. Modul seperti sqlmap dan nuclei bisa membebani server dan mengisi database dengan data uji.
3. **Jangan eksploitasi lebih jauh.** Cukup buktikan celahnya ada. Jangan ambil data pengguna atau ubah data.
4. **Laporan itu rahasia** karena isinya peta celah. Simpan dengan aman dan bagikan hanya ke pemilik sistem.

## Kalau menemukan celah di situs orang lain
- Jangan dipublikasikan.
- Cari `/.well-known/security.txt` atau kontak keamanan situsnya, lalu lapor secara privat dengan bukti secukupnya.
- Beri waktu untuk memperbaiki (umumnya 90 hari).
- Kalau tidak ada respons, bisa lapor ke BSSN (bssn.go.id).
