"""Crawler seluruh situs: halaman internal, halaman login/auth, login terautentikasi, pemeriksaan per halaman.

File         Tugas
-----------  ---------------------------------------------------------------------------
perayap.py   crawl_site: BFS satu situs (batas halaman/kedalaman, tidak keluar situs)
login.py     login_session: login dengan akun uji MILIK SENDIRI, mendeteksi form otomatis
analisis.py  analisis form login, header/CSRF seluruh halaman, cookie sesi, akses tanpa login
modul.py     check_crawler: yang dipanggil runner, merangkai semuanya jadi temuan

Batas keamanan: satu situs saja (host sama, www. diabaikan), redirect ke luar situs ditolak, alamat internal dicek
lewat guard_url, tautan berefek samping (logout/delete) tidak diikuti, hanya GET kecuali submit form login yang
diminta eksplisit. Tidak ada tebak-tebakan password/brute force.
"""

from engine.checks.crawler.login import login_session
from engine.checks.crawler.modul import check_crawler
from engine.checks.crawler.perayap import crawl_site

__all__ = ["check_crawler", "crawl_site", "login_session"]
