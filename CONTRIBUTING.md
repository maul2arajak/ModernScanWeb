# Berkontribusi

1. Fork, lalu buat branch baru.
2. Pasang dependensi: `pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt`
3. Tambahkan tes untuk perubahan Anda, lalu jalankan `pytest` dan `ruff check --select E9,F app engine tests`.
4. Kirim pull request dengan penjelasan singkat.

Jangan sertakan hasil scan, token, atau data target nyata.
