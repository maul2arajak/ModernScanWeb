"""File sementara untuk tool yang menulis hasilnya ke file."""

import contextlib
import os
import tempfile


@contextlib.contextmanager
def file_sementara(akhiran=".json"):
    """Path file di folder sementara (file belum dibuat); folder dihapus setelah selesai."""
    with tempfile.TemporaryDirectory(prefix="modernscan_") as d:
        yield os.path.join(d, "hasil" + akhiran)


def baca(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def baris_json(teks):
    """Objek JSON dari output JSONL; baris lain (log/banner) dilewati."""
    import json
    for line in teks.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except ValueError:
                continue
