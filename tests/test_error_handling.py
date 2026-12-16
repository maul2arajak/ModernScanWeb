from unittest.mock import patch

from engine.checks.errors import check_error_handling
from engine.http_client import Resp


def _jalankan(isi_error):
    def palsu(url, **_):
        return Resp(500, {}, isi_error, url) if "?" in url else Resp(200, {}, "halo", url)

    with patch("engine.checks.errors.fetch_url", palsu):
        return check_error_handling("https://situs.test/")


def test_stack_trace_terdeteksi():
    assert len(_jalankan("Traceback (most recent call last)")["findings"]) == 1


def test_error_umum_aman():
    assert _jalankan("Terjadi kesalahan")["findings"] == []
