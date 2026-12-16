"""Menyiapkan database sementara & .env aman sebelum modul `app` diimpor."""
import os
import sys
import tempfile

_tmp = tempfile.mkdtemp(prefix="modernscan_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["SAFE_ACADEMIC_MODE"] = "false"
os.environ["ALLOW_LOCAL_LAB"] = "true"
os.environ["ALLOW_MODE_SWITCH"] = "true"
os.environ["TESTS_TMP_DIR"] = _tmp
os.environ["MODERNSCAN_OSV"] = "0"  # tes tidak boleh memanggil OSV.dev

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["MODERNSCAN_TOKEN"] = "token-khusus-tes"

from fastapi.testclient import TestClient  # noqa: E402

_original_init = TestClient.__init__


def _local_init(self, app, *args, **kwargs):
    kwargs.setdefault("base_url", "http://127.0.0.1")
    kwargs.setdefault("client", ("127.0.0.1", 50000))
    _original_init(self, app, *args, **kwargs)


TestClient.__init__ = _local_init
