"""Shim kompatibilitas: kode lama yang mengimpor engine.cek_pasif tetap jalan.

Implementasi sebenarnya ada di paket engine.checks (satu file per topik).
"""

from engine.checks import *  # noqa: F401,F403
from engine.checks import __all__  # noqa: F401
