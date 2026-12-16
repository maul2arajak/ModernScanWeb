"""Baca pengaturan dari file .env (opsional — default langsung siap pakai lokal)."""

import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

APP_NAME = "ModernScanWeb"
APP_VERSION = "1.7.0"

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
REPORTS_ROOT = BASE_DIR / "reports"
DEFAULT_DB_PATH = BASE_DIR / "database" / "modernscan_web.db"


def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DEFAULT_DB_PATH}")

# Default versi lokal & open-source: langsung buka semua mode & izinkan target lokal/lab
SAFE_ACADEMIC_MODE = _env_bool("SAFE_ACADEMIC_MODE", False)
ALLOW_LOCAL_LAB = _env_bool("ALLOW_LOCAL_LAB", True)
ALLOW_MODE_SWITCH = _env_bool("ALLOW_MODE_SWITCH", True)

# Batas antrean dan laju permintaan
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "3"))
SCAN_TIMEOUT_SECONDS = int(os.getenv("SCAN_TIMEOUT_SECONDS", "1800"))
RATE_LIMIT_MAX_REQUESTS = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "30"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
