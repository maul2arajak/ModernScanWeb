"""Server FastAPI: daftar rute, tampilkan dashboard, cetak banner saat start."""

from contextlib import asynccontextmanager
import os
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import app.config as app_cfg
from app.access import get_token, require_token
from app.config import APP_NAME, APP_VERSION, STATIC_DIR
from app.database import SessionLocal, init_db
from app.models import ScanJob
from app.routes import scans

ASCII_ART = r"""
  __  __           _                  ____                  __        __   _     
 |  \/  | ___   __| | ___ _ __ _ __  / ___|  ___ __ _ _ __  \ \      / /__| |__  
 | |\/| |/ _ \ / _` |/ _ \ '__| '_ \ \___ \ / __/ _` | '_ \  \ \ /\ / / _ \ '_ \ 
 | |  | | (_) | (_| |  __/ |  | | | | ___) | (_| (_| | | | |  \ V  V /  __/ |_) |
 |_|  |_|\___/ \__,_|\___|_|  |_| |_||____/ \___\__,_|_| |_|   \_/\_/ \___|_.__/ 
 ================================================================================"""


def _banner() -> str:
    mode_label = (
        "MODE PASIF (Hanya Cek Bawaan)"
        if app_cfg.SAFE_ACADEMIC_MODE
        else "SEMUA MODE AKTIF (Lokal / Lab Penuh)"
    )
    lines = [
        ASCII_ART,
        "                        Alat Cek Keamanan Website",
        f"  [ {APP_NAME} v{APP_VERSION}  |  {mode_label} ]",
    ]
    return "\n".join(lines) + "\n"


def _mark_stale_jobs() -> int:
    """Scan yang masih queued/running saat server mati tidak akan selesai, jadi ditandai gagal."""
    db = SessionLocal()
    try:
        stale = db.query(ScanJob).filter(ScanJob.status.in_(("queued", "running"))).all()
        for job in stale:
            job.status = "failed"
            job.error_output = (job.error_output or "") + "Server dimulai ulang sebelum pemindaian selesai."
            job.finished_at = datetime.now(timezone.utc)
        db.commit()
        return len(stale)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    stale = _mark_stale_jobs()
    print(_banner())
    port = os.getenv("PORT", "8000")
    print(f"  Komputer ini       : http://127.0.0.1:{port}  (tanpa token)")
    print(f"  Perangkat lain/Docker: http://<IP-server>:{port}/?token={get_token()}\n")
    if stale:
        print(f"  [i] {stale} pemindaian yang menggantung ditandai gagal.\n")
    yield


app = FastAPI(title=f"{APP_NAME} v{APP_VERSION}", lifespan=lifespan)


app.middleware("http")(require_token)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    )
    return response


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.include_router(scans.router)


@app.get("/")
def serve_home():
    """Halaman dashboard."""
    return FileResponse(STATIC_DIR / "index.html")


def _config_payload() -> dict:
    return {
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "safe_academic_mode": app_cfg.SAFE_ACADEMIC_MODE,
        "allow_local_lab": app_cfg.ALLOW_LOCAL_LAB,
        "allow_mode_switch": app_cfg.ALLOW_MODE_SWITCH,
    }


class ModeUpdateRequest(BaseModel):
    safe_academic_mode: bool


@app.post("/api/config/mode")
def update_mode(req: ModeUpdateRequest):
    """Ganti mode pasif/penuh secara langsung tanpa restart server."""
    if not app_cfg.ALLOW_MODE_SWITCH:
        raise HTTPException(status_code=403, detail="Ganti mode dinonaktifkan.")
    app_cfg.SAFE_ACADEMIC_MODE = bool(req.safe_academic_mode)
    return _config_payload()


@app.get("/api/config")
def get_config():
    """Status mode untuk frontend."""
    return _config_payload()
