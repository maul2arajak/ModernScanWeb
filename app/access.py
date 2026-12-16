"""Akses lokal bebas tanpa login; akses dari perangkat lain wajib memakai token otomatis."""

import ipaddress
import os
import secrets
from functools import lru_cache

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse

from app.config import BASE_DIR

COOKIE_NAME = "msw_token"
TOKEN_FILE = BASE_DIR / "database" / ".access_token"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


@lru_cache(maxsize=1)
def get_token() -> str:
    """Dari env MODERNSCAN_TOKEN, file tersimpan, atau dibuat baru."""
    token = os.getenv("MODERNSCAN_TOKEN", "").strip()
    if token:
        return token
    try:
        token = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if token:
            return token
    except OSError:
        pass
    token = secrets.token_urlsafe(24)
    try:
        TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token)
    except OSError:
        pass  # folder tidak bisa ditulis: token hanya berlaku sampai server mati
    return token


def is_local_request(request: Request) -> bool:
    """Lokal = klien loopback, alamat yang diketik juga lokal, dan tidak lewat proxy."""
    if "x-forwarded-for" in request.headers or "forwarded" in request.headers:
        return False
    try:
        ip = ipaddress.ip_address(request.client.host)
    except (AttributeError, ValueError):
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    # Host diperiksa untuk mencegah DNS rebinding dari situs lain di browser yang sama.
    return ip.is_loopback and (request.url.hostname or "") in LOCAL_HOSTS


def _matches(value: str | None) -> bool:
    return bool(value) and secrets.compare_digest(value.encode(), get_token().encode())


async def require_token(request: Request, call_next):
    if is_local_request(request):
        return await call_next(request)
    if _matches(request.query_params.get("token")):
        clean = request.url.remove_query_params("token")
        path = "/" + clean.path.lstrip("/") + (f"?{clean.query}" if clean.query else "")
        response = RedirectResponse(path, status_code=303)
        response.set_cookie(COOKIE_NAME, get_token(), httponly=True, samesite="strict")
        return response
    if _matches(request.cookies.get(COOKIE_NAME)) or _matches(request.headers.get("x-access-token")):
        return await call_next(request)
    return JSONResponse(
        {"detail": "Akses dari perangkat lain perlu token. Buka link bertoken yang tampil di terminal server."},
        status_code=401,
    )
