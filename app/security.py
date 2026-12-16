"""Validasi target dan pembatas laju permintaan (versi lokal tanpa login)."""

import ipaddress
import re
import socket
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

from fastapi import HTTPException, Request

import app.config as app_cfg

DOMAIN_OR_URL_RE = re.compile(
    r"^(https?://)?[a-zA-Z0-9.-]+(:\d+)?(/[a-zA-Z0-9._~:/?#\[\]@!$&()*+,;=%-]*)?$"
)

_rate_buckets: dict[str, deque] = defaultdict(deque)


def enforce_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    bucket = _rate_buckets[client_ip]
    while bucket and now - bucket[0] > app_cfg.RATE_LIMIT_WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= app_cfg.RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(
            status_code=429,
            detail=f"Terlalu banyak permintaan. Maksimal {app_cfg.RATE_LIMIT_MAX_REQUESTS} scan per {app_cfg.RATE_LIMIT_WINDOW_SECONDS} detik.",
        )
    bucket.append(now)


def extract_hostname(raw_target: str) -> str:
    parsed = urlparse(raw_target if "://" in raw_target else f"http://{raw_target}")
    return (parsed.hostname or "").lower().strip(".")


def _is_local_ip(addr: str) -> bool:
    """Cek apakah alamat IP termasuk lokal/privat (termasuk IPv6 dengan zone ID)."""
    clean = addr.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(clean)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


def validate_target(raw_target: str) -> str:
    """Memeriksa format URL/domain sebelum dikirim ke mesin audit."""
    target = raw_target.strip()
    if not target or len(target) > 255 or not DOMAIN_OR_URL_RE.match(target):
        raise HTTPException(status_code=400, detail="Format URL atau domain tidak valid.")

    if target.startswith("-"):
        raise HTTPException(status_code=400, detail="Target tidak boleh diawali karakter '-'.")

    try:
        _ = urlparse(target if "://" in target else f"//{target}").port  # ValueError bila > 65535
    except ValueError:
        raise HTTPException(status_code=400, detail="Nomor port tidak valid.") from None

    hostname = extract_hostname(target)
    if not hostname:
        raise HTTPException(status_code=400, detail="Nama domain/host tidak ditemukan.")

    try:
        addr_info = socket.getaddrinfo(hostname, None)
        for info in addr_info:
            if _is_local_ip(info[4][0]) and not app_cfg.ALLOW_LOCAL_LAB:
                raise HTTPException(
                    status_code=403,
                    detail="Target lokal/privat diblokir. Aktifkan ALLOW_LOCAL_LAB=true di .env untuk lab lokal.",
                )
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="Domain tidak dapat ditemukan melalui DNS.")

    return target
