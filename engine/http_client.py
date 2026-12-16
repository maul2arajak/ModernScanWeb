"""Pengambil halaman HTTP/HTTPS dan pembungkus hasil temuan."""

import ipaddress
import os
import re
import socket
import time
import ssl
import urllib.error
import urllib.parse
import urllib.request

from engine.config import CONFIG, MAX_BODY, USER_AGENT

# --------------------------------------------------------------------------
# Helper dasar
# --------------------------------------------------------------------------

# Tingkat keyakinan temuan (opsional): seberapa pasti temuan itu benar.
KEYAKINAN_TERVERIFIKASI = "terverifikasi"   # sudah dicek ulang oleh ModernScanWeb (bukan hanya klaim tool)
KEYAKINAN_TOOL = "dari-tool"                # dilaporkan tool dengan bukti, belum dicek ulang
KEYAKINAN_PERLU_CEK = "perlu-verifikasi"    # tool menandai "mungkin"/tidak bisa dipastikan otomatis


def mk(severity, module, detail, fix=None, confidence=None):
    item = {"severity": severity, "module": module, "detail": detail}
    if fix:
        item["fix"] = fix
    if confidence:
        item["confidence"] = confidence
    return item


def result(name, status, t0, output, findings=None):
    return {
        "name": name,
        "status": status,
        "duration": round(time.time() - t0, 2),
        "output": output,
        "findings": findings or [],
    }


def skipped(name, reason):
    return {"name": name, "status": "SKIPPED", "duration": 0.0, "output": reason, "findings": []}


def normalize_target(raw_target: str):
    raw = raw_target.strip()
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Target tidak valid: {raw_target!r}")
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    netloc = parsed.netloc.rsplit("@", 1)[-1]  # buang user:pass@ bila ada
    return host, f"{scheme}://{netloc}", scheme, port


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class Resp:
    def __init__(self, status, headers, body, url):
        self.status = status
        self.headers = headers  # http.client.HTTPMessage (case-insensitive, multi-value)
        self.body = body
        self.url = url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _local_lab_allowed() -> bool:
    return os.getenv("ALLOW_LOCAL_LAB", "true").strip().lower() in ("1", "true", "yes", "on")


def _is_internal(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_global or ip.is_multicast:
            return True
    return False


def guard_url(url: str) -> None:
    """Saat lab lokal dimatikan, tolak alamat internal, termasuk tujuan redirect."""
    if _local_lab_allowed():
        return
    host = urllib.parse.urlparse(url).hostname or ""
    if _is_internal(host):
        raise urllib.error.URLError(f"alamat internal diblokir: {host}")


class _GuardRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        guard_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _insecure_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _read_body(resp):
    return resp.read(MAX_BODY).decode("utf-8", errors="replace")


def fetch_url(url, timeout=10, headers=None, method="GET", follow_redirects=True):
    """Selalu mengembalikan Resp, termasuk untuk status 4xx/5xx."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    handlers = [urllib.request.HTTPSHandler(context=_insecure_ctx())]
    if CONFIG.get("proxy"):
        handlers.append(urllib.request.ProxyHandler({"http": CONFIG["proxy"], "https": CONFIG["proxy"]}))
    handlers.append(_GuardRedirect() if follow_redirects else _NoRedirect())
    guard_url(url)
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return Resp(resp.getcode(), resp.headers, _read_body(resp), resp.geturl())
    except urllib.error.HTTPError as he:
        try:
            body = _read_body(he)
        except Exception:
            body = ""
        finally:
            he.close()
        return Resp(he.code, he.headers, body, he.geturl() or url)
