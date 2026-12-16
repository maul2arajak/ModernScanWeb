"""katana: crawler yang juga membaca endpoint di file JavaScript. URL temuannya diteruskan ke dalfox, arjun, sqlmap, nuclei."""

import re
from urllib.parse import urlparse

from engine.http_client import mk

from .bantu_file import baris_json
from .jalankan import run_external_tool

NAMA = "JavaScript-aware Crawl (katana)"
# Sama seperti crawler bawaan: jangan ikuti tautan yang bisa mengakhiri sesi atau menghapus data.
LEWATI = r"log-?out|sign-?out|delete|remove|destroy"
_STATIS = re.compile(r"\.(png|jpe?g|gif|svg|webp|ico|css|js|map|woff2?|ttf|pdf|zip|gz|mp4|mp3)$", re.I)


def url_dari_katana(out, base_url):
    situs = urlparse(base_url).netloc.lower()
    urls = []
    for d in baris_json(out):
        url = (d.get("request") or {}).get("endpoint", "")
        u = urlparse(url)
        status = (d.get("response") or {}).get("status_code", 200)
        if u.netloc.lower() != situs or _STATIS.search(u.path) or re.search(LEWATI, u.path, re.I) or status == 404:
            continue
        urls.append(url)
    return list(dict.fromkeys(urls))[:200]


def run_katana_module(base_url, timeout=300, headers=None, proxy=None, kedalaman=3):
    cmd = ["katana", "-u", base_url, "-jsonl", "-silent", "-jc", "-d", str(kedalaman), "-fs", "fqdn", "-cos", LEWATI,
           "-ct", f"{max(30, timeout - 20)}s", "-rl", "50", "-or", "-ob", "-disable-update-check"]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    if proxy:
        cmd += ["-proxy", proxy]
    urls = []

    def parser(out):
        urls.extend(url_dari_katana(out, base_url))
        return [mk("INFO", "", f"katana menemukan {len(urls)} URL/endpoint (termasuk dari JavaScript)")] if urls else []

    r = run_external_tool(NAMA, cmd, timeout=timeout, parser=parser, raw=False)
    r["crawled_urls"] = urls
    return r
