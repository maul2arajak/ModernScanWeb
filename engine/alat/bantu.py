"""Fungsi kecil yang dipakai bersama oleh beberapa parser tool."""

import html
import re


def strip_html(text, limit=600):
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = re.sub(r"\s+", " ", html.unescape(text)).strip()
    return text[:limit]


def map_sev(value, mapping, default="LOW"):
    return mapping.get(str(value).upper(), default)
