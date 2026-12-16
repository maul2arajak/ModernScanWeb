"""trufflehog: cari secret di folder kode dan riwayat git. Verifikasi online DIMATIKAN agar secret tidak dikirim ke mana pun."""

import os
from pathlib import Path

from engine.http_client import mk

from .bantu_file import baris_json, file_sementara
from .jalankan import run_external_tool


def parse_trufflehog(out):
    findings, seen = [], set()
    for d in baris_json(out):
        if not d.get("DetectorName"):
            continue
        data = (d.get("SourceMetadata") or {}).get("Data") or {}
        meta = data.get("Filesystem") or data.get("Git") or {}
        lokasi = f"{meta.get('file', '?')}:{meta.get('line', '?')}"
        if meta.get("commit"):
            lokasi += f" (commit {meta['commit'][:8]})"
        detail = f"trufflehog: potensi secret ({d['DetectorName']}) di {lokasi}"
        if detail not in seen:  # nilai secret (Raw) SENGAJA tidak dibaca
            seen.add(detail)
            findings.append(mk("HIGH", "", detail, "Rotasi secret, hapus dari kode DAN riwayat git, simpan di secret manager."))
    return findings


def run_trufflehog(path, timeout=300):
    hasil = []
    mode = [("Secret Scan (trufflehog)", ["filesystem", path])]
    if os.path.isdir(os.path.join(path, ".git")):
        mode.append(("Git History Secret Scan (trufflehog)", ["git", Path(path).resolve().as_uri()]))
    for nama, sumber in mode:
        with file_sementara(".txt") as kecuali:
            with open(kecuali, "w", encoding="utf-8") as fh:
                fh.write("(^|/)\\.git/\n")  # objek git sudah dicek lewat mode riwayat
            cmd = ["trufflehog", *sumber, "--json", "--no-verification", "--no-update"]
            if sumber[0] == "filesystem":
                cmd += ["--exclude-paths", kecuali]
            hasil.append(run_external_tool(nama, cmd, timeout=timeout, parser=parse_trufflehog, raw=False, ok_codes=(0,),
                                           sensitif=True, hint="Pasang trufflehog: https://github.com/trufflesecurity/trufflehog"))
    return hasil
