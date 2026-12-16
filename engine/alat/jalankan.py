"""Penjalan umum semua tool eksternal: cek terpasang, timeout (hasil parsial tetap disimpan), ukur durasi."""

import re
import shutil
import subprocess
import time

from engine.config import SEVERITY_RANK
from engine.http_client import result, skipped


def run_external_tool(name, cmd, timeout=180, parser=None, raw=True, hint=None, fail_if=None, ok_codes=None, sensitif=False):
    """ok_codes: exit code yang dianggap berhasil (selain itu ERROR). sensitif: output mentah (bisa berisi secret) tidak disimpan.
    fail_if: regex pada output; bila cocok dan exit code != 0, modul ditandai ERROR (bukan 'OK tanpa temuan')."""
    t0 = time.time()
    if shutil.which(cmd[0]) is None:
        hint = hint or "Jalankan ./install_tools.sh untuk memasang."
        return skipped(name, f"Tool '{cmd[0]}' belum terinstal di sistem. {hint}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)
        stdout, stderr = proc.stdout or "", proc.stderr or ""
        combined = (stdout + (("\n" + stderr) if stderr else "")).strip()
        if fail_if and proc.returncode != 0 and re.search(fail_if, combined, re.I):
            return result(name, "ERROR", t0, f"{cmd[0]} gagal dijalankan (exit {proc.returncode}); tool tidak benar-benar memindai.\n{combined[:1500]}")
        if ok_codes is not None and proc.returncode not in ok_codes:
            detail = "" if sensitif else f"\n{combined[-1500:]}"
            return result(name, "ERROR", t0, f"{cmd[0]} gagal (exit {proc.returncode}); hasil tidak lengkap.{detail}")
        findings = []
        if parser:
            try:
                findings = parser(combined if raw else stdout)
            except (ValueError, KeyError, TypeError) as exc:
                detail = "" if sensitif else f"\n{combined[:2000]}"
                return result(name, "ERROR", t0, f"Gagal membaca output {cmd[0]}: {type(exc).__name__}{detail}")
            for f in findings:
                f["module"] = name
        if raw:
            output = (combined or "(Tidak ada output)")[:12000]
        else:
            top = sorted(findings, key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))[:100]
            output = f"{len(findings)} temuan\n" + "\n".join(f"[{f['severity']}] {f['detail']}" for f in top)
        return result(name, "OK", t0, output, findings)
    except subprocess.TimeoutExpired as exc:
        # Simpan output parsial: hasil yang sudah keluar sebelum timeout tidak boleh hilang.
        raw = exc.stdout or b""
        partial = (raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw).strip()
        findings = []
        if parser and partial:
            try:
                findings = parser(partial)
            except (ValueError, KeyError, TypeError, OSError):
                findings = []
            for f in findings:
                f["module"] = name
        msg = f"Eksekusi {cmd[0]} melewati batas waktu ({timeout}s); hasil di bawah PARSIAL."
        return result(name, "ERROR", t0, msg + (f"\n{partial[:6000]}" if partial and not sensitif else ""), findings)
    except Exception as exc:
        return result(name, "ERROR", t0, str(exc))
