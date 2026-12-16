"""Menjalankan engine di latar belakang (tanpa shell) dan menyimpan hasilnya ke database."""

import asyncio
import json
import os
import signal
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from app.config import BASE_DIR, MAX_CONCURRENT_SCANS, REPORTS_ROOT, SCAN_TIMEOUT_SECONDS
from app.database import SessionLocal
from app.models import ScanFinding, ScanJob

SCAN_SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
REPORTS_ROOT.mkdir(parents=True, exist_ok=True)


def _extract_findings_from_json(json_path: Path) -> list[dict]:
    """Baca daftar temuan dari laporan JSON engine tanpa duplikasi."""
    if not json_path.exists():
        return []
    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []

    findings = []
    seen = set()
    targets = data.get("targets", [data]) if isinstance(data, dict) else []
    for target_entry in targets:
        if not isinstance(target_entry, dict):
            continue
        raw_items = target_entry.get("findings")
        if not isinstance(raw_items, list) or not raw_items:
            raw_items = []
            for mod_key in ("modules", "results"):
                for mod in target_entry.get(mod_key, []):
                    if isinstance(mod, dict):
                        raw_items.extend(mod.get("findings", []))
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            key = (
                str(item.get("severity", "INFO")).upper(),
                str(item.get("module", "")),
                str(item.get("detail", "")),
            )
            if key not in seen:
                seen.add(key)
                findings.append(item)
    return findings


def _coverage_gaps(json_path: Path) -> list[str]:
    """Daftar pemeriksaan yang gagal/dilewati, agar hasil tidak dianggap lengkap."""
    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
        modules = data.get("modules", [])
    except (OSError, ValueError, AttributeError):
        return []
    gaps = []
    for mod in modules:
        if not isinstance(mod, dict):
            continue
        status = mod.get("status")
        if status in ("ERROR", "SKIPPED"):
            label = "gagal" if status == "ERROR" else "dilewati"
            gaps.append(f"{mod.get('name', '?')} ({label})")
        code = mod.get("http_status")
        if isinstance(code, int) and code >= 400:
            gaps.append(f"Halaman utama membalas HTTP {code} (mungkin diblokir atau salah alamat)")
    return gaps


async def _kill_tree(process) -> None:
    """Matikan engine beserta tool anaknya (nmap, sqlmap, dll)."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    try:
        await process.wait()
    except Exception:
        pass


async def run_scan_job(
    job_id: str,
    target: str,
    mode: str,
    builtin_only: bool,
    authorized: bool,
    no_dns: bool,
):
    """Jalankan satu scan di latar belakang."""
    job_report_dir = REPORTS_ROOT / job_id
    job_report_dir.mkdir(parents=True, exist_ok=True)

    async with SCAN_SEMAPHORE:
        db = SessionLocal()
        try:
            job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
            if not job:
                return
            job.status = "running"
            job.started_at = datetime.now(timezone.utc)
            db.commit()
        finally:
            db.close()

        # Mode teliti memang lama: batas waktu jauh lebih longgar daripada mode lain.
        if mode == "teliti":
            batas_scan, tool_timeout = max(SCAN_TIMEOUT_SECONDS, 7200), "1200"
        else:
            batas_scan = SCAN_TIMEOUT_SECONDS
            tool_timeout = str(max(45, min(120, SCAN_TIMEOUT_SECONDS // 3)))
        cmd = [
            sys.executable,
            str(BASE_DIR / "modernscan.py"),
            target,
            "-m",
            mode,
            "-f",
            "all",
            "--tool-timeout",
            tool_timeout,
            "-o",
            str(job_report_dir),
        ]
        if builtin_only:
            cmd.append("--builtin-only")
        if authorized:
            cmd.append("--authorized")
        if no_dns:
            cmd.append("--no-dns")

        status = "failed"
        return_code = None
        stdout_text = ""
        stderr_text = ""

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(BASE_DIR),
                start_new_session=os.name != "nt",
            )
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=batas_scan
            )
            return_code = process.returncode
            stdout_text = stdout.decode("utf-8", errors="replace")
            stderr_text = stderr.decode("utf-8", errors="replace")
            status = "completed" if return_code == 0 else "failed"
            if return_code == 2:
                stderr_text = ("Target tidak terjangkau, jadi tidak diberi skor. "
                               "Periksa alamat, koneksi, atau firewall.\n" + stderr_text).strip()
        except asyncio.TimeoutError:
            await _kill_tree(process)
            status = "timeout"
            stderr_text = f"Pemindaian melebihi batas waktu {batas_scan} detik."
        except asyncio.CancelledError:
            await _kill_tree(process)
            raise
        except Exception as exc:
            status = "failed"
            stderr_text = str(exc)

        json_files = sorted(job_report_dir.glob("report_*.json")) or sorted(job_report_dir.glob("partial.json"))
        html_files = sorted(job_report_dir.glob("*.html"))
        json_path = json_files[0] if json_files else None
        html_path = html_files[0] if html_files else None

        parsed_findings = _extract_findings_from_json(json_path) if json_path else []
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        db = SessionLocal()
        try:
            job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
            if not job:
                return

            for item in parsed_findings:
                sev = str(item.get("severity", "INFO")).upper()
                if sev not in counts:
                    sev = "INFO"
                counts[sev] += 1
                db.add(
                    ScanFinding(
                        job_id=job_id,
                        severity=sev,
                        module=str(item.get("module", "ModernScanWeb"))[:120],
                        detail=str(item.get("detail", "")),
                        recommendation=item.get("fix"),
                    )
                )

            job.status = status
            job.return_code = return_code
            job.incomplete_modules = json.dumps(_coverage_gaps(json_path) if json_path else [])
            job.raw_output = stdout_text
            job.error_output = stderr_text
            job.report_json_path = str(json_path) if json_path else None
            job.report_html_path = str(html_path) if html_path else None
            job.total_findings = sum(counts.values())
            job.critical_count = counts["CRITICAL"]
            job.high_count = counts["HIGH"]
            job.medium_count = counts["MEDIUM"]
            job.low_count = counts["LOW"]
            job.info_count = counts["INFO"]
            job.finished_at = datetime.now(timezone.utc)
            db.commit()
        finally:
            db.close()
