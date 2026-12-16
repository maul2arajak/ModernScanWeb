"""Menjalankan daftar tugas secara paralel dan menyimpan hasil sementara agar tidak hilang saat scan dihentikan."""

import concurrent.futures
import json
import os

from engine.laporan import Color


def execute(tasks, threads, on_result=None):
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        future_to_key = {pool.submit(fn): key for key, fn in tasks}
        for fut in concurrent.futures.as_completed(future_to_key):
            key = future_to_key[fut]
            try:
                results[key] = fut.result()
            except Exception as exc:  # satu modul gagal tidak boleh menjatuhkan seluruh scan
                results[key] = {"name": key, "status": "ERROR", "duration": 0.0,
                                "output": f"{type(exc).__name__}: {exc}", "findings": []}
            r = results[key]
            col = Color.GREEN if r["status"] == "OK" else Color.YELLOW if r["status"] == "SKIPPED" else Color.RED
            print(f"  {col}[{r['status']:<7}]{Color.RESET} {r['name']} {Color.DIM}({r.get('duration', 0)}s){Color.RESET}")
            if on_result:
                on_result(r)
    return [results[k] for k, _ in tasks]


PARTIAL_NAME = "partial.json"


def partial_saver(reports_dir):
    """Simpan hasil tiap modul selesai, supaya tidak hilang bila scan dihentikan karena timeout."""
    done = []
    path = os.path.join(reports_dir, PARTIAL_NAME)

    def save(module_result):
        done.append(module_result)
        findings = [f for m in done for f in m.get("findings", [])]
        try:
            os.makedirs(reports_dir, exist_ok=True)
            with open(path + ".tmp", "w", encoding="utf-8") as fh:
                json.dump({"findings": findings, "modules": done}, fh, ensure_ascii=False)
            os.replace(path + ".tmp", path)
        except OSError:
            pass  # hasil sementara hanya cadangan

    return save
