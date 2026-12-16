#!/usr/bin/env bash
# run_demo.sh: jalankan ModernScanWeb di Kali Linux / Ubuntu / Mac.
# Pemakaian:
#   chmod +x run_demo.sh
#   ./run_demo.sh          -> buka hanya di laptop/VM ini (http://127.0.0.1:8000)
#   ./run_demo.sh --lan    -> bisa dibuka dari host Windows / HP di jaringan sama (0.0.0.0)
set -u
cd "$(dirname "$0")"

PORT="${PORT:-8000}"
MODE="local"
[ "${1:-}" = "--lan" ] && MODE="lan"

echo "============================================================"
echo "  ModernScanWeb - Peluncur Demo"
echo "============================================================"

# 1) Buat virtual environment agar tidak bentrok dengan Python sistem Kali
if [ ! -d "venv" ]; then
  echo "[*] Membuat virtual environment (venv)..."
  python3 -m venv venv || {
    echo "[!] Gagal membuat venv. Jalankan: sudo apt update && sudo apt install -y python3-venv"
    exit 1
  }
fi
# shellcheck disable=SC1091
source venv/bin/activate

# 2) Pasang pustaka Python jika belum ada
if ! python -c "import fastapi" >/dev/null 2>&1; then
  echo "[*] Memasang dependensi Python dari requirements.txt..."
  pip install -q -r requirements.txt
fi

# 3) Salin file .env jika belum ada
if [ ! -f ".env" ]; then
  echo "[*] Menyalin .env.example menjadi .env..."
  cp .env.example .env
fi

mkdir -p database reports

echo
echo "[*] Pengaturan aktif di .env:"
grep -E "^(SAFE_ACADEMIC_MODE|ALLOW_LOCAL_LAB)=" .env | sed "s/^/    /"
echo

if [ "$MODE" = "lan" ]; then
  HOST="0.0.0.0"
  IP=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo "[*] Mode LAN aktif (cocok untuk akses dari Windows Host ke VMware Kali)."
  if [ -n "$IP" ]; then
    TOKEN=$(python -c "from app.access import get_token; print(get_token())")
    echo "[*] Buka di browser: http://$IP:$PORT/?token=$TOKEN"
  fi
else
  HOST="127.0.0.1"
  echo "[*] Mode lokal aktif. Buka di browser Kali: http://127.0.0.1:$PORT"
  echo "    Tips VMware: pakai './run_demo.sh --lan' jika ingin membuka dari browser Windows."
fi

echo "============================================================"
echo

export PORT
exec uvicorn app.main:app --host "$HOST" --port "$PORT"
