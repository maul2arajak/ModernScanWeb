@echo off
title ModernScanWeb - Demo Server
echo ============================================================
echo   ModernScanWeb - Peluncur Demo (Windows)
echo ============================================================

if not exist venv (
    echo [*] Membuat virtual environment...
    python -m venv venv
)

call venv\Scripts\activate.bat

python -c "import fastapi" >nul 2>&1
if errorlevel 1 (
    echo [*] Memasang dependensi Python...
    pip install -r requirements.txt
)

if not exist .env (
    echo [*] Menyalin .env.example menjadi .env...
    copy .env.example .env >nul
)

if not exist database mkdir database
if not exist reports mkdir reports

echo [*] Membuka server di http://127.0.0.1:8000
uvicorn app.main:app --host 127.0.0.1 --port 8000
pause
