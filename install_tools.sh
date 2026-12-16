#!/usr/bin/env bash
# Memasang tool eksternal opsional untuk ModernScanWeb (Kali/Debian/Ubuntu).
# ModernScanWeb tetap berjalan tanpa tool ini (modul bawaan hanya butuh Python 3.9+).
set -u
echo "[*] Memasang tool via apt (satu per satu; yang tidak tersedia dilewati)"
sudo apt-get update
for p in nmap nikto sqlmap ffuf wafw00f whatweb sslscan subfinder nuclei wpscan dnsrecon dirb; do
  sudo apt-get install -y "$p" >/dev/null 2>&1 && echo "  [OK]   $p" || echo "  [SKIP] $p (tidak ada di repo distro ini)"
done

echo "[*] Tool mode teliti: testssl.sh (nama paket Debian/Ubuntu: testssl.sh, binary: testssl) dan wapiti"
sudo apt-get install -y testssl.sh >/dev/null 2>&1 && echo "  [OK]   testssl.sh" || echo "  [SKIP] testssl.sh -> unduh dari https://testssl.sh"
sudo apt-get install -y wapiti >/dev/null 2>&1 && echo "  [OK]   wapiti" || {
  if command -v pipx >/dev/null 2>&1; then pipx install wapiti3 || true; else python3 -m pip install --user wapiti3 || true; fi; }

echo "[*] semgrep (SAST)"
if command -v pipx >/dev/null 2>&1; then pipx install semgrep || true; else python3 -m pip install --user semgrep || true; fi

echo "[*] sslyze (SSL/TLS deep audit, pelengkap sslscan dengan output JSON)"
if command -v pipx >/dev/null 2>&1; then pipx install sslyze || true; else python3 -m pip install --user sslyze || true; fi

if command -v go >/dev/null 2>&1; then
  echo "[*] nuclei, subfinder, gitleaks via go install (jika belum ada)"
  command -v nuclei    >/dev/null || go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest || true
  command -v subfinder >/dev/null || go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest || true
  command -v gitleaks  >/dev/null || go install github.com/gitleaks/gitleaks/v8@latest || true
  echo "    Pastikan \$(go env GOPATH)/bin ada di PATH"
fi

echo "[*] Tool tambahan (versi dipatok ke yang sudah diuji)"
for p in httpx-toolkit feroxbuster naabu trufflehog arjun libpcap0.8 libpcap-dev; do
  sudo apt-get install -y "$p" >/dev/null 2>&1 && echo "  [OK]   $p" || echo "  [SKIP] $p (tidak ada di repo distro ini)"
done
pasang_py() { command -v "$1" >/dev/null 2>&1 && return; if command -v pipx >/dev/null 2>&1; then pipx install "$2" || true; else python3 -m pip install --user "$2" || true; fi; }
pasang_py arjun arjun==2.2.7
pasang_py schemathesis schemathesis==4.36.2
if command -v go >/dev/null 2>&1; then
  pasang_go() { command -v "$1" >/dev/null 2>&1 || go install "$2" || echo "  [GAGAL] $1"; }
  command -v httpx-toolkit >/dev/null 2>&1 || [ -x "$(go env GOPATH)/bin/httpx" ] || go install github.com/projectdiscovery/httpx/cmd/httpx@v1.7.0 || echo "  [GAGAL] httpx"
  pasang_go katana github.com/projectdiscovery/katana/cmd/katana@v1.1.3
  pasang_go naabu github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.4
  pasang_go dalfox github.com/hahwul/dalfox/v2@v2.11.0
  pasang_go osv-scanner github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.0.2
else
  echo "  [i] Go tidak ada: katana, dalfox, osv-scanner perlu diunduh manual dari halaman rilis GitHub masing-masing"
fi
echo "[i] Jika belum terpasang, unduh binary dari halaman rilis resmi:"
echo "    feroxbuster https://github.com/epi052/feroxbuster/releases"
echo "    trufflehog  https://github.com/trufflesecurity/trufflehog/releases"
echo "    syft        https://github.com/anchore/syft/releases"
echo "    grype       https://github.com/anchore/grype/releases"

echo
echo "[i] Manual: trivy    -> https://trivy.dev/latest/getting-started/installation/"
echo "[i] Manual: Docker   -> https://docs.docker.com/engine/install/  (untuk OWASP ZAP)"
echo "[i] Manual: Burp     -> https://portswigger.net/burp  (REST API hanya di edisi Professional)"
echo "[i] Setelah nuclei terpasang: nuclei -update-templates"

if command -v nikto >/dev/null 2>&1; then
  v=$(nikto -Version 2>/dev/null | awk '/Nikto main/ {print $3}')
  echo "[i] nikto terpasang: versi ${v:-?}. Paket apt biasanya 2.1.5 (tahun 2012, banyak false positive)."
  echo "    Untuk versi terbaru: git clone https://github.com/sullo/nikto && perl nikto/program/nikto.pl -Version"
  echo "    ModernScanWeb memverifikasi silang temuan nikto sehingga false positive 404/soft-404 dibuang otomatis."
fi
