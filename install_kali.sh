#!/usr/bin/env bash
# One-shot setup for Aditya Scan on Kali / Debian / Ubuntu.
# Run from inside the aditya-scan folder:  bash install_kali.sh
set -e
echo "[*] Aditya Scan installer"
if ! command -v python3 >/dev/null 2>&1; then
  echo "[*] Installing python3..."; sudo apt update && sudo apt install -y python3
fi
echo "[*] $(python3 --version)"
if python3 -c "import requests" 2>/dev/null; then
  echo "[*] python3 'requests' already present."
else
  echo "[*] Installing python3 'requests'..."
  sudo apt install -y python3-requests 2>/dev/null || pip install requests --break-system-packages
fi
python3 -c "import requests; print('[*] requests', requests.__version__)"
chmod +x aditya_scan.py
BIN="$HOME/.local/bin"; mkdir -p "$BIN"
ln -sf "$(pwd)/aditya_scan.py" "$BIN/aditya-scan"
echo "[*] Linked:  aditya-scan  ->  $(pwd)/aditya_scan.py"
case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "[!] $BIN is not on PATH. Add to ~/.zshrc or ~/.bashrc:"
     echo "        export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
echo
echo "[+] Done. One command, full scan (recommended):"
echo "      python3 aditya_scan.py https://YOUR-AUTHORIZED-TARGET.com --authorized --deep -o report.html --json report.json"
echo "    then open report.html   (or run 'aditya-scan ...' from any new terminal)"
