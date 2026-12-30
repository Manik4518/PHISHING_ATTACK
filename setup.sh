#!/bin/bash
echo "============================================================"
echo "        PHISHING ATTACK - PROJECT SETUP"
echo "============================================================"
if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] Python 3 is not installed."
  exit 1
fi
chmod +x phishing_attack.py
echo "[+] Python 3 detected: $(python3 --version)"
echo "[+] Project ready. Starting..."
python3 phishing_attack.py
