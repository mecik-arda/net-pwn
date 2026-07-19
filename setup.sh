#!/bin/bash
set -e

echo "========================================"
echo "  NETW-PWN - Kurulum"
echo "  Cyberpunk Ag Saldiri Araci"
echo "========================================"
echo

if [ ! -d ".venv" ]; then
    echo "[+] Sanal ortam olusturuluyor..."
    python3 -m venv .venv
else
    echo "[*] Sanal ortam zaten mevcut."
fi

echo "[+] Bagimliliklar yukleniyor..."
.venv/bin/pip install --upgrade pip -q
.venv/bin/pip install -r requirements.txt

echo
echo "========================================"
echo "  Kurulum tamamlandi!"
echo
echo "  Kullanim:"
echo "    source .venv/bin/activate"
echo "    python main.py --help"
echo "    python main.py saldir --list"
echo "========================================"
