@echo off
echo ========================================
echo   NETW-PWN - Kurulum
echo   Cyberpunk Ag Saldiri Araci
echo ========================================
echo.

if not exist ".venv\" (
    echo [+] Sanal ortam olusturuluyor...
    python -m venv .venv
) else (
    echo [*] Sanal ortam zaten mevcut.
)

echo [+] Bagimliliklar yukleniyor...
.venv\Scripts\pip install --upgrade pip -q
.venv\Scripts\pip install -r requirements.txt

echo.
echo ========================================
echo   Kurulum tamamlandi!
echo.
echo   Kullanim:
echo     .venv\Scripts\activate
echo     python main.py --help
echo     python main.py saldir --list
echo ========================================
pause
