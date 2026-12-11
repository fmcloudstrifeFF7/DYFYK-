@echo off
REM ===== D.Y.F.Y.K  -  build a standalone Windows .exe =====
cd /d "%~dp0"
echo Installing build dependencies (pyinstaller + cryptography)...
py -m pip install --upgrade pyinstaller cryptography 2>nul || python -m pip install --upgrade pyinstaller cryptography
echo.
echo Building DYFYK.exe ...
py -m PyInstaller --onefile --noconsole --name DYFYK dyfyk.py 2>nul || python -m PyInstaller --onefile --noconsole --name DYFYK dyfyk.py
echo.
echo ============================================================
echo  Done.  Your app is here:   dist\DYFYK.exe
echo  Double-click it, or drop a keychain .plist beside it first.
echo ============================================================
pause
