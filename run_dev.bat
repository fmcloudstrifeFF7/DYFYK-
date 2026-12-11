@echo off
REM ===== D.Y.F.Y.K  -  run without building (needs Python) =====
cd /d "%~dp0"
py -m pip install cryptography 2>nul || python -m pip install cryptography
py dyfyk.py 2>nul || python dyfyk.py
pause
