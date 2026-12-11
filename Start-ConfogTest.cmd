@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    if errorlevel 1 goto failed
)
if not exist ".venv\confogtest-ready" (
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto failed
    type nul > ".venv\confogtest-ready"
)
".venv\Scripts\python.exe" confogtest.py
if errorlevel 1 goto failed
exit /b 0

:failed
echo Setup or launch failed. Install Python 3 for Windows with the py launcher.
pause
exit /b 1
