@echo off
REM NETWORK PORT SCANNER-DGC
REM Developed by DGC

echo ========================================
echo NETWORK PORT SCANNER-DGC
echo Professional Network Security Tool
echo ========================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python not found
    echo Install Python 3.8+ from python.org
    pause
    exit /b 1
)

REM Install dependencies if needed
if not exist "cve_detector.py" (
    echo Installing dependencies...
    pip install -r requirements.txt --quiet
)

REM Launch GUI
echo Starting GUI...
echo.
python portscanergui.py

if errorlevel 1 (
    echo.
    echo ERROR: Failed to start
    pause
)
