@echo off
REM SentraAI - Windows Demo Runner
REM Run this after starting the docker stack

echo ============================================
echo SentraAI - Attack Simulation Demo
echo ============================================
echo.

REM Check if Python is available
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Python not found in PATH
    echo Please install Python 3.8+ from python.org
    pause
    exit /b 1
)

REM Check if requests module is installed
python -c "import requests" >nul 2>&1
if %errorlevel% neq 0 (
    echo Installing requests module...
    pip install requests
    if %errorlevel% neq 0 (
        echo ERROR: Failed to install requests
        pause
        exit /b 1
    )
)

echo Select demo mode:
echo 1. Run ALL attacks (full demo - ~2 min)
echo 2. Run CRITICAL attacks only (quick demo - ~45 sec)
echo 3. Run specific attack (interactive)
echo 4. List available attacks
echo.
set /p choice="Enter choice (1-4): "

if "%choice%"=="1" (
    echo.
    echo Running ALL attacks...
    python test-attacks.py --all --delay 3
) else if "%choice%"=="2" (
    echo.
    echo Running CRITICAL attacks only...
    python test-attacks.py --attacks ssh-brute malware-hash lateral-movement data-exfil ransomware web-exploit --delay 2
) else if "%choice%"=="3" (
    echo.
    python test-attacks.py -i
) else if "%choice%"=="4" (
    echo.
    python test-attacks.py --list
) else (
    echo Invalid choice. Running default demo (Critical attacks)...
    python test-attacks.py --attacks ssh-brute malware-hash lateral-movement data-exfil ransomware web-exploit --delay 2
)

echo.
echo ============================================
echo Demo complete!
echo Open dashboard.html in browser to see results
echo ============================================
pause