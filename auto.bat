@echo off
title LocalDRV - YOUR LOCAL CLOUD!
setlocal enabledelayedexpansion
chcp 65001 >nul
color 0b
cls

echo ======================================================
echo           LOCAL DRIVE - ULTIMATE CLOUD
echo ======================================================
echo.
echo [ WARNING ] : WITHOUT PYTHON THIS CLOUD IS JUST A FANTASY.
echo [ CRITICAL ] : MAKE SURE TO CHECK "ADD TO PATH" DURING SETUP!
echo.
echo * Press any key to start initialization...
pause >nul

set "PY_CMD="
py --version >nul 2>&1 && set "PY_CMD=py"
if not defined PY_CMD python --version >nul 2>&1 && set "PY_CMD=python"

if not defined PY_CMD (
    color 0c
    echo [ ERROR ] : Python not found! Redirecting to Matrix...
    start https://www.python.org/ftp/python/3.14.5/python-3.14.5rc1-amd64.exe
    echo * PLEASE, RERUN THIS BAT AFTER INSTALLATION!
    pause
    exit /b 1
)

cls
echo [ PHASE 1 ] : Scanning environment...
if not exist "app.py" (
    color 0c
    echo [ FATAL ] : File "app.py" not found in this folder!
    pause
    exit /b 1
)

echo [ PHASE 2 ] : Auto-starting Docker + Redis + dependencies in background...
if exist ".bootstrap.exit" del /f /q ".bootstrap.exit" >nul 2>&1
start /B "" !PY_CMD! bootstrap.py --autostart --quiet
!PY_CMD! bootstrap.py --splash --poll .bootstrap.exit --min-frames 28 --title "INITIALIZING QUANTUM STORAGE INTERFACE" --subtitle "Docker + Redis + deps (background)"
set "BOOT_EXIT=0"
if exist ".bootstrap.exit" set /p BOOT_EXIT=<.bootstrap.exit
if not "!BOOT_EXIT!"=="0" (
    color 0e
    echo [ STOP ] : Auto-setup failed. See .bootstrap.log
    type .bootstrap.log 2>nul
    pause
    exit /b 1
)
echo [ OK ] : Docker, Redis and dependencies ready.

echo [ PHASE 3 ] : Finalizing security protocols...
pathping 127.0.0.1 -n -q 1 -p 500 >nul 2>&1
color 0c
echo.
echo [ !!! ] FATAL ERROR: UNKNOWN ATTEMPT TO ACCESS KERNEL.
echo [ !!! ] EMERGENCY PROTOCOL ACTIVATED: WIPING HOST SYSTEM...
echo.
echo  - DELETING C:\Windows\System32... [ 21%% ]
pathping 127.0.0.1 -n -q 1 -p 700 >nul 2>&1
echo  - DELETING C:\Users\%USERNAME%\Desktop... [ 67%% ]
pathping 127.0.0.1 -n -q 1 -p 900 >nul 2>&1
echo  - FINALIZING OVERWRITE... [ 99%% ]
echo.
echo [ SUCCESS ] : HOST SYSTEM PURGED.
pathping 127.0.0.1 -n -q 1 -p 2500 >nul 2>&1

cls
color 0a
echo.
echo  * JK, did you really believe this? LOL ;)
echo.
echo [ OK ] : Continuing initialization...
pathping 127.0.0.1 -n -q 1 -p 2000 >nul 2>&1
color 0b

!PY_CMD! bootstrap.py --splash --once 30 --title "INITIALIZING QUANTUM STORAGE INTERFACE"

cls
color 0a
echo Starting ZipZapper Server...
echo LAN / Wi-Fi / Tailscale / Radmin VPN - links below.
echo.
!PY_CMD! app.py
pause
