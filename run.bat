@echo off
chcp 65001 >nul
set PYTHONUTF8=1
setlocal
cd /d "%~dp0"
title Linka API Discovery

set "SETUP_LOG=%TEMP%\linka_setup.log"
set "BROWSER_MODE="

echo [1/2] Checking Python packages...
py -m pip --version >nul 2>nul
if errorlevel 1 (
  py -m ensurepip --upgrade > "%SETUP_LOG%" 2>&1
  if errorlevel 1 goto :pip_error
)
py -m pip install -r requirements.txt > "%SETUP_LOG%" 2>&1
if errorlevel 1 goto :pip_error

echo [2/2] Checking Chromium...
py -c "from pathlib import Path; from playwright.sync_api import sync_playwright; p=sync_playwright().start(); ok=Path(p.chromium.executable_path).exists(); p.stop(); raise SystemExit(0 if ok else 1)" >nul 2>nul
if errorlevel 1 (
  echo Chromium is not installed. Attempting setup...
  py -m playwright install chromium > "%SETUP_LOG%" 2>&1
  if errorlevel 1 (
    echo [WARNING] Chromium installation failed. Browser capture will be disabled.
    echo Setup details: %SETUP_LOG%
    set "BROWSER_MODE=--no-browser"
  )
)

cls
py linka_discovery.py --interactive %BROWSER_MODE%

echo.
echo Linka API Discovery closed.
pause
endlocal
exit /b 0

:pip_error
echo.
echo [ERROR] Dependency installation failed.
echo Check the setup log: %SETUP_LOG%
pause
endlocal
exit /b 1
