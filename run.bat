@echo off
chcp 65001 >nul
set PYTHONUTF8=1
setlocal
cd /d "%~dp0"
title Linka API Discovery

echo ============================================
echo          Linka API Discovery
echo ============================================
echo.

where py >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python launcher "py" was not found.
  echo Install Python 3.10+ from https://www.python.org/downloads/
  echo During setup, enable the Python Launcher.
  pause
  exit /b 1
)

echo [1/2] Installing required packages...
py -m pip --version >nul 2>nul
if errorlevel 1 py -m ensurepip --upgrade
py -m pip install -r requirements.txt
if errorlevel 1 (
  echo.
  echo [ERROR] Dependency installation failed.
  echo Check your Python installation and internet connection.
  pause
  exit /b 1
)

echo.
echo [2/2] Checking Chromium for network capture...
py -m playwright install chromium
if errorlevel 1 (
  echo [WARNING] Chromium could not be installed.
  echo The tool will still run, but browser network capture will be disabled.
  set "BROWSER_MODE=--no-browser"
) else (
  set "BROWSER_MODE="
)

echo.
echo Starting interactive CMD interface...
echo.
py linka_discovery.py --interactive %BROWSER_MODE%

echo.
echo Linka API Discovery closed.
pause
endlocal
