@echo off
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

echo [1/3] Installing Python packages...
py -m pip --version >nul 2>nul
if errorlevel 1 py -m ensurepip --upgrade
py -m pip install -r requirements.txt
if errorlevel 1 (
  echo [ERROR] Dependency installation failed.
  echo Check your Python installation and internet connection.
  pause
  exit /b 1
)

echo.
echo [2/3] Checking Chromium...
py -m playwright install chromium
if errorlevel 1 (
  echo [WARNING] Chromium installation failed. Continuing without browser.
  py linka_discovery.py --no-browser
) else (
  echo.
  echo [3/3] Scanning public page and capturing map network requests...
  py linka_discovery.py
)

echo.
if exist "output\report.html" (
  echo Done. Opening HTML report...
  start "" "%CD%\output\report.html"
) else (
  echo Scan finished, but report.html was not created.
)
echo.
pause
endlocal
