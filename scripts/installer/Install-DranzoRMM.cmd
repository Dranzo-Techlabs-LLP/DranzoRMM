@echo off
rem Double-click to install the DranzoRMM agent. Windows asks for administrator rights, then the installer asks for its password.
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-DranzoRMM.ps1"
echo.
pause
