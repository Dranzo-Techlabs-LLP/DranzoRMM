@echo off
rem DranzoRMM protection for Windows. Asks Windows for administrator rights, then shows a menu.
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
echo.
echo  DranzoRMM protection for Windows
echo    1  Status  (show settings, change nothing)
echo    2  Apply   (turn protection on)
echo    3  Undo    (restore previous settings)
echo.
choice /c 123 /n /m "Choose 1, 2 or 3: "
set "MODE=Status"
if errorlevel 2 set "MODE=Apply"
if errorlevel 3 set "MODE=Undo"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Protect-Windows.ps1" -Mode %MODE%
echo.
pause
