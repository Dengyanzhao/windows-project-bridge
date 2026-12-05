@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup-Offline-Terminal.ps1"
set "BRIDGE_SETUP_RESULT=%ERRORLEVEL%"
echo.
pause
exit /b %BRIDGE_SETUP_RESULT%
