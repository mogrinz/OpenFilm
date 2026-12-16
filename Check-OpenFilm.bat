@echo off
setlocal
cd /d "%~dp0"
set "report=%~dp0package-check.log"
"runtime\python.exe" -B "app\start.py" --check >"%report%" 2>&1
set "rc=%errorlevel%"
type "%report%"
echo Report saved to "%report%"
if not "%rc%"=="0" echo CHECK FAILED
if /i not "%~1"=="--ci" pause
exit /b %rc%
