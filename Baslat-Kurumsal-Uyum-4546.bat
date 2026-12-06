@echo off
chcp 65001 >nul
cd /d "%~dp0"
where node >nul 2>&1 || (
  echo Node.js bulunamadi. Lutfen Node.js 22+ kurun.
  pause
  exit /b 1
)
set "TEPEGOZ_APP_MODE=kyc"
set "TEPEGOZ_DATA_DIR=%~dp0data-kyc"
set "TEPEGOZ_LOCK_FILE=%~dp0data-kyc\.tepegoz-kyc.lock"
set "PORT=4546"
set "ARGUS_AUTOPILOT=0"
set "ARGUS_NO_AUTOSTART=1"
set "ARGUS_DISABLE_SHORTCUT=1"
if not exist "%~dp0data-kyc" mkdir "%~dp0data-kyc"
echo TEPEGOZ Kurumsal Uyum (KYC): http://127.0.0.1:4546
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:4546"
node server.js
if errorlevel 1 pause
