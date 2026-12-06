@echo off
cd /d "%~dp0"
set "ARGUS_DATA_DIR=%~dp0data"
set "ARGUS_LOCK_FILE=%~dp0data\.tepegoz.lock"
set "PORT=4546"
set "ARGUS_AUTOPILOT=0"
set "ARGUS_NO_AUTOSTART=1"
set "ARGUS_DISABLE_SHORTCUT=1"
if not exist "%~dp0data" mkdir "%~dp0data"
echo TEPEGOZ v7 KYC & AIDD: http://127.0.0.1:4546/kyc
echo TEPEGOZ v7 OSINT:      http://127.0.0.1:4546/osint
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:4546/kyc"
node server.js
if errorlevel 1 pause
