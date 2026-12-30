@echo off
cd /d %~dp0
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Install it from https://nodejs.org then run this again.
  pause
  exit /b 1
)
echo Starting Digital Trust Auditor...
echo Open http://localhost:3000 if the browser does not open automatically.
start "" cmd /c "timeout /t 2 >nul && start http://localhost:3000"
node server.js
pause
