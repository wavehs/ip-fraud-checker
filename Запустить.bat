@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed or not in PATH.
  echo Install it from https://nodejs.org (version 18 or newer), then run again.
  echo.
  pause
  exit /b 1
)

node server.js

if errorlevel 1 (
  echo.
  echo Server exited with an error.
)
pause
endlocal
