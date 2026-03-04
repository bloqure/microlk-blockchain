@echo off
for /f "tokens=5" %%a in ('netstat -ano ^| findstr :5000 ^| findstr LISTENING') do (
  echo Stopping PID %%a on port 5000
  taskkill /PID %%a /F >nul 2>nul
)
echo Done.
