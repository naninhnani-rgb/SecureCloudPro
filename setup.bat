@echo off
cd /d "%~dp0"
echo === SecureCloud Pro setup ===
if not exist .venv (
  echo Creating virtual environment...
  python -m venv .venv || goto :fail
)
echo Installing packages (needs internet, takes a minute)...
.venv\Scripts\python.exe -m pip install --upgrade pip >nul
.venv\Scripts\python.exe -m pip install -r requirements.txt || goto :fail
if not exist .env (
  copy .env.example .env >nul
  echo.
  echo Created .env - Notepad will open. Put your Gmail address and App Password in it, save, and close.
  notepad .env
)
echo.
echo Setup complete. Double-click run.bat to start the app.
pause
exit /b 0
:fail
echo.
echo SETUP FAILED - copy the error above and send it to Claude.
pause
exit /b 1
