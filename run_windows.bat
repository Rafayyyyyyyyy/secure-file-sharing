@echo off
REM SecureShare - one-click start for Windows (works offline)
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py -3) || (set PY=python)
if not exist .venv\Scripts\python.exe (
  echo Creating virtual environment...
  %PY% -m venv .venv
  if errorlevel 1 ( echo Could not create the environment. Is Python 3.10+ installed and on PATH? & pause & exit /b 1 )
)
.venv\Scripts\python.exe -c "import flask, cryptography" 2>nul
if errorlevel 1 (
  echo Installing Flask and cryptography from the bundled wheels folder - no internet needed...
  .venv\Scripts\python.exe -m pip install --disable-pip-version-check --no-index --find-links wheels -r requirements.txt colorama
  if errorlevel 1 (
    echo Offline install failed, trying the internet...
    .venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements.txt
  )
)
.venv\Scripts\python.exe app.py %*
pause
