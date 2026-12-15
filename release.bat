@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ============================================
echo   NetDebugger - one-step release
echo   build, then publish, then git commit + push
echo ============================================

rem --- Locate Python: local paths first, then py launcher, then PATH ---
set "PY="
for %%P in ("C:\Users\wuergou\AppData\Local\Programs\Python\Python38\python.exe" "C:\Users\mi\AppData\Local\Programs\Python\Python39\python.exe" "C:\Python314\python.exe") do if not defined PY if exist "%%~P" set "PY=%%~P"
if not defined PY (
  for /f "usebackq delims=" %%P in (`py -3 -c "import sys;print(sys.executable)" 2^>nul`) do set "PY=%%P"
)
if not defined PY (
  for /f "usebackq delims=" %%P in (`python -c "import sys;print(sys.executable)" 2^>nul`) do set "PY=%%P"
)
if not defined PY (
  echo [ERROR] Python not found.
  pause
  exit /b 1
)
for %%D in ("%PY%") do set "PYDIR=%%~dpD"
echo Python : %PY%
echo.

set "VER="
"%PY%" -c "import publish_release; open('_ver.tmp','w').write(publish_release.read_version())"
if exist "_ver.tmp" (
    set /p VER=<_ver.tmp
    del /q "_ver.tmp"
)
echo Current version: !VER!
echo.

if not exist "%PYDIR%Scripts\pyinstaller.exe" (
    echo [ERROR] pyinstaller not found: %PYDIR%Scripts\pyinstaller.exe
    pause
    exit /b 1
)
if not exist "publish_release.py" (
    echo [ERROR] publish_release.py not found
    pause
    exit /b 1
)
if not exist "python\autocommit.py" (
    echo [ERROR] python\autocommit.py not found
    pause
    exit /b 1
)

rem Close running app so the exe is not locked during build
tasklist /FI "IMAGENAME eq NetDebugger_V1.0.exe" 2>nul | find /I "NetDebugger_V1.0.exe" >nul
if not errorlevel 1 (
    echo Closing running NetDebugger_V1.0.exe ...
    taskkill /F /IM NetDebugger_V1.0.exe >nul 2>&1
)

echo.
echo [1/3] Building exe ...
"%PYDIR%Scripts\pyinstaller.exe" -F -w -n NetDebugger_V1.0 -y -i app.ico --add-data "app.ico;." --distpath . net_debugger.py
if errorlevel 1 (
    echo [ERROR] build failed
    pause
    exit /b 1
)

echo.
echo [2/3] Publishing to GitHub Releases ...
"%PY%" publish_release.py
if errorlevel 1 (
    echo [ERROR] publish failed
    pause
    exit /b 1
)

echo.
echo [3/3] Git commit + push ...
"%PY%" python\autocommit.py
if errorlevel 1 (
    echo [ERROR] git commit/push failed
    pause
    exit /b 1
)

echo.
echo ============================================
echo [OK] Release done. Version !VER!
echo   https://github.com/WuJaw/NetDebugger/releases
echo ============================================
pause
