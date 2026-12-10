@echo off
chcp 65001 >nul
cd /d "%~dp0"
setlocal enabledelayedexpansion

set "PY="

if exist "%~dp0python\python.exe" set "PY=%~dp0python\python.exe"

if not defined PY (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        echo %%P | findstr /i "WindowsApps" >nul || if not defined PY set "PY=%%P"
    )
)

if not defined PY (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%D\python.exe" if not defined PY set "PY=%%D\python.exe"
    )
)

if not defined PY (
    echo Python not found.
    echo Please run install_python.bat first.
    pause
    exit /b 1
)

"%PY%" -m pip install psutil send2trash -q --no-warn-script-location --disable-pip-version-check 2>nul
"%PY%" main.py %*
pause
endlocal
