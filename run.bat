@echo off
chcp 65001 >nul
cd /d "%~dp0"
setlocal

if not exist "%~dp0python\python.exe" (
    echo Python not found.
    echo Please run install_python.bat first.
    pause
    exit /b 1
)

"%~dp0python\python.exe" main.py %*
pause
endlocal
