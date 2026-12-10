@echo off
chcp 65001 >nul
cd /d "%~dp0"
setlocal

if exist "%~dp0python\python.exe" (
    set "PY=%~dp0python\python.exe"
    goto :run
)

python -c "exit(0)" >/dev/null 2>&1
if %errorlevel% equ 0 (
    set "PY=python"
    goto :run
)

echo Python not found.
echo Please run install_python.bat first.
pause
exit /b 1

:run
"%PY%" main.py %*
pause
endlocal
