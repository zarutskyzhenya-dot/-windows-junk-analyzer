@echo off
chcp 65001 >nul
cd /d "%~dp0"
setlocal

:: 1. portable python
if exist "%~dp0python\python.exe" (
    set "PY=%~dp0python\python.exe"
    goto :run
)

:: 2. python in PATH (skip Store alias)
for /f "delims=" %%P in ('where python 2^>nul') do (
    echo "%%P" | findstr /i "WindowsApps" >/dev/null || (set "PY=%%P" & goto :run)
)

:: 3. python installed but not in PATH
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
    if exist "%%D\python.exe" (set "PY=%%D\python.exe" & goto :run)
)

:: 4. nothing found
echo Python not found.
echo Please run install_python.bat first.
pause
exit /b 1

:run
"%PY%" main.py %*
pause
endlocal
