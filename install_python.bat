@echo off
chcp 65001 >nul
cd /d "%~dp0"
setlocal

set "PYTHON_DIR=%~dp0python"
set "PYTHON_EXE=%~dp0python\python.exe"

if exist "%PYTHON_EXE%" goto :check_deps

echo Downloading Python...
powershell -NoProfile -Command "Invoke-WebRequest 'https://www.python.org/ftp/python/3.13.1/python-3.13.1-embed-amd64.zip' -OutFile '%TEMP%\py-embed.zip'"
if %errorlevel% neq 0 ( echo Download failed. & pause & exit /b 1 )

powershell -NoProfile -Command "Expand-Archive '%TEMP%\py-embed.zip' '%PYTHON_DIR%' -Force; Remove-Item '%TEMP%\py-embed.zip'"

for %%F in ("%PYTHON_DIR%\python*._pth") do (
    powershell -NoProfile -Command "(Get-Content '%%~F') -replace '#import site','import site' | Set-Content '%%~F'"
)

powershell -NoProfile -Command "Invoke-WebRequest 'https://bootstrap.pypa.io/get-pip.py' -OutFile '%TEMP%\get-pip.py'"
"%PYTHON_EXE%" "%TEMP%\get-pip.py" -q --no-warn-script-location
del "%TEMP%\get-pip.py" >/dev/null 2>&1

:check_deps
echo Installing dependencies...
"%PYTHON_EXE%" -m pip install psutil send2trash -q --no-warn-script-location
if %errorlevel% neq 0 ( echo Install failed. & pause & exit /b 1 )

echo.
echo Done. Now run run.bat
pause
exit /b 0
