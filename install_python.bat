@echo off
chcp 65001 >nul
cd /d "%~dp0"
setlocal

set "PYTHON_DIR=%~dp0python"
set "PYTHON_EXE=%~dp0python\python.exe"

if exist "%PYTHON_EXE%" goto :check_deps

echo Downloading Python...
certutil -urlcache -split -f "https://www.python.org/ftp/python/3.13.1/python-3.13.1-embed-amd64.zip" "%TEMP%\py-embed.zip" >nul
if %errorlevel% neq 0 ( echo Download failed. Check internet connection. & pause & exit /b 1 )

echo Extracting...
mkdir "%PYTHON_DIR%" >/dev/null 2>&1
tar -xf "%TEMP%\py-embed.zip" -C "%PYTHON_DIR%"
if %errorlevel% neq 0 ( echo Extraction failed. & pause & exit /b 1 )
del "%TEMP%\py-embed.zip" >/dev/null 2>&1

echo Enabling pip support...
for %%F in ("%PYTHON_DIR%\python*._pth") do (
    findstr /v "^#import site" "%%~F" > "%TEMP%\pth_tmp.txt"
    echo import site>> "%TEMP%\pth_tmp.txt"
    move /y "%TEMP%\pth_tmp.txt" "%%~F" >nul
)

echo Downloading pip...
certutil -urlcache -split -f "https://bootstrap.pypa.io/get-pip.py" "%TEMP%\get-pip.py" >nul
if %errorlevel% neq 0 ( echo pip download failed. & pause & exit /b 1 )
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
