@echo off
chcp 65001 >nul
cd /d "%~dp0"
setlocal

:: --- Python check (Store alias returns errorlevel 9009 on -c) ---
python -c "exit(0)" >nul 2>&1
if %errorlevel% neq 0 goto :install_python
goto :run

:install_python
echo Python not found. Installing...
winget source update >nul 2>&1

winget install -e --id Python.Python.3.13 --accept-source-agreements --accept-package-agreements
if %errorlevel% equ 0 goto :refresh_path

winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
if %errorlevel% equ 0 goto :refresh_path

winget install -e --id Python.Python.3.11 --accept-source-agreements --accept-package-agreements
if %errorlevel% equ 0 goto :refresh_path

echo.
echo Install failed. Download manually: https://www.python.org/downloads/
echo Make sure to check "Add Python to PATH" during setup.
pause
exit /b 1

:refresh_path
:: Refresh PATH for this session
powershell -NoProfile -Command "[Environment]::GetEnvironmentVariable('PATH','Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH','User')" > "%TEMP%\_newpath.txt" 2>nul
set /p NEW_PATH=<"%TEMP%\_newpath.txt"
if defined NEW_PATH set "PATH=%NEW_PATH%"
del "%TEMP%\_newpath.txt" >nul 2>&1

:run
python main.py %*
pause
endlocal
