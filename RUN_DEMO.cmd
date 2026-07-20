@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title TLS Scope - Demo

set "PYTHON_EXE="
set "PYTHON_ARGS="

rem Codex already ships a working Python runtime. Prefer it over Windows Store aliases.
set "CODEX_PYTHON=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if exist "%CODEX_PYTHON%" (
    "%CODEX_PYTHON%" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
    if not errorlevel 1 set "PYTHON_EXE=%CODEX_PYTHON%"
)

if defined PYTHON_EXE goto :run

for /f "delims=" %%I in ('where.exe python 2^>nul') do if not defined PYTHON_EXE set "PYTHON_EXE=%%I"
if defined PYTHON_EXE (
    "%PYTHON_EXE%" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
    if errorlevel 1 set "PYTHON_EXE="
)

if not defined PYTHON_EXE (
    for /f "delims=" %%I in ('where.exe py 2^>nul') do if not defined PYTHON_EXE set "PYTHON_EXE=%%I"
    if defined PYTHON_EXE (
        "%PYTHON_EXE%" -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
        if errorlevel 1 set "PYTHON_EXE="
        if defined PYTHON_EXE set "PYTHON_ARGS=-3"
    )
)

if defined PYTHON_EXE goto :run

echo.
echo Python 3.10 or newer was not found.
echo Install Python from https://www.python.org/downloads/windows/
echo During installation enable: Add python.exe to PATH
echo.
pause
goto :end

:run
echo Starting TLS Scope...
echo Python: %PYTHON_EXE%
echo Keep this window open while using the application.
echo.
"%PYTHON_EXE%" %PYTHON_ARGS% -m tls_analyzer --demo

:end
if errorlevel 1 (
    echo.
    echo TLS Scope stopped with an error.
    pause
)
endlocal
