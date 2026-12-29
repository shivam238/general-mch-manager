@echo off
setlocal
set "MCH_BASE=%~dp0.."
set "MCH_REPO=%MCH_BASE%\repo"
if not exist "%MCH_REPO%\mc_cli.py" goto fallback_ps

set "MCH_PY="
if exist "%MCH_BASE%\python\python.exe" set "MCH_PY=%MCH_BASE%\python\python.exe"
if not defined MCH_PY if exist "%MCH_BASE%\python_path.txt" set /p MCH_PY=<"%MCH_BASE%\python_path.txt"
if not defined MCH_PY goto fallback_ps
if not exist "%MCH_PY%" goto fallback_ps

if defined PYTHONPATH (set "PYTHONPATH=%MCH_REPO%;%PYTHONPATH%") else (set "PYTHONPATH=%MCH_REPO%")
set "PYTHONIOENCODING=utf-8"
if "%~1"=="" (
    "%MCH_PY%" "%MCH_REPO%\mc_cli.py" help
) else (
    "%MCH_PY%" "%MCH_REPO%\mc_cli.py" %*
)
exit /b %ERRORLEVEL%

:fallback_ps
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\scripts\mcserver.ps1" %*
exit /b %ERRORLEVEL%
