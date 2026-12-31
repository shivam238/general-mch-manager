@echo off
setlocal
set "MCH_BASE=%~dp0.."
set "MCH_REPO=%MCH_BASE%\repo"
if /i "%~1"=="update" goto self_update
if /i "%~1"=="uninstall" goto self_uninstall
:run_cli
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

:collect_tail
set "PMW_TAIL="
shift
:tail_loop
if "%~1"=="" exit /b 0
set "PMW_TAIL=%PMW_TAIL% %1"
shift
goto tail_loop

:self_update
if not exist "%MCH_REPO%\update.bat" goto run_cli
call :collect_tail %*
set "PMW_TMP=%TEMP%\pmw-cli-update-%RANDOM%%RANDOM%.bat"
copy /y "%MCH_REPO%\update.bat" "%PMW_TMP%" >nul
call "%PMW_TMP%" --no-pause%PMW_TAIL%
set "PMW_RC=%ERRORLEVEL%"
del /q "%PMW_TMP%" 2>nul
exit /b %PMW_RC%

:self_uninstall
if not exist "%MCH_REPO%\windows\uninstall-mch-manager.bat" goto run_cli
call :collect_tail %*
set "PMW_TMP=%TEMP%\pmw-cli-uninstall-%RANDOM%%RANDOM%.bat"
copy /y "%MCH_REPO%\windows\uninstall-mch-manager.bat" "%PMW_TMP%" >nul
call "%PMW_TMP%" --no-pause%PMW_TAIL%
set "PMW_RC=%ERRORLEVEL%"
del /q "%PMW_TMP%" 2>nul
exit /b %PMW_RC%
