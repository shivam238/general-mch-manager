@echo off
setlocal
set "PMW_BIN=%~dp0"
set "PMW_BASE=%PMW_BIN%.."
set "PMW_MC=%PMW_BIN%mcserver.cmd"
set "PMW_REPO=%PMW_BASE%\repo"
set "PMW_OUT=%TEMP%\pmw-lc-%RANDOM%%RANDOM%.txt"

call :set_title
<nul set /p "=%PMW_TITLE%: checking for updates..."
call "%PMW_MC%" launch-check > "%PMW_OUT%" 2>nul
set "PMW_RC=%ERRORLEVEL%"
echo.
set "PMW_LINE="
if exist "%PMW_OUT%" (
    set /p PMW_LINE=<"%PMW_OUT%"
    del /q "%PMW_OUT%" 2>nul
)

if not "%PMW_RC%"=="42" goto status
if not exist "%PMW_REPO%\update.bat" goto status

echo.
echo [UPDATE] A new passmyworld-cli update is available.
set "PMW_ANS="
set /p "PMW_ANS=Install update now? [y/N]: "
if /i "%PMW_ANS%"=="y" goto do_update
if /i "%PMW_ANS%"=="yes" goto do_update

:status
call "%PMW_MC%" menu
set "PMW_MENU_RC=%ERRORLEVEL%"
if "%PMW_MENU_RC%"=="20" (
    echo.
    cmd /k
)
exit /b %PMW_MENU_RC%

:do_update
set "PMW_TMP_UPD=%TEMP%\pmw-auto-update-%RANDOM%%RANDOM%.bat"
copy /y "%PMW_REPO%\update.bat" "%PMW_TMP_UPD%" >nul
if errorlevel 1 (
    echo [FAIL] Could not stage updater script.
    goto status
)
echo [AUTO-UPDATE] Updating passmyworld-cli to latest version...
call "%PMW_TMP_UPD%" --no-pause
set "PMW_UPD_RC=%ERRORLEVEL%"
del /q "%PMW_TMP_UPD%" 2>nul
if "%PMW_UPD_RC%"=="0" (
    call "%PMW_MC%" launch-check --record-current >nul 2>nul
    call :set_title
)
call "%PMW_MC%" menu
set "PMW_MENU_RC=%ERRORLEVEL%"
if "%PMW_MENU_RC%"=="20" (
    echo.
    cmd /k
)
exit /b %PMW_MENU_RC%

:set_title
set "PMW_VER="
if exist "%PMW_REPO%\pyproject.toml" (
    for /f "usebackq tokens=2 delims=\"" %%V in (`findstr /b /c:"version = " "%PMW_REPO%\pyproject.toml" 2^>nul`) do (
        if not defined PMW_VER set "PMW_VER=%%V"
    )
)
if defined PMW_VER (
    set "PMW_TITLE=PassMyWorld v%PMW_VER%"
) else (
    set "PMW_TITLE=PassMyWorld"
)
title %PMW_TITLE%
exit /b 0
