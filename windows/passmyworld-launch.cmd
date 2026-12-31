@echo off
setlocal
set "PMW_BIN=%~dp0"
set "PMW_BASE=%PMW_BIN%.."
set "PMW_MC=%PMW_BIN%mcserver.cmd"
set "PMW_REPO=%PMW_BASE%\repo"
set "PMW_OUT=%TEMP%\pmw-lc-%RANDOM%%RANDOM%.txt"

call "%PMW_MC%" launch-check > "%PMW_OUT%" 2>nul
set "PMW_RC=%ERRORLEVEL%"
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
if /i not "%PMW_ANS%"=="y" if /i not "%PMW_ANS%"=="yes" goto status

set "PMW_TMP_UPD=%TEMP%\pmw-auto-update-%RANDOM%%RANDOM%.bat"
copy /y "%PMW_REPO%\update.bat" "%PMW_TMP_UPD%" >nul
echo [AUTO-UPDATE] Updating passmyworld-cli to latest version...
call "%PMW_TMP_UPD%" --no-pause
if errorlevel 1 goto cleanup
for /f "tokens=1,2" %%a in ("%PMW_LINE%") do if "%%a"=="UPDATE" if not "%%b"=="" call "%PMW_MC%" launch-check --record "%%b" >nul 2>nul

:cleanup
if defined PMW_TMP_UPD del /q "%PMW_TMP_UPD%" 2>nul

:status
call "%PMW_MC%" status
echo.
