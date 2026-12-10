@echo off
setlocal

set "SRC=%~dp0"
set "DEST=%USERPROFILE%\.copilot\extensions\lawgiver"

if not exist "%DEST%" (
  mkdir "%DEST%"
  if errorlevel 1 (
    echo ERROR: Could not create "%DEST%". 1>&2
    exit /b 1
  )
)

copy /Y "%SRC%extension.mjs" "%DEST%\extension.mjs" >nul || exit /b 1
copy /Y "%SRC%copilot-lawgiver-bridge.mjs" "%DEST%\copilot-lawgiver-bridge.mjs" >nul || exit /b 1
copy /Y "%SRC%package.json" "%DEST%\package.json" >nul || exit /b 1

echo Installed Copilot CLI Lawgiver extension to "%DEST%".
echo Ensure `lawgiver` is on PATH and your hook laws live in "%USERPROFILE%\.lawgiver\laws\" or "<repo>\.lawgiver\laws\".
exit /b 0
