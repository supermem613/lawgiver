@echo off
setlocal

pushd "%~dp0" >nul
if errorlevel 1 (
  echo ERROR: Could not enter the repository directory. 1>&2
  exit /b 1
)

cargo install --path crates\lawgiver-cli --locked --bin lawgiver --force
set "install_exit_code=%ERRORLEVEL%"
popd >nul

if not "%install_exit_code%"=="0" (
  echo ERROR: cargo install failed with exit code %install_exit_code%. 1>&2
  exit /b %install_exit_code%
)

echo Installed lawgiver.exe from the local Rust source.
echo Ensure Cargo's bin directory is on your user PATH.
exit /b 0
