@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
cargo build --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification --bin oldframe-ir-probe --bin oldframe-remill-bridge-probe --bin oldframe-log || exit /b 1
set "UNICORN_PATH="
for /f "delims=" %%I in ('%NATIVE_TARGET%\release\oldframe-startup-verification.exe --find-unicorn') do set "UNICORN_PATH=%%I"
if not defined UNICORN_PATH exit /b 1
set "UNICORN_DLL=%UNICORN_PATH%"
set "REUSE_EVIDENCE="
if /i "%~2"=="--reuse-evidence" set "REUSE_EVIDENCE=--reuse-evidence"
"%NATIVE_TARGET%\release\oldframe-ir-probe.exe" "%GAME_ROOT%" --group all %REUSE_EVIDENCE% || exit /b 1
echo === Independent Remill bridge probe ===
"%NATIVE_TARGET%\release\oldframe-remill-bridge-probe.exe" "%GAME_ROOT%" || exit /b 1
"%NATIVE_TARGET%\release\oldframe-log.exe" "bounded native IR and Remill bridge execution probes" || exit /b 1
