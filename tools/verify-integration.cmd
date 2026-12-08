@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "UNICORN_PATH="
for /f "delims=" %%I in ('cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- --find-unicorn') do set "UNICORN_PATH=%%I"
if not defined UNICORN_PATH exit /b 1
set "UNICORN_DLL=%UNICORN_PATH%"
set "REUSE_EVIDENCE="
if /i "%~2"=="--reuse-evidence" set "REUSE_EVIDENCE=--reuse-evidence"
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-ir-probe -- "%GAME_ROOT%" --group all %REUSE_EVIDENCE% || exit /b 1
echo === Independent Remill bridge probe ===
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-remill-bridge-probe -- "%GAME_ROOT%" || exit /b 1
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-log -- "bounded native IR and Remill bridge execution probes" || exit /b 1
