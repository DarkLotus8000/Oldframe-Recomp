@echo off
setlocal
cd /d "%~dp0.."
if "%~1"=="" (
    echo Usage: tools\verify-leaf.cmd 0xADDRESS [game-root]
    exit /b 2
)
set "GAME_ROOT=%~2"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "UNICORN_PATH="
for /f "delims=" %%I in ('cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- --find-unicorn') do set "UNICORN_PATH=%%I"
if not defined UNICORN_PATH exit /b 1
set "UNICORN_DLL=%UNICORN_PATH%"
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-remill-bridge-probe -- "%GAME_ROOT%" --leaf "%~1" --cases 256 || exit /b 1
