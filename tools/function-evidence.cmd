@echo off
setlocal
cd /d "%~dp0.."
if "%~1"=="" (
    echo Usage: tools\function-evidence.cmd 0xADDRESS [game-root]
    exit /b 2
)
set "GAME_ROOT=%~2"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
cargo run --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-startup-index -- "%GAME_ROOT%" --function "%~1" --packet --output target\function-evidence.json || exit /b 1
