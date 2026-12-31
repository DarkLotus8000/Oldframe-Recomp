@echo off
setlocal
cd /d "%~dp0.."
if "%~1"=="" (
    echo Usage: tools\function-evidence.cmd "0xADDRESS[,0xADDRESS...]" [game-root] [--compact or --agent]
    exit /b 2
)
set "GAME_ROOT=%~2"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "COMPACT="
if /i "%~3"=="--compact" set "COMPACT=--compact"
if /i "%~3"=="--agent" set "COMPACT=--agent-text"
if not "%~3"=="" if not defined COMPACT exit /b 2
if not "%~4"=="" exit /b 2
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-startup-index || exit /b 1
target\native-cli\release\oldframe-startup-index.exe "%GAME_ROOT%" --functions "%~1" --packet %COMPACT% --output target\function-evidence.json
exit /b %errorlevel%
