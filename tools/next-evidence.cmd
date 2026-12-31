@echo off
setlocal
cd /d "%~dp0.."
set "COUNT=%~1"
if not defined COUNT set "COUNT=3"
set "GAME_ROOT=%~2"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
if not "%~4"=="" exit /b 2
if /i "%~3"=="--already-built" goto built
if not "%~3"=="" exit /b 2
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-startup-index || exit /b 1
:built
target\native-cli\release\oldframe-startup-index.exe "%GAME_ROOT%" --worklist target\agent-worklist.json --worklist-limit "%COUNT%" --output target\function-evidence.json
exit /b %errorlevel%
