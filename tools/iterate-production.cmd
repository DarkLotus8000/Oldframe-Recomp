@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "STEPS=%~2"
if not defined STEPS set "STEPS=4"
cargo run --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-production-iterate -- "%GAME_ROOT%" --steps "%STEPS%"
exit /b %errorlevel%
