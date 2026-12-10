@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "COUNT=%~2"
if not defined COUNT set "COUNT=3"
if /i "%~3"=="--startup-only" goto startup_only
if not "%~3"=="" exit /b 2
call tools\iterate-parallel.cmd "%GAME_ROOT%" --agent || exit /b 1
goto evidence

:startup_only
echo === Focused startup verification (not full pipeline) ===
set "OLDFRAME_VERIFY_PROFILE=release"
set "OLDFRAME_PIPELINE_PREBUILT=1"
set "OLDFRAME_PIPELINE_TOOL_TESTS=1"
set "OLDFRAME_PIPELINE_PHASE="
set "OLDFRAME_COMPACT_LOG=1"
if "%OLDFRAME_DISK_SERIAL%"=="1" if not defined OLDFRAME_ARTIFACT_IO_WORKERS set "OLDFRAME_ARTIFACT_IO_WORKERS=1"
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-format --bin oldframe-startup-verification --bin oldframe-startup-generate --bin oldframe-log --bin oldframe-discovery-frontier --bin oldframe-startup-index || exit /b 1
call tools\verify-all.cmd "%GAME_ROOT%" --reuse-evidence || exit /b 1
target\native-cli\release\oldframe-discovery-frontier.exe target\startup-discovery.json target\ida-analysis.json --agent-limit "%COUNT%" --agent-text --probe-production target\debug\oldframe-game.exe --reuse-report || exit /b 1

:evidence
call tools\next-evidence.cmd "%COUNT%" "%GAME_ROOT%" --already-built
exit /b %errorlevel%
