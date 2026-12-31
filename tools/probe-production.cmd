@echo off
setlocal
cd /d "%~dp0.."
set "RANKING="
if /i "%~1"=="--startup-only" (
    set "RANKING=--startup-only --agent-text"
    shift
)
if /i "%~1"=="--remill-production" (
    if not "%~3"=="" goto usage
    if /i not "%~2"=="--already-built" (
        if not "%~2"=="" goto usage
        cargo build --quiet --offline --locked --bin oldframe-game --features remill-production --target-dir target\remill-production || exit /b 1
    )
    call :probe "target\remill-production\debug\oldframe-game.exe"
    exit /b
)
if not "%~2"=="" goto usage
if /i not "%~1"=="--already-built" (
    if not "%~1"=="" goto usage
    cargo build --quiet --offline --locked --bin oldframe-game || exit /b 1
)
call :probe "target\debug\oldframe-game.exe"
exit /b

:probe
if not defined OLDFRAME_PRODUCTION_STARTUP_BUDGET set "OLDFRAME_PRODUCTION_STARTUP_BUDGET=16777216"
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-discovery-frontier || exit /b 1
target\native-cli\release\oldframe-discovery-frontier.exe target\startup-discovery.json target\ida-analysis.json --agent-limit 12 --probe-production "%~1" %RANKING%
exit /b %errorlevel%

:usage
echo Usage: tools\probe-production.cmd [--startup-only] [--remill-production] [--already-built]
exit /b 2
