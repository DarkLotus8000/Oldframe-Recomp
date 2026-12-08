@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "REUSE="
if /i "%~2"=="--reuse-evidence" set "REUSE=--reuse-evidence"
if not "%~2"=="" if not defined REUSE (
    echo Usage: tools\iterate.cmd [game-root] [--reuse-evidence]
    exit /b 2
)
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
for %%F in ("target\ida-analysis.json" "target\winapi-bindings.json") do (
    if not exist "%%~F" (
        echo Missing %%~F. Run tools\automation.cmd first.
        exit /b 1
    )
)
call tools\verify-all.cmd "%GAME_ROOT%" %REUSE% || exit /b 1
if not defined REMILL_LIMIT set "REMILL_LIMIT=0"
cargo build --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-bulk-translation --bin oldframe-index-coverage --bin oldframe-remill-frontier --bin oldframe-translation-ir --bin oldframe-log || exit /b 1
"%NATIVE_TARGET%\release\oldframe-bulk-translation.exe" "%GAME_ROOT%" || exit /b 1
"%NATIVE_TARGET%\release\oldframe-index-coverage.exe" "%GAME_ROOT%" --output target\index-coverage.json || exit /b 1
"%NATIVE_TARGET%\release\oldframe-remill-frontier.exe" "%GAME_ROOT%" --limit "%REMILL_LIMIT%" || exit /b 1
"%NATIVE_TARGET%\release\oldframe-translation-ir.exe" "%GAME_ROOT%" || exit /b 1
call tools\prepare-integration.cmd "%GAME_ROOT%" --defer-worklist || exit /b 1
call tools\verify-integration.cmd "%GAME_ROOT%" %REUSE% || exit /b 1
call tools\probe-production.cmd --already-built || exit /b 1
"%NATIVE_TARGET%\release\oldframe-log.exe" "focused verification and production blocker discovery" || exit /b 1
