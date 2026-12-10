@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT if defined OLDFRAME_PIPELINE_GAME_ROOT set "GAME_ROOT=%OLDFRAME_PIPELINE_GAME_ROOT%"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "CARGO_QUIET="
if "%OLDFRAME_COMPACT_LOG%"=="1" set "CARGO_QUIET=--quiet"
set "REFERENCE=target\startup-migration"
set "CHECK_REFERENCE="
set "REUSE="
if /i "%~2"=="--reference" set "CHECK_REFERENCE=1"
if /i "%~2"=="--reuse-evidence" set "REUSE=--reuse-evidence"
if "%~2"=="" if "%OLDFRAME_PIPELINE_REUSE%"=="1" set "REUSE=--reuse-evidence"
if not "%~2"=="" if not defined CHECK_REFERENCE if not defined REUSE (
    echo Usage: tools\verify-all.cmd [game-root] [--reference or --reuse-evidence]
    exit /b 2
)
if defined CHECK_REFERENCE (
    for %%R in ("target\startup-policy.json" "%REFERENCE%\emission-rust\startup_lifted.rs" "%REFERENCE%\scan\reference.json" "%REFERENCE%\discovery\fixture-reference.json" "%REFERENCE%\discovery\production-reference.json" "%REFERENCE%\lifted-rust.rs" "%REFERENCE%\verification\coverage-reference.json" "%REFERENCE%\verification\dirty-reference.json") do (
        if not exist "%%~R" (
            echo Missing required reference file: %%~R
            exit /b 1
        )
    )
)
set "GENERATION_REUSE="
if defined REUSE set "GENERATION_REUSE=--reuse-generation"
set "OLDFRAME_COMPARE_STARTUP="
set "OLDFRAME_COMPARE_STARTUP_STAGES="
set "OLDFRAME_COMPARE_STARTUP_POLICY="
set "OLDFRAME_VERIFY_ONLY_CHECKPOINT="

if not "%OLDFRAME_PIPELINE_PREBUILT%"=="1" (
    echo === Build native validation tools ===
    cargo build %CARGO_QUIET% --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format --bin oldframe-startup-verification --bin oldframe-startup-generate --bin oldframe-log || exit /b 1
)
if not "%OLDFRAME_PIPELINE_PREFLIGHT%"=="1" (
    echo === Native formatting ===
    "%NATIVE_TARGET%\release\oldframe-format.exe" || exit /b 1
)

rem Tooling tests and the checkpoint verifier resolve Unicorn themselves.
if not "%OLDFRAME_PIPELINE_TOOL_TESTS%"=="1" (
    call tools\verify-tooling.cmd || exit /b 1
)
set "RUNTIME_PROFILE=debug"
if /i "%OLDFRAME_VERIFY_PROFILE%"=="release" set "RUNTIME_PROFILE=release"
if "%OLDFRAME_PIPELINE_PHASE%"=="checkpoints" goto checkpoints

echo === Integrated native startup generation ===
if defined CHECK_REFERENCE if exist target\startup-policy.json set "OLDFRAME_COMPARE_STARTUP_POLICY=target\startup-policy.json"
if defined CHECK_REFERENCE if exist "%REFERENCE%\emission-rust\startup_lifted.rs" set "OLDFRAME_COMPARE_STARTUP=%REFERENCE%\emission-rust"
if defined CHECK_REFERENCE if exist "%REFERENCE%\scan\reference.json" if exist "%REFERENCE%\discovery\fixture-reference.json" if exist "%REFERENCE%\discovery\production-reference.json" set "OLDFRAME_COMPARE_STARTUP_STAGES=%REFERENCE%"
set "CACHE_REFERENCE="
if defined CHECK_REFERENCE if exist "%REFERENCE%\lifted-rust.rs" set "CACHE_REFERENCE=%REFERENCE%\lifted-rust.rs"
if defined CACHE_REFERENCE (
    "%NATIVE_TARGET%\release\oldframe-startup-generate.exe" "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 --compare-cache "%CACHE_REFERENCE%" || exit /b 1
) else (
    "%NATIVE_TARGET%\release\oldframe-startup-generate.exe" "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 %GENERATION_REUSE% || exit /b 1
)
set "OLDFRAME_COMPARE_STARTUP="
set "OLDFRAME_COMPARE_STARTUP_STAGES="
set "OLDFRAME_COMPARE_STARTUP_POLICY="

echo === Runtime tests and build ===
cargo test %CARGO_QUIET% --offline --locked --lib -- --quiet || exit /b 1
if "%RUNTIME_PROFILE%"=="release" (
    cargo build %CARGO_QUIET% --release --offline --locked --bin warframe-u51-decoder-recomp || exit /b 1
    cargo build %CARGO_QUIET% --offline --locked --bin oldframe-game || exit /b 1
) else (
    cargo build %CARGO_QUIET% --offline --locked --bin warframe-u51-decoder-recomp --bin oldframe-game || exit /b 1
)
if "%OLDFRAME_PIPELINE_PHASE%"=="build" exit /b 0

:checkpoints
echo === Independent x86 checkpoint verification ===
"%NATIVE_TARGET%\release\oldframe-startup-verification.exe" --verify "%GAME_ROOT%\Warframe.exe" --native target\%RUNTIME_PROFILE%\warframe-u51-decoder-recomp.exe --summary %REUSE% || exit /b 1
if defined CHECK_REFERENCE echo === Saved independent dirty-memory and coverage oracle ===
if defined CHECK_REFERENCE if exist "%REFERENCE%\verification\coverage-reference.json" (
    "%NATIVE_TARGET%\release\oldframe-startup-verification.exe" --compare-current "%REFERENCE%\verification\coverage-reference.json" || exit /b 1
)
if defined CHECK_REFERENCE if exist "%REFERENCE%\verification\dirty-reference.json" if exist "%REFERENCE%\verification\coverage-reference.json" (
    "%NATIVE_TARGET%\release\oldframe-startup-verification.exe" "%REFERENCE%\verification" || exit /b 1
)

echo === Final formatting and whitespace gate ===
"%NATIVE_TARGET%\release\oldframe-format.exe" || exit /b 1
git diff --check || exit /b 1
if "%OLDFRAME_PIPELINE_TOOL_TESTS%"=="1" (
    "%NATIVE_TARGET%\release\oldframe-log.exe" "runtime validation" || exit /b 1
) else (
    "%NATIVE_TARGET%\release\oldframe-log.exe" "full Rust validation" || exit /b 1
)
