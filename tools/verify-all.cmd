@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "REFERENCE=target\startup-migration"
set "CHECK_REFERENCE="
set "REUSE="
if /i "%~2"=="--reference" set "CHECK_REFERENCE=1"
if /i "%~2"=="--reuse-evidence" set "REUSE=--reuse-evidence"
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
set "OLDFRAME_COMPARE_STARTUP="
set "OLDFRAME_COMPARE_STARTUP_STAGES="
set "OLDFRAME_COMPARE_STARTUP_POLICY="
set "OLDFRAME_VERIFY_ONLY_CHECKPOINT="

echo === Native formatting ===
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format || exit /b 1

echo === Rust tooling tests with actual Unicorn execution ===
set "UNICORN_PATH="
for /f "delims=" %%I in ('cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- --find-unicorn') do set "UNICORN_PATH=%%I"
if not defined UNICORN_PATH exit /b 1
set "UNICORN_DLL=%UNICORN_PATH%"
cargo test --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --lib --bin oldframe-native-lower --bin oldframe-worklist || exit /b 1

echo === Integrated native startup generation ===
if defined CHECK_REFERENCE if exist target\startup-policy.json set "OLDFRAME_COMPARE_STARTUP_POLICY=target\startup-policy.json"
if defined CHECK_REFERENCE if exist "%REFERENCE%\emission-rust\startup_lifted.rs" set "OLDFRAME_COMPARE_STARTUP=%REFERENCE%\emission-rust"
if defined CHECK_REFERENCE if exist "%REFERENCE%\scan\reference.json" if exist "%REFERENCE%\discovery\fixture-reference.json" if exist "%REFERENCE%\discovery\production-reference.json" set "OLDFRAME_COMPARE_STARTUP_STAGES=%REFERENCE%"
set "CACHE_REFERENCE="
if defined CHECK_REFERENCE if exist "%REFERENCE%\lifted-rust.rs" set "CACHE_REFERENCE=%REFERENCE%\lifted-rust.rs"
if defined CACHE_REFERENCE (
    call tools\generate.cmd "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 --compare-cache "%CACHE_REFERENCE%" || exit /b 1
) else (
    call tools\generate.cmd "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 || exit /b 1
)
set "OLDFRAME_COMPARE_STARTUP="
set "OLDFRAME_COMPARE_STARTUP_STAGES="
set "OLDFRAME_COMPARE_STARTUP_POLICY="

echo === Runtime tests and independent x86 checkpoint verification ===
cargo test --quiet --offline --locked --lib || exit /b 1
set "RUNTIME_PROFILE=debug"
if /i "%OLDFRAME_VERIFY_PROFILE%"=="release" (
    cargo build --release --offline --locked --bin warframe-u51-decoder-recomp || exit /b 1
    cargo build --offline --locked --bin oldframe-game || exit /b 1
    set "RUNTIME_PROFILE=release"
) else (
    cargo build --offline --locked --bin warframe-u51-decoder-recomp --bin oldframe-game || exit /b 1
)
call tools\verify-native.cmd "%GAME_ROOT%\Warframe.exe" --native target\%RUNTIME_PROFILE%\warframe-u51-decoder-recomp.exe --summary %REUSE% || exit /b 1
if defined CHECK_REFERENCE echo === Saved independent dirty-memory and coverage oracle ===
if defined CHECK_REFERENCE if exist "%REFERENCE%\verification\coverage-reference.json" (
    cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- --compare-current "%REFERENCE%\verification\coverage-reference.json" || exit /b 1
)
if defined CHECK_REFERENCE if exist "%REFERENCE%\verification\dirty-reference.json" if exist "%REFERENCE%\verification\coverage-reference.json" (
    cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- "%REFERENCE%\verification" || exit /b 1
)

echo === Final formatting and whitespace gate ===
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format || exit /b 1
git diff --check || exit /b 1
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-log -- "full Rust validation" || exit /b 1
