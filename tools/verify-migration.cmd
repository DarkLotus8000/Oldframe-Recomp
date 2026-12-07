@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "REFERENCE=target\startup-migration"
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
cargo test --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" || exit /b 1

echo === Integrated native startup generation ===
if exist target\startup-policy.json set "OLDFRAME_COMPARE_STARTUP_POLICY=target\startup-policy.json"
if exist "%REFERENCE%\emission-rust\startup_lifted.rs" set "OLDFRAME_COMPARE_STARTUP=%REFERENCE%\emission-rust"
if exist "%REFERENCE%\scan\reference.json" if exist "%REFERENCE%\discovery\fixture-reference.json" if exist "%REFERENCE%\discovery\production-reference.json" set "OLDFRAME_COMPARE_STARTUP_STAGES=%REFERENCE%"
set "CACHE_REFERENCE="
if exist "%REFERENCE%\lifted-rust.rs" set "CACHE_REFERENCE=%REFERENCE%\lifted-rust.rs"
if defined CACHE_REFERENCE (
    call tools\generate.cmd "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 --compare-cache "%CACHE_REFERENCE%" || exit /b 1
) else (
    call tools\generate.cmd "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 || exit /b 1
)
set "OLDFRAME_COMPARE_STARTUP="
set "OLDFRAME_COMPARE_STARTUP_STAGES="
set "OLDFRAME_COMPARE_STARTUP_POLICY="

echo === Runtime tests and independent x86 checkpoint verification ===
cargo test --offline --locked --lib || exit /b 1
cargo build --offline --locked --bins || exit /b 1
call tools\verify-native.cmd "%GAME_ROOT%\Warframe.exe" --native target\debug\warframe-u51-decoder-recomp.exe || exit /b 1
echo === Saved independent dirty-memory and coverage oracle ===
if exist "%REFERENCE%\verification\coverage-reference.json" (
    cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- --compare-current "%REFERENCE%\verification\coverage-reference.json" || exit /b 1
)
if exist "%REFERENCE%\verification\dirty-reference.json" if exist "%REFERENCE%\verification\coverage-reference.json" (
    cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- "%REFERENCE%\verification" || exit /b 1
)

echo === Final formatting and whitespace gate ===
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format || exit /b 1
git diff --check || exit /b 1
echo PASS: startup Rust migration validation
