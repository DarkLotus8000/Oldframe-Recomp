@echo off
setlocal
cd /d "%~dp0.."
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "CARGO_QUIET="
if "%OLDFRAME_COMPACT_LOG%"=="1" set "CARGO_QUIET=--quiet"
set "TEST_TARGETS=--lib --bin oldframe-native-lower --bin oldframe-worklist --bin oldframe-remill-frontier --bin oldframe-remill-compile --bin oldframe-remill-audit --bin oldframe-bulk-translation --bin oldframe-startup-index --bin oldframe-vtable-evidence --bin oldframe-normalized-donor-match"
set "TEST_FILTER="
if /i "%~1"=="--instructions" (
    set "TEST_TARGETS=--lib"
    set "TEST_FILTER=probe_run::tests"
)
if not "%~1"=="" if not defined TEST_FILTER exit /b 2
if "%OLDFRAME_PIPELINE_COMPILE_TESTS%"=="1" goto compile_tests
if not "%OLDFRAME_PIPELINE_PREBUILT%"=="1" (
    cargo build %CARGO_QUIET% --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification --bin oldframe-log || exit /b 1
)
set "UNICORN_PATH="
for /f "delims=" %%I in ('%NATIVE_TARGET%\release\oldframe-startup-verification.exe --find-unicorn') do set "UNICORN_PATH=%%I"
if not defined UNICORN_PATH exit /b 1
set "UNICORN_DLL=%UNICORN_PATH%"
echo === Rust tooling tests with actual Unicorn execution ===
cargo test --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" %TEST_TARGETS% -- %TEST_FILTER% || exit /b 1
if defined TEST_FILTER (
    "%NATIVE_TARGET%\release\oldframe-log.exe" "focused independent instruction tests" || exit /b 1
) else (
    "%NATIVE_TARGET%\release\oldframe-log.exe" "native tooling tests" || exit /b 1
)
exit /b 0

:compile_tests
cargo test %CARGO_QUIET% --no-run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" %TEST_TARGETS%
exit /b %errorlevel%
