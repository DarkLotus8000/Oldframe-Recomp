@echo off
setlocal
cd /d "%~dp0.."
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
if not "%OLDFRAME_PIPELINE_PREBUILT%"=="1" (
    cargo build --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification --bin oldframe-log || exit /b 1
)
set "UNICORN_PATH="
for /f "delims=" %%I in ('%NATIVE_TARGET%\release\oldframe-startup-verification.exe --find-unicorn') do set "UNICORN_PATH=%%I"
if not defined UNICORN_PATH exit /b 1
set "UNICORN_DLL=%UNICORN_PATH%"
echo === Rust tooling tests with actual Unicorn execution ===
cargo test --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --lib --bin oldframe-native-lower --bin oldframe-worklist --bin oldframe-remill-frontier --bin oldframe-remill-compile --bin oldframe-remill-audit -- --quiet || exit /b 1
"%NATIVE_TARGET%\release\oldframe-log.exe" "native tooling tests" || exit /b 1
