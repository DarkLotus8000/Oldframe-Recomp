@echo off
setlocal
cd /d "%~dp0.."
cargo build --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-startup-verification || exit /b 1
target\native-cli\release\oldframe-startup-verification.exe --verify %*
exit /b %errorlevel%
