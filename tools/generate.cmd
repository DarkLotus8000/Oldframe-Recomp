@echo off
setlocal
cd /d "%~dp0.."
cargo build --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-startup-generate || exit /b 1
target\native-cli\release\oldframe-startup-generate.exe %*
exit /b %errorlevel%
