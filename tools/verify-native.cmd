@echo off
setlocal
cd /d "%~dp0.."
cargo run --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-startup-verification -- --verify %*
exit /b %errorlevel%
