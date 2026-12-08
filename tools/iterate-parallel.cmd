@echo off
setlocal
cd /d "%~dp0.."
cargo test --quiet --release --offline --locked --manifest-path tools\workflow\Cargo.toml --target-dir target\workflow --package oldframe-pipeline --lib --bin oldframe-pipeline || exit /b 1
cargo run --quiet --release --offline --locked --manifest-path tools\workflow\Cargo.toml --target-dir target\workflow --bin oldframe-pipeline -- %*
exit /b %errorlevel%
