@echo off
setlocal
cd /d "%~dp0.."
if /i not "%~1"=="--already-built" (
    cargo build --quiet --offline --locked --bin oldframe-game || exit /b 1
)
cargo run --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-discovery-frontier -- target\startup-discovery.json target\ida-analysis.json --agent-limit 12 --probe-production target\debug\oldframe-game.exe || exit /b 1
