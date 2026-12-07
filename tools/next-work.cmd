@echo off
setlocal
cd /d "%~dp0.."
if "%~1"=="" (
    cargo run --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-discovery-frontier -- target\startup-discovery.json target\ida-analysis.json --agent-limit 12
) else (
    cargo run --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-discovery-frontier -- target\startup-discovery.json target\ida-analysis.json --agent-limit 12 --blocker "%~1"
)
exit /b %errorlevel%
