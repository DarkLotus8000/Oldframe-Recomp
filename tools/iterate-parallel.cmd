@echo off
setlocal
cd /d "%~dp0.."
for /f %%H in ('git rev-parse --short HEAD 2^>nul') do echo Repository revision: %%H
if not exist target\workflow mkdir target\workflow || exit /b 1
cargo test --quiet --release --offline --locked --manifest-path tools\workflow\Cargo.toml --target-dir target\workflow --package oldframe-pipeline --lib --bin oldframe-pipeline > target\workflow\pipeline-tests.log 2>&1
set "TEST_RESULT=%errorlevel%"
if not "%TEST_RESULT%"=="0" (
    type target\workflow\pipeline-tests.log
    exit /b %TEST_RESULT%
)
findstr /r /v "^$" target\workflow\pipeline-tests.log
cargo run --quiet --release --offline --locked --manifest-path tools\workflow\Cargo.toml --target-dir target\workflow --bin oldframe-pipeline -- %*
exit /b %errorlevel%
