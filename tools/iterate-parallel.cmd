@echo off
setlocal
cd /d "%~dp0.."
rustc -vV | findstr /x /c:"host: x86_64-pc-windows-msvc" >nul
if errorlevel 1 (
    echo ERROR: scheduled verification requires the x86-64 MSVC Rust host toolchain.
    exit /b 1
)
if defined CARGO_BUILD_TARGET (
    echo ERROR: unset CARGO_BUILD_TARGET; the pipeline uses host-default Cargo output paths.
    exit /b 1
)
echo Architecture: x86-64 Windows host; original PE32 x86 guest; i686 Remill reference
for /f %%H in ('git rev-parse --short HEAD 2^>nul') do echo Repository revision: %%H
if not exist target\workflow mkdir target\workflow || exit /b 1
cargo test --quiet --release --offline --locked --manifest-path tools\workflow\Cargo.toml --target-dir target\workflow --package oldframe-pipeline --lib --bin oldframe-pipeline > target\workflow\pipeline-tests.log 2>&1
set "TEST_RESULT=%errorlevel%"
if not "%TEST_RESULT%"=="0" (
    for /f "usebackq delims=" %%L in ("target\workflow\pipeline-tests.log") do echo(%%L
    exit /b %TEST_RESULT%
)
for /f "usebackq delims=" %%L in ("target\workflow\pipeline-tests.log") do echo(%%L
echo(
cargo run --quiet --release --offline --locked --manifest-path tools\workflow\Cargo.toml --target-dir target\workflow --bin oldframe-pipeline -- %*
exit /b %errorlevel%
