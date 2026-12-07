@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "REFERENCE=target\startup-migration"
set "OLDFRAME_EXPORT_DISCOVERY="
set "OLDFRAME_EXPORT_EMISSION="
set "OLDFRAME_EXPORT_VERIFICATION="
set "OLDFRAME_VERIFY_ONLY_CHECKPOINT="

echo === Native formatting and Python regressions ===
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format || exit /b 1
py -m unittest discover -s tests -t . || exit /b 1

echo === Rust tooling tests with actual Unicorn execution ===
py -c "import os,subprocess; from pathlib import Path; from unicorn.unicorn_py3.unicorn import uclib; subprocess.run(['cargo','test','--release','--offline','--locked','--manifest-path',r'tools\native-cli\Cargo.toml','--target-dir',r'target\native-cli'],env={**os.environ,'UNICORN_DLL':str(Path(uclib._name).resolve())},check=True)" || exit /b 1

echo === Constructor, assertion and factory scan parity ===
py -c "import sys; from startup_lift import export_startup_scan_reference; export_startup_scan_reference(sys.argv[1],sys.argv[2])" "%GAME_ROOT%\Warframe.exe" "%REFERENCE%\scan" || exit /b 1
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-scan -- "%GAME_ROOT%\Warframe.exe" --config "%REFERENCE%\scan\config.json" --output "%REFERENCE%\scan\rust.json" --compare "%REFERENCE%\scan\reference.json" || exit /b 1

echo === Indexed production and fixture discovery and generated-file parity ===
set "OLDFRAME_EXPORT_DISCOVERY=%REFERENCE%\discovery"
set "OLDFRAME_EXPORT_EMISSION=%REFERENCE%\emission.json"
py lift.py --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 --startup-report target\startup-discovery.json "%GAME_ROOT%\Warframe.exe" || exit /b 1
set "OLDFRAME_EXPORT_DISCOVERY="
set "OLDFRAME_EXPORT_EMISSION="
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-discovery -- "%GAME_ROOT%\Warframe.exe" "%REFERENCE%\discovery" || exit /b 1
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-emit -- "%GAME_ROOT%\Warframe.exe" "%REFERENCE%\emission.json" --discovery "%REFERENCE%\discovery" --output "%REFERENCE%\emission-rust" --compare src || exit /b 1

echo === Runtime tests and independent x86 checkpoint verification ===
cargo test --offline --locked --lib || exit /b 1
cargo build --offline --locked --bins || exit /b 1
set "OLDFRAME_EXPORT_VERIFICATION=%REFERENCE%\verification"
py verify_startup.py "%GAME_ROOT%\Warframe.exe" --native target\debug\warframe-u51-decoder-recomp.exe || exit /b 1
set "OLDFRAME_EXPORT_VERIFICATION="
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- "%REFERENCE%\verification" || exit /b 1

echo === Final formatting and whitespace gate ===
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format || exit /b 1
git diff --check || exit /b 1
echo PASS: startup Rust migration validation
