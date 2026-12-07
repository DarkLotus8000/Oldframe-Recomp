@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
set "REFERENCE=target\startup-migration"
set "OLDFRAME_COMPARE_STARTUP="
set "OLDFRAME_COMPARE_STARTUP_STAGES="
set "OLDFRAME_COMPARE_STARTUP_POLICY="
set "OLDFRAME_VERIFY_ONLY_CHECKPOINT="

echo === Native formatting and Python regressions ===
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format || exit /b 1
py -m unittest discover -s tests -t . || exit /b 1

echo === Rust tooling tests with actual Unicorn execution ===
py -c "import os,subprocess; from pathlib import Path; from unicorn.unicorn_py3.unicorn import uclib; subprocess.run(['cargo','test','--release','--offline','--locked','--manifest-path',r'tools\native-cli\Cargo.toml','--target-dir',r'target\native-cli'],env={**os.environ,'UNICORN_DLL':str(Path(uclib._name).resolve())},check=True)" || exit /b 1

echo === Integrated native startup generation ===
if exist target\startup-policy.json set "OLDFRAME_COMPARE_STARTUP_POLICY=target\startup-policy.json"
if exist "%REFERENCE%\emission-rust\startup_lifted.rs" set "OLDFRAME_COMPARE_STARTUP=%REFERENCE%\emission-rust"
if exist "%REFERENCE%\scan\reference.json" if exist "%REFERENCE%\discovery\fixture-reference.json" if exist "%REFERENCE%\discovery\production-reference.json" set "OLDFRAME_COMPARE_STARTUP_STAGES=%REFERENCE%"
set "CACHE_REFERENCE="
if exist "%REFERENCE%\lifted-rust.rs" set "CACHE_REFERENCE=%REFERENCE%\lifted-rust.rs"
if defined CACHE_REFERENCE (
    call tools\generate.cmd "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 --compare-cache "%CACHE_REFERENCE%" || exit /b 1
) else (
    call tools\generate.cmd "%GAME_ROOT%\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --analysis-expand 256 || exit /b 1
)
set "OLDFRAME_COMPARE_STARTUP="
set "OLDFRAME_COMPARE_STARTUP_STAGES="
set "OLDFRAME_COMPARE_STARTUP_POLICY="

echo === Runtime tests and independent x86 checkpoint verification ===
cargo test --offline --locked --lib || exit /b 1
cargo build --offline --locked --bins || exit /b 1
call tools\verify-native.cmd "%GAME_ROOT%\Warframe.exe" --native target\debug\warframe-u51-decoder-recomp.exe || exit /b 1
echo === Saved independent dirty-memory and coverage oracle ===
if exist "%REFERENCE%\verification\coverage-reference.json" (
    cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- --compare-current "%REFERENCE%\verification\coverage-reference.json" || exit /b 1
)
if exist "%REFERENCE%\verification\dirty-reference.json" if exist "%REFERENCE%\verification\coverage-reference.json" (
    cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-startup-verification -- "%REFERENCE%\verification" || exit /b 1
    py -c "import base64,json,sys; from pathlib import Path; from tools.startup_trace import dirty_page_hashes; p=Path(sys.argv[1]); cases=json.loads((p/'dirty-input.json').read_text()); expected=json.loads((p/'dirty-reference.json').read_text()); actual=[dirty_page_hashes(base64.b64decode(row['before']),base64.b64decode(row['after']),row['live_stack'],row['page_size'],row['detailed']) for row in cases]; assert actual==expected, 'native snapshot ABI mismatch'; print('Native/reference snapshot ABI: MATCH')" "%REFERENCE%\verification" || exit /b 1
)

echo === Final formatting and whitespace gate ===
cargo run --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-format || exit /b 1
git diff --check || exit /b 1
echo PASS: startup Rust migration validation
