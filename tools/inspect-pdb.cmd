@echo off
setlocal
cd /d "%~dp0.."
if "%~1"=="" goto usage
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if not "%~4"=="" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-pdb-inspect || exit /b 1
target\native-cli\release\oldframe-pdb-inspect.exe "%~1" "%~2" "%~3"
exit /b %errorlevel%

:usage
echo Usage: tools\inspect-pdb.cmd EXECUTABLE PDB NEW_JSON_REPORT
exit /b 2
