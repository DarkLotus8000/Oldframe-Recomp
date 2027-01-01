@echo off
setlocal
cd /d "%~dp0.."
if "%~1"=="" goto usage
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if not "%~5"=="" goto usage
set "DONOR_INDEX=%~4"
if not defined DONOR_INDEX set "DONOR_INDEX=target\ee-function-index.json"
cargo run --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-normalized-donor-match -- "%~1" --ee-executable "%~2" --ee-pdb "%~3" --ee-index "%DONOR_INDEX%"
exit /b %errorlevel%

:usage
echo Usage: tools\match-pdb.cmd INSTALLATION DONOR_EXECUTABLE DONOR_PDB [DONOR_INDEX]
exit /b 2
