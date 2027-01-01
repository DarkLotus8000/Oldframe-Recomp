@echo off
setlocal
cd /d "%~dp0.."
if /i "%~1"=="--reorganize" goto reorganize
if "%~1"=="" goto usage
if "%~2"=="" goto usage
if not "%~3"=="" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
target\native-cli\release\oldframe-archive-export.exe --directory "%~1" "%~2"
exit /b %errorlevel%

:reorganize
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if not "%~4"=="" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
target\native-cli\release\oldframe-archive-export.exe --reorganize "%~2" "%~3"
exit /b %errorlevel%

:usage
echo Usage: tools\extract-assets.cmd CACHE_DIRECTORY NEW_OUTPUT_DIRECTORY
echo        tools\extract-assets.cmd --reorganize OLD_OUTPUT_DIRECTORY NEW_OUTPUT_DIRECTORY
exit /b 2
