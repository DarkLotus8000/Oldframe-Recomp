@echo off
setlocal
cd /d "%~dp0.."
if /i "%~1"=="--reorganize" goto special
if /i "%~1"=="--inspect" goto special
if /i "%~1"=="--convert-metadata" goto special
if "%~1"=="" goto usage
if "%~2"=="" goto usage
if not "%~5"=="" goto usage
if "%~3"=="" (
    if not "%~4"=="" goto usage
    goto directory
)
if not "%~3"=="--workers" goto usage
if "%~4"=="" goto usage

:directory
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
if "%~3"=="" (
    target\native-cli\release\oldframe-archive-export.exe --directory "%~1" "%~2"
) else (
    target\native-cli\release\oldframe-archive-export.exe --directory "%~1" "%~2" --workers "%~4"
)
exit /b %errorlevel%

:special
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if not "%~4"=="" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
target\native-cli\release\oldframe-archive-export.exe %1 "%~2" "%~3"
exit /b %errorlevel%

:usage
echo Usage: tools\extract-assets.cmd CACHE_DIRECTORY NEW_OUTPUT_DIRECTORY [--workers N^|auto]
echo        tools\extract-assets.cmd --reorganize OLD_OUTPUT_DIRECTORY NEW_OUTPUT_DIRECTORY
echo        tools\extract-assets.cmd --inspect MERGED_OUTPUT_DIRECTORY REPORT_JSON
echo        tools\extract-assets.cmd --convert-metadata MERGED_OUTPUT_DIRECTORY NEW_METADATA_DIRECTORY
exit /b 2
