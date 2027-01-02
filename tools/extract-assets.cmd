@echo off
setlocal
cd /d "%~dp0.."
if /i "%~1"=="--reorganize" goto special
if /i "%~1"=="--inspect" goto special
if /i "%~1"=="--convert-metadata" goto special
if /i "%~1"=="--inspect-file" goto special
if /i "%~1"=="--inspect-models" goto special
if /i "%~1"=="--inventory" goto inventory
if /i "%~1"=="--extension-summary" goto special
if /i "%~1"=="--preview-textures" goto preview_textures
if /i "%~1"=="--preview-audio" goto special
if /i "%~1"=="--texture-chunks" goto texture_chunks
if /i "%~1"=="--bc1-png" goto texture
if /i "%~1"=="--bc1-dds" goto texture
if /i "%~1"=="--reordered-bc1-png" goto texture
if /i "%~1"=="--reordered-bc1-dds" goto texture
if /i "%~1"=="--bc5-normal-png" goto texture
if /i "%~1"=="--bc5-dds" goto texture
if /i "%~1"=="--reordered-dxt3-png" goto texture
if /i "%~1"=="--reordered-dxt3-dds" goto texture
if /i "%~1"=="--reordered-dxt5-normal-png" goto texture
if /i "%~1"=="--reordered-dxt5-dds" goto texture
if /i "%~1"=="--reordered-dxt5-png" goto texture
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

:preview_textures
if "%~4"=="" goto special
if /i not "%~4"=="--chunk-evidence" goto usage
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if "%~5"=="" goto usage
if not "%~6"=="" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
target\native-cli\release\oldframe-archive-export.exe %1 "%~2" "%~3" --chunk-evidence "%~5"
exit /b %errorlevel%

:texture_chunks
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if "%~4"=="" goto usage
if not "%~5"=="" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
target\native-cli\release\oldframe-archive-export.exe %1 "%~2" "%~3" "%~4"
exit /b %errorlevel%

:inventory
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if not "%~5"=="" goto usage
if not "%~4"=="" if not "%~4"=="--probe" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
if "%~4"=="" (
    target\native-cli\release\oldframe-archive-export.exe --inventory "%~2" "%~3"
) else (
    target\native-cli\release\oldframe-archive-export.exe --inventory "%~2" "%~3" --probe
)
exit /b %errorlevel%

:texture
if "%~2"=="" goto usage
if "%~3"=="" goto usage
if "%~4"=="" goto usage
if "%~5"=="" goto usage
if "%~6"=="" goto usage
if not "%~7"=="" goto usage
cargo build --quiet --release --offline --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-archive-export || exit /b 1
target\native-cli\release\oldframe-archive-export.exe %1 "%~2" "%~3" "%~4" "%~5" "%~6"
exit /b %errorlevel%

:usage
echo Usage: tools\extract-assets.cmd CACHE_DIRECTORY NEW_OUTPUT_DIRECTORY [--workers N^|auto]
echo        tools\extract-assets.cmd --reorganize OLD_OUTPUT_DIRECTORY NEW_OUTPUT_DIRECTORY
echo        tools\extract-assets.cmd --inspect MERGED_OUTPUT_DIRECTORY REPORT_JSON
echo        tools\extract-assets.cmd --convert-metadata MERGED_OUTPUT_DIRECTORY NEW_METADATA_DIRECTORY
echo        tools\extract-assets.cmd --inventory MERGED_OUTPUT_DIRECTORY REPORT_JSON [--probe]
echo        tools\extract-assets.cmd --inspect-file INPUT_FILE REPORT_JSON
echo        tools\extract-assets.cmd --inspect-models MERGED_OUTPUT_DIRECTORY REPORT_JSON
echo        tools\extract-assets.cmd --extension-summary MERGED_OUTPUT_DIRECTORY REPORT_JSON
echo        tools\extract-assets.cmd --preview-textures MERGED_OUTPUT_DIRECTORY NEW_PREVIEW_DIRECTORY [--chunk-evidence REPORT_JSON]
echo        tools\extract-assets.cmd --preview-audio MERGED_OUTPUT_DIRECTORY NEW_PREVIEW_DIRECTORY
echo        tools\extract-assets.cmd --texture-chunks MERGED_OUTPUT_DIRECTORY ORIGINAL_CACHE_DIRECTORY REPORT_JSON
echo        tools\extract-assets.cmd --bc1-png INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --bc1-dds INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --reordered-bc1-png INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --reordered-bc1-dds INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --bc5-normal-png INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --bc5-dds INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --reordered-dxt3-png INPUT OUTPUT WIDTH HEIGHT MIP_ORDER
echo        tools\extract-assets.cmd --reordered-dxt3-dds INPUT OUTPUT WIDTH HEIGHT MIP_ORDER
echo        tools\extract-assets.cmd --reordered-dxt5-normal-png INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --reordered-dxt5-dds INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
echo        tools\extract-assets.cmd --reordered-dxt5-png INPUT OUTPUT WIDTH HEIGHT SMALLEST_FIRST_OR_LARGEST_FIRST
exit /b 2
