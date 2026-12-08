@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "MANIFEST=tools\native-cli\Cargo.toml"
set "NATIVE_TARGET=target\native-cli"
if not defined REMILL_COMPILE_LIMIT set "REMILL_COMPILE_LIMIT=0"
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-remill-audit -- "%GAME_ROOT%" || exit /b 1
if "%OLDFRAME_COMPACT_LOG%"=="1" (
    cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-remill-compile -- --limit "%REMILL_COMPILE_LIMIT%" 2>target\remill-compile-progress.log
    if errorlevel 1 (
        type target\remill-compile-progress.log
        exit /b 1
    )
    findstr /v /b /c:"LLVM objects: " target\remill-compile-progress.log
    echo Full LLVM progress: target\remill-compile-progress.log
) else (
    cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-remill-compile -- --limit "%REMILL_COMPILE_LIMIT%" || exit /b 1
)
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-remill-link-dependencies || exit /b 1
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-remill-integration-evidence || exit /b 1
if /i not "%~2"=="--defer-worklist" (
    call tools\next-work.cmd || exit /b 1
)
cargo run --quiet --release --offline --locked --manifest-path "%MANIFEST%" --target-dir "%NATIVE_TARGET%" --bin oldframe-log -- "integration evidence prepared; ABI and execution verification remain required" || exit /b 1
