@echo off
setlocal
cd /d "%~dp0"
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
call tools\generate.cmd "%GAME_ROOT%\Warframe.exe" || exit /b 1
cargo run --offline --locked --quiet --manifest-path tools\native-cli\Cargo.toml --bin oldframe-format || exit /b 1
py -m unittest discover -s tests -t . || exit /b 1
cargo test --offline || exit /b 1
cargo build --release --offline || exit /b 1
call tools\verify-native.cmd "%GAME_ROOT%\Warframe.exe" || exit /b 1
target\release\warframe-u51-decoder-recomp.exe "%GAME_ROOT%" || exit /b 1
target\release\warframe-u51-decoder-recomp.exe "%GAME_ROOT%" --asset-info || exit /b 1
