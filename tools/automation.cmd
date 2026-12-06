@echo off
setlocal
cd /d "%~dp0.."
set "GAME_ROOT=%~1"
if not defined GAME_ROOT set "GAME_ROOT=D:\Warframe 2012"
set "LUA_CATALOG=%~2"
if not defined LUA_CATALOG set "LUA_CATALOG=D:\Downloads\steam2browser-win-x64 (1)\steam2info\extracted\67391_6\Tools\wscite\evolution.api"
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-bulk-translation -- "%GAME_ROOT%" || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-index-coverage -- "%GAME_ROOT%" --output target\index-coverage.json || exit /b 1
if not defined REMILL_LIMIT set "REMILL_LIMIT=0"
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-remill-frontier -- "%GAME_ROOT%" --limit "%REMILL_LIMIT%" || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-cross-version-match -- "%GAME_ROOT%" || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-normalized-donor-match -- "%GAME_ROOT%" --output target\normalized-donor-matches.json || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-winmd-export -- target\win32metadata\71.0.45-preview\Windows.Win32.winmd target\win32metadata\win32-api.json || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-winapi-abi -- --lib-dir "D:\Windows Kits\10\Lib\10.0.28000.0\um\x86" --lib-dir "D:\Windows Kits\10\Lib\10.0.28000.0\ucrt\x86" || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-winapi-bindings -- --installation "%GAME_ROOT%" || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-translation-ir -- "%GAME_ROOT%" || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-lua-api-evidence -- "%GAME_ROOT%" "%LUA_CATALOG%" || exit /b 1
cargo run --release --locked --manifest-path tools\native-cli\Cargo.toml --target-dir target\native-cli --bin oldframe-lua-xrefs -- "%GAME_ROOT%" || exit /b 1
