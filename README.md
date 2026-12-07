# Oldframe Recomp

Static recompilation and preservation of Warframe U5.1 (32-bit closed beta, build `2012.12.31.16.20`, December 31, 2012) as a standalone native Windows client, including cache and asset tools. Original game files are supplied locally.

**Not yet bootable or playable.** Tested cache decoding and asset preview work. Bounded startup reaches part of engine initialization; `oldframe-game` now executes production startup continuously from the original PE entry and stops explicitly at the next untranslated CRT runtime boundary.

## Build and verify

Requires Windows, Rust/Cargo, the host-architecture Unicorn 2.1 DLL, and the matching U5.1 installation (`Warframe.exe`, `Cache.Windows`). Python is not required for generation, verification or building. The IDA database exporter still uses IDAPython.

Run in CMD from the repository root:

```cmd
verify-startup.cmd "D:\Warframe 2012"
```

Set `UNICORN_DLL` to an existing `unicorn.dll` or its directory if it is not found automatically. The verifier searches `target/unicorn`, PATH and common installed Python package directories without invoking Python. A standalone Unicorn 2.1 DLL can be used instead.

This generates code entirely in Rust before building, tests startup against original x86 in Unicorn, and verifies caches and assets. Replace the installation path as needed.

Asset preview after building (Esc to close; use `--asset-info` for headless verification):

```cmd
target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --window
```

[Development instructions](AGENTS.md) · [Technical reference and current checkpoint](INTERNALS.md)
