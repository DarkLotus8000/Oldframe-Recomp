# Oldframe Recomp

Static recompilation and preservation of Warframe U5.1 (32-bit closed beta, build `2012.12.31.16.20`, December 31, 2012) as a standalone native Windows client, including cache and asset tools. Original game files are supplied locally.

**Not yet bootable or playable.** Tested cache decoding and asset preview work. Bounded startup reaches part of engine initialization; `oldframe-game` now executes production startup continuously from the original PE entry and stops explicitly at the next untranslated CRT runtime boundary.

## Build and verify

Requires Windows, Python 3, Rust/Cargo and the matching U5.1 installation (`Warframe.exe`, `Cache.Windows`).

Run in CMD from the repository root:

```cmd
py -m pip install -r requirements-verify.txt
verify-startup.cmd "D:\Warframe 2012"
```

This generates code before building, tests startup against original x86 in Unicorn, and verifies caches and assets. Replace the installation path as needed.

Asset preview after building (Esc to close; use `--asset-info` for headless verification):

```cmd
target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --window
```

[Development instructions](AGENTS.md) · [Technical reference and current checkpoint](INTERNALS.md)

## Executable-wide automation

The ignored `target` analysis index drives a 12-worker semantic census and content-addressed modular IR. Optional Remill fallback blocks, exact-byte donor matches and Win32 metadata/SDK ABI contracts are attached as evidence while remaining separate from execution-verified startup coverage. Commands and tool locations are in [AGENTS.md](AGENTS.md); measured coverage is in [INTERNALS.md](INTERNALS.md).
