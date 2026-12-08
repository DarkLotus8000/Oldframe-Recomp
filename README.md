# Oldframe Recomp

Static recompilation and preservation of Warframe U5.1 (32-bit closed beta, build `2012.12.31.16.20`, December 31, 2012) as a standalone native Windows client, including cache and asset tools. Original game files are supplied locally.

**Not yet bootable or playable.** Tested cache decoding and asset preview work. Bounded startup reaches part of engine initialization; `oldframe-game` now executes production startup continuously from the original PE entry and stops explicitly at the next untranslated CRT runtime boundary.

## Build and verify

Requires Windows, Rust/Cargo and the matching U5.1 installation (`Warframe.exe`, `Cache.Windows`). Independent verification uses the native Unicorn 2.1 DLL; if it is not already present, run `tools\vendor-unicorn.cmd` once to install the pinned upstream x64 release into `tools/unicorn/x64` (see [dependency notices](tools/unicorn/README.md)).

Run in CMD from the repository root:

```cmd
verify-startup.cmd "D:\Warframe 2012"
```

The verifier automatically searches the repository-local DLL for the host architecture, then `target/unicorn` and PATH. `UNICORN_DLL` or `--unicorn` can override the default.

This generates code entirely in Rust before building, tests startup against original x86 in Unicorn, and verifies caches and assets. Replace the installation path as needed.

Asset preview after building (Esc to close; use `--asset-info` for headless verification):

```cmd
target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --window
```

For regenerating the saved IDA analysis index, see the native exporter instructions in [AGENTS.md](AGENTS.md).

[Development instructions](AGENTS.md) · [Technical reference and current checkpoint](INTERNALS.md)
