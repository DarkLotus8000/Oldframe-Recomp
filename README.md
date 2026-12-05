# Oldframe Recomp

Static recompilation and preservation of the original 32-bit Warframe U5.1 closed-beta build (`2012.12.31.16.20`, December 31, 2012). The goal is a standalone native Windows client for local use, alongside tools for historical cache files and assets. Original game files are supplied locally, not distributed here.

## Status

**Early development — not bootable or playable yet.**

- Tested synchronous cache reading and decompression work, including a standalone preview of the original SigninReward texture.
- Bounded translated startup passes CRT initialization, all 2,290 constructors, WinMain subsystem registration, and part of engine initialization.
- The separate `oldframe-game` target is a production-runtime scaffold, not a working client.

See [INTERNALS.md](INTERNALS.md) for the latest verified checkpoint and technical details.

## Requirements

- Windows, Python 3, Rust/Cargo and CMD.
- A matching Warframe U5.1 installation, including `Warframe.exe` and `Cache.Windows`.

## Build and verify

Run from the repository root, replacing the example installation path as needed:

```cmd
py -m pip install -r requirements-verify.txt
verify-startup.cmd "D:\Warframe 2012"
```

This generates the Rust translations locally, builds and tests the project, compares translated startup against original x86 in Unicorn, and checks cache decoding and asset loading. Generated files must exist before building with Cargo.

After a successful build, open the asset preview:

```cmd
target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --window
```

Use `--asset-info` for headless asset verification. Close the preview with Esc or the close button.

For development and focused verification, see [AGENTS.md](AGENTS.md).
