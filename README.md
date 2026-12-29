# Oldframe Recomp

Static recompilation and preservation of Warframe U5.1 (32-bit closed beta, build `2012.12.31.16.20`, December 31, 2012) as a standalone native x86-64 Windows client, including cache and asset tools. Original game files are supplied locally.

**Not yet bootable or playable.** Tested cache decoding and asset preview work. Bounded startup reaches part of engine initialization; `oldframe-game` now executes production startup continuously from the original PE entry and stops explicitly at the next unresolved runtime boundary. The project is also temporarily on pause, but feel free to contribute anyway!

## Architecture

The production target is `x86_64-pc-windows-msvc` (PE32+), executing the original x86/PE32 game semantics with 32-bit guest addresses, registers, pointers, stack and structure layouts. Windows host APIs use native-width values behind explicit marshalling. The i686 Remill bridge remains a reference artifact; a separate AMD64 bridge now compiles and independently matches its bounded original-x86 cases, but those objects are not yet admitted into production. Complete functions still require target-specific dependency closure and execution evidence before integration.

## Build and verify

Requires 64-bit Windows, the x86-64 MSVC Rust/Cargo toolchain and the matching U5.1 installation (`Warframe.exe`, `Cache.Windows`). Independent verification uses the bundled native Unicorn 2.1.4 DLL in `tools/unicorn/x64` (see [dependency notices](tools/unicorn/README.md)).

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

Claude users working on authorized security research can consult Anthropic's [Cyber Verification Program (CVP)](https://support.claude.com/en/articles/14604842-cyber-verification-program). Eligibility and permitted research are determined by Anthropic; participation is not guaranteed for game preservation.

[Development instructions](AGENTS.md) · [Technical reference and current checkpoint](INTERNALS.md)
