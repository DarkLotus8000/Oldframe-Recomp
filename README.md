# Oldframe Recomp

Static recompilation and preservation of Warframe U5.1 (32-bit closed beta, build `2012.12.31.16.20`) as a standalone native x86-64 Windows client. Original game files are supplied locally.

**Not yet bootable or playable.** Cache decoding and asset preview work; production startup remains incomplete.

## Build and verify

Requires 64-bit Windows, the x86-64 MSVC Rust/Cargo toolchain and the matching U5.1 installation (`Warframe.exe`, `Cache.Windows`). Unicorn is [bundled](tools/unicorn/README.md) for independent verification.

Run from the repository root in CMD:

```cmd
verify-startup.cmd "D:\Warframe 2012"
```

Asset preview after building (Esc to close; use `--asset-info` for headless verification):

```cmd
target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --window
```

If Claude incorrectly refuses legitimate reverse-engineering tasks, eligible users may consider applying to Anthropic's [Cyber Verification Program (CVP)](https://support.claude.com/en/articles/14604842-cyber-verification-program), which can reduce cybersecurity-related false refusals for approved work.

[Development instructions](AGENTS.md) · [Technical reference and current checkpoint](INTERNALS.md)
