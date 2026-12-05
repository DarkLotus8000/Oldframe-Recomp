# Oldframe Recomp

Static recompilation and preservation of Warframe U5.1 (32-bit closed beta, build `2012.12.31.16.20`, December 31, 2012) as a standalone native Windows client, including cache and asset tools. Original game files are supplied locally.

**Not yet bootable or playable.** Tested cache decoding and asset preview work. Bounded startup reaches part of engine initialization; `oldframe-game` remains a runtime scaffold.

## Build and verify

Requires Windows, Python 3, Rust/Cargo and the matching U5.1 installation (`Warframe.exe`, `Cache.Windows`).

Run in CMD from the repository root:

```cmd
py -m pip install -r requirements-verify.txt
verify-startup.cmd "D:\Warframe 2012"
```

This generates code before building, tests startup against original x86 in Unicorn, and verifies caches and assets. Replace the installation path as needed.

Executable-wide automation uses the persistent IDA function index to classify reusable instruction semantics independently of the bounded startup path. The first run populates a content-addressed per-function cache; later runs only revisit functions affected by executable or translator changes:

```cmd
py tools\bulk_translation.py "D:\Warframe 2012" --workers 12
```

The generated report at `target\bulk-translation-report.json` separates exact IDA-indexed instructions, translator-supported semantics, independently schedulable basic blocks, unresolved indirect control flow, and execution-verified coverage.

Asset preview after building (Esc to close; use `--asset-info` for headless verification):

```cmd
target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --window
```

[Development instructions](AGENTS.md) · [Technical reference and current checkpoint](INTERNALS.md)
