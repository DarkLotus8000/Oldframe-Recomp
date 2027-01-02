# Specialist workflow reference

Read [AGENTS.md](../../AGENTS.md) first. See the [workflow README](README.md) for scheduler options and manual maintenance.

## Environment

Use the x86-64 MSVC Rust host toolchain; install the separate i686 Rust standard library only for reference verification.

- IDA Pro 9.5 databases: `C:\Tools\IDA-Databases\Warframe-U5.1.i64` and donor `C:\Tools\IDA-Databases\EE.i64`.
- REA: `REA_ANALYSIS_PROVIDER=ida`, `REA_IDA_MCP_CONFIG=C:\Users\Arch\rea\ida-mcp.json`; `idalib-mcp --stdio --max-workers 1`.
- Ghidra: `GHIDRA_INSTALL_DIR=C:\Tools\ghidra_12.2_PUBLIC`; JDK 25 via `JAVA_HOME`.
- Remill/LLVM 17: `C:\Tools\remill\install`; dependencies `C:\Tools\remill\dependencies\install`; lifter `bin\remill-lift-17.exe`. Override dependency dirs with `OLDFRAME_REMILL_DEPENDENCIES` (semicolon-separated).
- Windows SDK: `D:\Windows Kits\10`; cache official WinMD in `target\win32metadata`.
- ProcMon: `C:\Tools\Procmon\Procmon64.exe`; use bounded, filtered traces.

If a tool fails on long temporary paths, use an existing short writable `OLDFRAME_SHORT_TEMP` directory. Cache analysis; query only relevant functions/shards.

## Validation

```cmd
tools\verify-all.cmd
verify-startup-checkpoint.cmd "D:\Warframe 2012" <checkpoint-label>
verify-startup-debug.cmd "D:\Warframe 2012"
tools\verify-tooling.cmd --instructions
```

`--reference` checks historical outputs; it does not replace fresh verification. `--reuse-evidence` permits exact content-keyed receipts. For detailed dispatch comparisons set `OLDFRAME_VERIFY_TRACE_DETAIL=1`; for dirty-page diagnostics use `OLDFRAME_VERIFY_DIRTY_CHECKPOINT` and optionally `OLDFRAME_VERIFY_DIRTY_PAGE`.

Serial verification: `OLDFRAME_VERIFY_NATIVE_JOBS=1`, `OLDFRAME_VERIFY_JOBS=1` or `OLDFRAME_IR_JOBS=1` for their respective worker pools. `OLDFRAME_VERIFY_PROFILE=debug` or `release` overrides the build profile. Reports: `target\startup-verification\`.

```cmd
tools\generate.cmd "D:\Warframe 2012\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json
```

Use `--analysis-expand N` for bounded indexed admission. Use `tools\next-work.cmd 0xADDRESS` or `tools\function-evidence.cmd "0xADDRESS,0xADDRESS" "D:\Warframe 2012" --compact` for focused evidence. Omit `--compact` for full packets. Use `tools\probe-production.cmd --startup-only --already-built` for focused runtime ranking without loading semantic/LLVM evidence. Inspect `target\production-probe.log` after budget exhaustion.

Use `oldframe-ir-probe INSTALLATION --replay-report PATH` for failed cases, `tools\prepare-integration.cmd` and `tools\verify-integration.cmd` for integration. `tools\automation.cmd "D:\Warframe 2012"` runs full automation; `tools\iterate.cmd` / `tools\iterate-agent.cmd` are serial fallbacks. `REMILL_LIMIT=0` means all eligible candidates; `--retry-failed` retries lifting failures. Partial progress is not a completed manifest.

## AMD64 comparison

The full scheduled pipeline compares both i686 and AMD64 bridges against Unicorn; to repeat only the bridge comparison:

```cmd
target\native-cli\release\oldframe-remill-bridge-probe.exe "D:\Warframe 2012" --x64-experimental
```

For expanded comparisons add `--expand-register-arithmetic --original-prefixes 24 --memory-prefixes 16 --memory-arithmetic-prefixes 16 --register-blocks 32 --memory-blocks 32 --cases 256`. For one eligible leaf use `--leaf ADDRESS --cases 256`. `--prepare-production` uses the default expanded output directory and prepares opt-in comparison; `tools\probe-production.cmd --remill-production` tests the selected archive against Rust execution, not native-only admission.

Reports: `target\remill-bridge-expanded\report.json` (i686) and `target\remill-bridge-expanded\x64-experimental\x64-expanded-report.json`. Both must independently match original x86. Experimental admission (`tools\iterate-production.cmd`, `--admissions`) requires completed AMD64 evidence and fresh progression checks; preserve accepted manifests.

## IDA index refresh

Close IDA/MCP leases before using the separate native exporter (IDA Pro 9.5 and compatible LLVM/Clang).

```cmd
set "IDADIR=C:\Program Files\IDA Professional 9.5"
set "PATH=%IDADIR%;%PATH%"
cargo run --release --manifest-path tools\ida-export\Cargo.toml -- "C:\Tools\IDA-Databases\Warframe-U5.1.i64" "D:\Warframe 2012\Warframe.exe" target\ida-analysis-rust.json --compare target\ida-analysis.json
```

Replace the existing index only after exact comparison passes. Preserve executable hash and index identity.

[Previous detailed workflow reference](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/bda2e1c1aeaf9b28f87f8051898eb6294659841c/tools/workflow/agent-reference.md).

## Local donor and archive tools

```cmd
tools\match-pdb.cmd "installation" "EE.exe" "EE.pdb" "target\ee-function-index.json"
tools\inspect-pdb.cmd "native.exe" "native.pdb" "target\native-symbols.json"
tools\extract-assets.cmd "cache directory" "new export directory" [--workers N|auto]
tools\extract-assets.cmd --reorganize "legacy export directory" "new export directory"
tools\extract-assets.cmd --inspect "merged export directory" target\asset-inspection.json
tools\extract-assets.cmd --convert-metadata "merged export directory" "new metadata directory"
tools\extract-assets.cmd --inventory "merged export directory" target\asset-types.json [--probe]
tools\extract-assets.cmd --inspect-file "file" target\asset-signature.json
tools\extract-assets.cmd --extension-summary "merged export directory" target\extension-summary.json
tools\extract-assets.cmd --preview-textures "merged export directory" "new preview directory"
tools\extract-assets.cmd --preview-audio "merged export directory" "new audio directory"
tools\extract-assets.cmd --bc1-png "raw blocks" "preview.png" WIDTH HEIGHT smallest-first
tools\extract-assets.cmd --bc5-normal-png "raw blocks" "preview.png" WIDTH HEIGHT smallest-first
tools\extract-assets.cmd --bc5-dds "raw blocks" "texture.dds" WIDTH HEIGHT smallest-first
tools\extract-assets.cmd --reordered-dxt5-normal-png "raw blocks" "preview.png" WIDTH HEIGHT smallest-first
tools\extract-assets.cmd --reordered-dxt5-dds "raw blocks" "texture.dds" WIDTH HEIGHT smallest-first
tools\extract-assets.cmd --reordered-dxt5-png "raw blocks" "raw.png" WIDTH HEIGHT smallest-first
```

The donor tool reads matching public function names and generates a symbol inventory and Rust address aliases in `target`. It does not change callable symbols or infer an ABI.

The exporter merges safe logical filenames across cache pairs. Extraction defaults to all logical CPUs, limited by archive pairs; `--workers N` overrides the count. Collisions and unsafe names are preserved under `_oldframe/unmapped`; manifests identify their original paths. Reorganization merges completed version 1 or 2 exports into a fresh directory, checks hashes and leaves the originals intact. Inspection summarizes fallback reasons. Metadata conversion writes a full-path `Packages.json` inventory with optional reference and data fields. `Packages.metadata.json` preserves original record order, flags, newline markers and exact ordered variants; its base records correspond to the first `record_count` view entries. Variant-only paths follow. `Languages.json` is a flat path-to-text dictionary; `Languages.metadata.json` retains format details and distinct catalogs. Declared locales do not imply separate translation payloads. Version-74 dependency catalogs write one `Dependencies.json` path-to-references dictionary, omitting empty reference lists; repeated targets remain in order. `Dependencies.metadata.json` preserves directory and entry order, packed flags (zero when omitted), nonzero empty-range offsets and ordered alternate groups. Rejoin base references by full path before applying variant group deltas. Identical `Dependancies.bin` and `Deps.bin` aliases share an output. The observed version-2 `Preprocess.bin` layout exports its trailing strings; the opaque prefix stays in `Preprocess.metadata.json`. No meaning is inferred for the unknown prefix or flags. Simple, unambiguous assignment blocks appear as structured JSON; their exact original text remains in metadata. Inventory uses logical extensions, including extensionless entries; `--probe` reads a bounded prefix of every export. Explicit BC1, BC5 and reordered DXT5 conversion requires known dimensions and mip order (`smallest-first` or `largest-first`); DDS preserves compressed blocks; PNG is a normal-map preview with reconstructed blue. Reordered DXT5 deinterleaves 16 KiB chunks before splitting mips and uses alpha and green for normal previews. Batch previews require matching full power-of-two mip-chain sizes and strong adjacent-mip agreement for BC1 (including reordered BC1) or reordered DXT5; all results are candidates. Independently consistent higher mip levels can be paired using matching archive paths, exact sizes and the observed header layout. Nearly transparent RGBA previews also include separate opaque RGB and grayscale alpha views. Metadata selects reordered DXT3 (explicit four-bit alpha) or uncompressed BGRA. Single-level textures require matching stored channel statistics; no mip order is inferred from size alone. Exact BC1/DXT5 metadata dimensions disambiguate rectangular mip chains while retaining spatial mip validation. Valid ICO and uncompressed Windows BMP files are copied unchanged. The manifest records unresolved files and reasons why additional mip payloads were not used. Raw RGBA PNG preserves decoded channels; normal-like previews reconstruct blue. Audio previews pair unique logical WAV payloads with matching headers; observed mono and stereo MS ADPCM blocks decode to PCM16 WAV at the stored sample rate, including size-verified split payloads. Version-1 WMA2 packets and their validated seek table are wrapped losslessly in XWMA. Unknown codecs and unverified split payloads remain unresolved; standard RIFF WAV files are copied unchanged. No authoritative automatic format admission or cache repacking.
