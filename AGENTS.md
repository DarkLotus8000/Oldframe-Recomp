# Oldframe Recomp

## Goal

Translate 100% of actual executable instructions of Warframe U5.1, including uncommon/failure paths, excluding padding/data without code evidence. Title screen and playable tutorial (movement/combat) are intermediate milestones. Historical preservation for independent local use, not online cheating or official live services. Respect applicable rights and tool restrictions. Use local SpaceNinjaServer only for server-dependent tests, not title-screen verification.

## Environment

Use Windows CMD in `D:\GitHub\Oldframe-Recomp`. Original installation `D:\Warframe 2012` is read-only.

- IDA Pro 9.5: reuse `C:\Tools\IDA-Databases\Warframe-U5.1.i64` and symbolized donor `C:\Tools\IDA-Databases\EE.i64`; close IDA/MCP leases before reopening.
- REA 6.10.1: `REA_ANALYSIS_PROVIDER=ida`, `REA_IDA_MCP_CONFIG=C:\Users\Arch\rea\ida-mcp.json`, adapter `idalib-mcp --stdio --max-workers 1`; provider check `binary_session(refresh_candidates=true)`.
- Ghidra: `GHIDRA_INSTALL_DIR=C:\Tools\ghidra_12.2_PUBLIC`, JDK 25 via `JAVA_HOME`.
- Remill/LLVM 17: `C:\Tools\remill\install`, dependencies `C:\Tools\remill\dependencies\install`; lifter `bin\remill-lift-17.exe`.
- .NET 10 SDK and Windows SDK `D:\Windows Kits\10`: WinMD metadata and x86 import ABI evidence. Cache the official `Windows.Win32.winmd` under ignored `target\win32metadata`.
- ProcMon: `C:\Tools\Procmon\Procmon64.exe`; bounded, filtered traces for real runtime/loader/filesystem diagnostics, not known incomplete boots.

Reuse analysis evidence; choose focused IDA/Hex-Rays, REA, Ghidra or PE/Capstone as appropriate. Decompilation is evidence, not proof.

## Development

- Inspect the working tree and [INTERNALS.md](INTERNALS.md). Preserve existing work; no concurrent edits to the same checkout.
- Prioritize executable-wide discovery, translation and differential verification. Maximize verified throughput per agent usage over incremental startup progress; see the automation frontier in INTERNALS.md.
- Track discovered, semantic-supported, generated-unverified and execution-verified code separately. Admit supported unverified code separately, retain unresolved paths/imports/edges, preserve regression coverage and report limitations accurately.
- Generate modular code; write only changed outputs. Edit generators, not generated files. Use content-based invalidation and regenerate disposable caches instead of versions, migration or backward compatibility.
- Separate production guest state, real Windows APIs, allocation and resource lifetimes from fixtures. Use actual process paths/arguments, original defaults and no-argument launch; inject no options.
- Work autonomously through recoverable failures. Avoid redundant builds, replays, analysis, large outputs and Git operations; report necessary desktop checks separately.
- At most one blank line between code sections throughout source, tests, documentation and generated code. Use one space between sentences in comments, docstrings and documentation. Preserve indentation and meaningful string contents. Run `py tools\check_formatting.py` after edits. Keep docs concise: unique technical evidence and one current checkpoint, not session logs. Use Git history/generated reports.

## Validation

Install dependencies as in README. Run the first command for focused iteration, the second for full debug startup coverage, the third for optimized milestones including cache/asset regressions. Use README's preview check for window/rendering changes.

```cmd
verify-startup-checkpoint.cmd "D:\Warframe 2012" <checkpoint-label>
verify-startup-debug.cmd "D:\Warframe 2012"
verify-startup.cmd "D:\Warframe 2012"
```

Refresh the persistent IDA index via `tools/export_ida_analysis.py` (`export_database(db, output_path, executable_path)`) when needed. Indexed discovery:

```cmd
py lift.py --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --startup-report target\startup-discovery.json "D:\Warframe 2012\Warframe.exe"
```

Use `--analysis-expand N` for bounded admission and `tools/discovery_frontier.py` for unresolved dependencies until automated.

Run census after translator changes (includes PE import inventory), then generate unverified IR (12 workers; use `--seed` or `--function-limit` to restrict IR generation):

```cmd
py tools\bulk_translation.py "D:\Warframe 2012"
py tools\generate_translation_ir.py "D:\Warframe 2012"
```

Generate fallback bitcode, donor evidence and typed import contracts with:

```cmd
py tools\remill_frontier.py "D:\Warframe 2012" --limit 256
py tools\cross_version_match.py "D:\Warframe 2012"
dotnet run --project tools\winmd-export -- target\win32metadata\71.0.45-preview\Windows.Win32.winmd target\win32metadata\win32-api.json
py tools\winapi_abi.py --lib-dir "D:\Windows Kits\10\Lib\10.0.28000.0\um\x86" --lib-dir "D:\Windows Kits\10\Lib\10.0.28000.0\ucrt\x86"
py tools\generate_winapi_bindings.py
```

Regenerate IR after these manifests change. Remill blocks remain generated-unverified until differential execution passes. Exact donor bytes validate naming evidence only; do not infer semantics from names or types alone.

## Git

User handles staging, commits and pushes. Do not stage, commit, branch, create worktrees or push unless explicitly requested. Never reset/rewrite history or overwrite unrelated work. Keep proprietary inputs, extracted assets, generated translations, databases and local logs out of Git.
