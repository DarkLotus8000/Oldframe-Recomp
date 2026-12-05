# Oldframe Recomp

## Goal and scope

Statically translate every actual executable instruction of Warframe U5.1 (PE32, build `2012.12.31.16.20`, December 31, 2012), including uncommon and failure paths. Booting the title screen and playing the tutorial with movement and combat are intermediate milestones. Do not treat padding or embedded data as code without evidence.

This is historical preservation of the executable, cache, assets and related formats for independent local use, not online cheating or interaction with official live services. Use SpaceNinjaServer only for server-dependent tests; title-screen verification must be independent of it. Respect applicable rights and tool restrictions.

## Local environment

Use native Windows and CMD from the repository root.

- Checkout: `D:\GitHub\Oldframe-Recomp`
- Original installation (read-only): `D:\Warframe 2012`, including `Warframe.exe`, `Cache.Windows` and the original supporting files.
- Persistent IDA Pro 9.5 database: `C:\Tools\IDA-Databases\Warframe-U5.1.i64`. Reuse it instead of repeating initial autoanalysis; close MCP leases after use.
- REA: `rea-agents` 6.10.1, `REA_ANALYSIS_PROVIDER=ida`, `REA_IDA_MCP_CONFIG=C:\Users\Arch\rea\ida-mcp.json`; adapter `idalib-mcp --stdio --max-workers 1`. Check providers with `binary_session(refresh_candidates=true)` when needed.
- Ghidra: `GHIDRA_INSTALL_DIR=C:\Tools\ghidra_12.2_PUBLIC`, JDK 25 via `JAVA_HOME`.
- ProcMon: `C:\Tools\Procmon\Procmon64.exe`. Use bounded, filtered traces when diagnosing real loader/filesystem or runtime behavior, not repeated boots at known unsupported boundaries.

Prefer focused IDA/Hex-Rays, REA, Ghidra or direct PE/Capstone analysis as appropriate. Reuse cached evidence; avoid unnecessary large tool outputs. Decompiler results are evidence, not proof of equivalence.

## Development

- Inspect the working tree and the current checkpoint in [INTERNALS.md](INTERNALS.md). Preserve existing work and do not edit the same checkout concurrently with another agent.
- Maximize accurate translation throughput per agent usage. Prefer recursive, automated bulk discovery, reusable instruction semantics and differential verification over manual address-by-address work. Benchmark substantial automation improvements.
- Track discovered, translated and execution-verified instructions separately; do not discard supported code because a fixture does not exercise it. Preserve unresolved edges, imports and alternatives explicitly. Never fabricate successful execution or weaken regression coverage.
- Keep generated code modular and write only when changed. Generated files and analysis caches are disposable; invalidate by relevant content and regenerate rather than adding unnecessary versions or migrations. Edit generators, not generated output.
- Keep production guest state, real Windows interfaces, allocator and resource lifetimes separate from deterministic verification fixtures. Derive installation paths and command-line state from the running process; preserve no-argument launch and original defaults without injected options.
- Work autonomously through recoverable failures. Report what actually requires desktop testing; avoid redundant builds, analysis, full-suite replays and Git operations.
- Use at most one consecutive blank line in handwritten and generated code. Keep code maintainable and documentation concise; retain unique technical findings and one current checkpoint in INTERNALS.md rather than appending session reports. Detailed history belongs in Git and generated reports.

## Validation

Install dependencies once with `py -m pip install -r requirements-verify.txt`.

```cmd
verify-startup-checkpoint.cmd "D:\Warframe 2012" <checkpoint-label>
verify-startup-debug.cmd "D:\Warframe 2012"
verify-startup.cmd "D:\Warframe 2012"
```

Use the focused command for small startup iterations (replace the checkpoint placeholder); use the full debug suite for startup coverage and the optimized suite for meaningful milestones including cache/asset regressions. Use the README preview command when changing window/rendering behavior.

Refresh the IDA index with `tools/export_ida_analysis.py` from the persistent database only when necessary. The current indexed discovery command is:

```cmd
py lift.py --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --startup-report target\startup-discovery.json "D:\Warframe 2012"
```

Use `--analysis-expand N` for bounded expansion and `tools/discovery_frontier.py` to inspect unresolved dependencies until this workflow is further automated. Keep analysis evidence and test results reproducible; record failures and unverified work accurately.

## Git

Leave changes for the user to review, stage, commit and push. Do not stage, commit, create branches/worktrees or push unless explicitly requested. Never reset or rewrite history, overwrite unrelated changes, or commit proprietary inputs, extracted assets, generated translations, analysis databases or local logs.
