# Oldframe Recomp

## Goal

Discover, translate and differentially verify 100% of actual executable instructions of Warframe U5.1, including uncommon/failure paths; exclude padding/data without code evidence. The final executable must not require the original Warframe.exe or reverse-engineering/translation tools at runtime. Original caches, assets and DLLs may remain runtime dependencies. Retain the native Rust backend and statically link Remill-generated code with a shared runtime. Title screen and playable tutorial (movement/combat) are intermediate milestones. Historical preservation for independent local use, not online cheating or official live services. Respect applicable rights and tool restrictions. Use local SpaceNinjaServer only for server-dependent tests, not title-screen verification.

## Environment

Use Windows CMD in `D:\GitHub\Oldframe-Recomp`. Original installation `D:\Warframe 2012` is read-only.

- IDA Pro 9.5: reuse `C:\Tools\IDA-Databases\Warframe-U5.1.i64` and symbolized donor `C:\Tools\IDA-Databases\EE.i64`; close IDA/MCP leases before reopening.
- REA 6.10.1: `REA_ANALYSIS_PROVIDER=ida`, `REA_IDA_MCP_CONFIG=C:\Users\Arch\rea\ida-mcp.json`, adapter `idalib-mcp --stdio --max-workers 1`; provider check `binary_session(refresh_candidates=true)`.
- Ghidra: `GHIDRA_INSTALL_DIR=C:\Tools\ghidra_12.2_PUBLIC`, JDK 25 via `JAVA_HOME`.
- Remill/LLVM 17: `C:\Tools\remill\install`, dependencies `C:\Tools\remill\dependencies\install`; lifter `bin\remill-lift-17.exe`.
- Windows SDK `D:\Windows Kits\10`: WinMD metadata and x86 import ABI evidence. Cache the official `Windows.Win32.winmd` under ignored `target\win32metadata`.
- ProcMon: `C:\Tools\Procmon\Procmon64.exe`; bounded, filtered traces for real runtime/loader/filesystem diagnostics, not known incomplete boots.

Reuse cached analysis and batch address worklists; query only relevant functions/shards, not full reports or decompilations. Decompilation is evidence, not proof.

## Development

- Inspect the working tree and [INTERNALS.md](INTERNALS.md). Preserve existing work; no concurrent edits to the same checkout.
- Prioritize executable integration and batched differential verification of existing IR/Remill artifacts, while continuing code discovery. Maximize verified throughput per agent usage; do not repeat lifting or manual translation where reusable artifacts suffice.
- Track unique instruction addresses and indexed instances separately; distinguish discovered, semantic-supported, generated, executable and execution-verified coverage. Retain unresolved paths/imports/edges and regression coverage.
- Rust is the required language for project-owned runtime, translation, generation, analysis, verification, tests and build tooling. Use Rust bindings or native APIs for IDA, Capstone and Unicorn. Preserve complete index and execution evidence. Full retesting and artifact regeneration are acceptable. Replace the C++ Remill bridge only with verified bindings matching the installed headers, state layout, alignment and calling convention. External native libraries are not project-owned code. Preserve the executable integration goal throughout.
- Generate modular code; write only changed outputs. Edit generators, not generated files. Use content-based invalidation and regenerate disposable caches instead of versions, migration or backward compatibility.
- Separate production guest state, real Windows APIs, allocation and resource lifetimes from fixtures. Use actual process paths/arguments, original defaults and no-argument launch; inject no options.
- Work autonomously through recoverable failures. Avoid redundant builds, replays, analysis, large outputs and Git operations; report necessary desktop checks separately.
- At most one blank line between code sections throughout source, tests, documentation and generated code. Use one space between sentences in comments, docstrings and documentation. Preserve indentation and meaningful string contents. Run `cargo run --offline --locked --quiet --manifest-path tools\native-cli\Cargo.toml --bin oldframe-format` after edits. Keep native Rust tests alongside their implementations. Keep docs concise: unique technical evidence and one current checkpoint, not session logs. Use Git history/generated reports.

## Validation

Run `tools\verify-all.cmd` for full native tooling, generation and independent execution. Add `--reference` after the game path only when checking exact historical output; all saved reference files are required in that mode. Legitimate translation or semantic fixes must use normal fresh execution verification, not weaken historical comparisons. The gate runs the tooling library and the two executable targets containing unit tests; add any future executable test targets to `tools/verify-all.cmd`. The gate records native dispatcher observations separately in `target/startup-verification/dispatch-observations.json`; stop boundaries and summarized helper paths mean these are not exact instruction-path equivalence. Set `OLDFRAME_VERIFY_TRACE_DETAIL=1` to also record per-checkpoint counts and sample differences in `dispatch-checkpoints.json` (slower and opt-in). Historical generated-source comparison is performed before adding the single dispatcher observation call. The gate prints compact checkpoint summaries and stores per-case results in `target/startup-verification/checkpoint-results.txt`. Set `OLDFRAME_VERIFY_NATIVE_JOBS=1` for serial translated checkpoints, or `OLDFRAME_VERIFY_JOBS=1` for serial reference execution. Set `OLDFRAME_VERIFY_PROFILE=release` to benchmark optimized translated execution (the default debug profile avoids the expensive first release build). Use targeted checkpoints for focused changes and full verification at milestones.

Install dependencies as in README. Run focused, debug or release verification as appropriate; use README's preview check for rendering changes.

```cmd
verify-startup-checkpoint.cmd "D:\Warframe 2012" <checkpoint-label>
verify-startup-debug.cmd "D:\Warframe 2012"
verify-startup.cmd "D:\Warframe 2012"
```

Refresh the persistent IDA index using the native exporter documented below. Indexed discovery:

```cmd
tools\generate.cmd "D:\Warframe 2012\Warframe.exe" --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --report target\startup-discovery.json
```

Use `--analysis-expand N` for bounded admission. After indexed generation, run `tools\next-work.cmd` for the top 12 prioritized unresolved targets, or `tools\next-work.cmd 0xADDRESS` to prioritize an observed production blocker. Full candidate evidence stays in `target/agent-worklist.json`; inspect only the selected functions. Use `tools\function-evidence.cmd 0xADDRESS` to emit a local packet with indexed instructions, direct callers, CFG and current unverified lowering. For several addresses use one `oldframe-startup-index INSTALLATION --function ADDRESS --function ADDRESS --packet --compact --output PATH` invocation; compact packets keep original bytes, operands, CFG, unresolved forms and total caller counts, but omit generated Rust and cap caller samples at 16. Use full packets only when the omitted details are needed. Actual production blocker observations are recorded in `target/production-blockers.json`. Failed IR probes preserve reports under their `regressions/` directory; use `oldframe-ir-probe INSTALLATION --replay-report PATH` for fresh bounded replay of the failed instruction cases against current lowering. The compact worklist also ranks shared scan failures by affected indexed instructions. `tools\probe-production.cmd` runs the production binary and derives the prioritized blocker from its actual error output. A candidate is not execution-verified merely because IR or a Remill object exists. `tools\verify-leaf.cmd 0xADDRESS "D:\Warframe 2012"` runs a fresh bounded mixed-ABI differential probe for one eligible indexed leaf, even if it is not selected by the normal bridge shortlist. This is function-level bounded evidence, not unrestricted correctness. `tools\iterate-production.cmd "D:\Warframe 2012" 4` opts into experimental register-only leaf admission. It starts from the actual production blocker, freshly verifies the candidate with 256 differential cases, checks all startup checkpoints and requires a new observed blocker. It rolls back rejected trials by regenerating and rebuilding the last accepted manifest. Local `target/production-iteration/accepted.json` is identity-checked, including the Unicorn library used for the proof, and a previous accepted manifest is retained; normal generation does not use it unless `--admissions` is supplied. Stop on unsupported control flow, imports, memory contracts, repeated blockers or stale proofs. Never count bounded admission as unrestricted execution coverage.

Run the full automation pipeline with `tools\automation.cmd "D:\Warframe 2012"` (requires the cached EE index, WinMD and donor Lua catalog; optional second argument overrides catalog path). Lua source is recovered locally under ignored `target/lua-scripts`. The bulk semantic census reuses its complete prior report and cache when their content and all stage inputs match. The IR probe selects all groups in one traversal and verifies shard digests before reusing its case selection. Focused evidence reuse keys include exact original bytes, emitted code and fixture harness identity; unchanged successful cases can be reused after a translator change. For focused iteration use `tools\iterate.cmd "D:\Warframe 2012"` to refresh startup, semantic/IR and Remill evidence without rerunning donor, WinMD or Lua catalog analysis. It requires the existing auxiliary artifacts from the full automation pipeline. Add `--reuse-evidence` only for focused iteration. The Remill lifter cache identity includes the installed DLL and semantics files; specify external runtime dependencies using the semicolon-separated `OLDFRAME_REMILL_DEPENDENCIES` environment variable. ABI inspections are content checked and independent bridge reference cases run in parallel. For focused iteration run the relevant tools only; IR supports dependency seeds/limits with scope-specific output directories; `REMILL_LIMIT` controls batch size (default 0 = all eligible blocked candidates). Unchanged Remill nonzero-exit failures are reused only for identical lifter/guest-address/instruction-byte identities; timeouts and process errors are retried. Pass `--retry-failed` to `oldframe-remill-frontier` to retry cached failures. Lifting reports live progress every five seconds and saves individual content-checked receipts beside bitcode, so interrupted runs can resume without a completed frontier manifest. `target/remill-frontier/progress.json` records the latest batch snapshot; it is not a completed frontier manifest. Remill bitcode and donor names remain unverified evidence until independently validated. After the automation pipeline, `tools\prepare-integration.cmd` reuses cached LLVM audit and object results, resolves symbol dependencies and produces a compact next-work report. Run `tools\verify-integration.cmd` after preparing integration evidence to execute the seven native IR probe groups (including bounded finite floating-point SSE and repeated-string operations) and the bounded linked Remill bridge. Failures are nonzero exit codes with full evidence saved under `target/`. Full verification always executes fresh IR cases; use `tools\verify-integration.cmd "D:\Warframe 2012" --reuse-evidence` for focused iteration with content-keyed successful IR evidence (Remill bridge execution remains fresh). Synthetic Remill objects and the final linked bridge executable are cached with content and compiler-input digests. The bridge ABI and independent execution are still checked. IR original-x86 cases use independent workers (set `OLDFRAME_IR_JOBS=1` for serial runs). Do not equate LLVM validation, object compilation or bounded probe success with unrestricted guest execution or ABI parity.

## IDA index refresh

Use the separate `tools/ida-export` Cargo package with IDA Pro 9.5 and compatible LLVM/Clang. Close the database in IDA and release MCP leases before opening it. Export to a separate file and compare against an existing index from the same database before replacing established evidence. The normal toolchain does not depend on the IDA SDK. For the existing U5.1 database:

```cmd
set "IDADIR=C:\Program Files\IDA Professional 9.5"
set "PATH=%IDADIR%;%PATH%"
cargo run --release --manifest-path tools\ida-export\Cargo.toml -- "C:\Tools\IDA-Databases\Warframe-U5.1.i64" "D:\Warframe 2012\Warframe.exe" target\ida-analysis-rust.json --compare target\ida-analysis.json
```

Only replace `target/ida-analysis.json` after exact comparison passes. The native SDK exporter passed exact index parity for 44,130 functions and 3,956,350 indexed instructions (16.369 s). The Windows SDK binding linker warnings remain upstream; do not suppress them or treat this as unrestricted ABI validation.

## Git

User handles staging, commits and pushes. Leave changes unstaged at usage limits; autonomy, continuing while AFK and milestone completion do not authorize Git writes. Do not stage, commit, branch, create worktrees or push unless the user explicitly requests that Git action. Never reset/rewrite history or overwrite unrelated work. Keep proprietary inputs, extracted assets, generated translations, databases and local logs out of Git.

LLVM object compilation uses per-object receipts with checked artifact hashes and symbol metadata. Interrupted compilation can resume without a completed object manifest; complete Remill frontier reuse also checks the candidate inventory digest.

Production guest heap allocations reuse and coalesce freed ranges without changing deterministic fixtures. Translated out-of-range scalar/vector memory accesses terminate production with the guest PC, address, width and access type; this is a diagnostic boundary, not guest SEH delivery. Automatic scope discovery reuses decoded instructions within each pass sequence, but still recomputes dependency boundaries as verified callees become available.

The native Unicorn 2.1.4 verification dependency can be installed with `tools\vendor-unicorn.cmd` and is resolved automatically from `tools/unicorn/x64` on x64 hosts. No Python installation is needed. See `tools/unicorn/README.md` for upstream provenance and redistribution obligations; do not confuse this external open-source test dependency with proprietary game DLLs.
