# Oldframe workflow reference

Read only the section needed for the current task. The concise root AGENTS.md is the routine workflow. For current command behavior, consult the scripts and workflow README.

## Architecture

Run target\native-cli\release\oldframe-remill-bridge-probe.exe "D:\Warframe 2012" --x64-experimental after the usual full pipeline. Expanded migration: add --expand-register-arithmetic --original-prefixes 24 --memory-prefixes 16 --memory-arithmetic-prefixes 16 --register-blocks 32 --memory-blocks 32 --cases 256. Reports: target/remill-bridge-expanded/report.json (i686) and target/remill-bridge-expanded/x64-experimental/x64-expanded-report.json (AMD64). Both hosts compare independently against Unicorn; either divergence fails the experiment. Complete blocks require exact indexed fallthrough; scalar-memory blocks allow multiple bounded accesses through one unchanged base (displacements within 32 bytes of the first access). For a known eligible leaf use --leaf ADDRESS --x64-experimental --cases 256. For opt-in live comparison, add `--prepare-production` (selects complete register-only blocks in the current production discovery inventory). Run `tools\probe-production.cmd --remill-production` to build and probe with the Cargo feature; it uses a separate build directory from the normal game. `--prepare-production` uses the default expanded output directory (no custom `--output`). The archive is compared against actual Rust production state, not native-only admission. See AGENTS.md for constraints.

## Environment

For long Windows paths, LLVM/bridge tools use extended paths; Remill stages only incompatible output paths. If the temporary directory is itself too long, set `OLDFRAME_SHORT_TEMP` to an existing short writable directory. The native game opts into Windows long-path support; system policy and guest buffer contracts remain unchanged.

Use `oldframe-normalized-donor-match INSTALLATION --reference-evidence` to add optional decoded string/import candidates. These are not verified ABI matches.

Use Windows CMD in `D:\GitHub\Oldframe-Recomp`. Original installation `D:\Warframe 2012` is read-only. Use an x86-64 MSVC Rust host toolchain for the regular Cargo build and production executable (verify with `rustc -vV`). Install the separate i686 Rust standard library only for the existing reference bridge. The normal scripts use the host-default Cargo target and existing output paths; do not globally override them to i686.

- IDA Pro 9.5: reuse `C:\Tools\IDA-Databases\Warframe-U5.1.i64` and symbolized donor `C:\Tools\IDA-Databases\EE.i64`; close IDA/MCP leases before reopening.
- REA 6.10.1: `REA_ANALYSIS_PROVIDER=ida`, `REA_IDA_MCP_CONFIG=C:\Users\Arch\rea\ida-mcp.json`, adapter `idalib-mcp --stdio --max-workers 1`; provider check `binary_session(refresh_candidates=true)`.
- Ghidra: `GHIDRA_INSTALL_DIR=C:\Tools\ghidra_12.2_PUBLIC`, JDK 25 via `JAVA_HOME`.
- Remill/LLVM 17: `C:\Tools\remill\install`, dependencies `C:\Tools\remill\dependencies\install`; lifter `bin\remill-lift-17.exe`.
- Windows SDK `D:\Windows Kits\10`: WinMD metadata and x86 guest import ABI evidence; x64 SDK libraries for native production bindings. Cache the official `Windows.Win32.winmd` under ignored `target\win32metadata`.
- ProcMon: `C:\Tools\Procmon\Procmon64.exe`; bounded, filtered traces for real runtime/loader/filesystem diagnostics, not known incomplete boots.

Reuse cached analysis and batch address worklists; query only relevant functions/shards, not full reports or decompilations. Decompilation is evidence, not proof.

## Validation

Run `tools\verify-all.cmd` for full fresh verification. `--reference` checks exact historical outputs only; semantic fixes require fresh verification. Set `OLDFRAME_VERIFY_TRACE_DETAIL=1` for per-checkpoint dispatch differences. Reports: `target/startup-verification/dispatch-observations.json`, `dispatch-checkpoints.json` (detail), `checkpoint-results.txt`. `OLDFRAME_VERIFY_NATIVE_JOBS=1` / `OLDFRAME_VERIFY_JOBS=1` selects serial execution; `OLDFRAME_VERIFY_PROFILE=debug` or `release` overrides defaults.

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

Use `--analysis-expand N` for bounded admission; `tools\next-work.cmd 0xADDRESS` and `tools\function-evidence.cmd` for focused evidence. Reports: `target/agent-worklist.json`, `target/production-blockers.json`. `oldframe-ir-probe INSTALLATION --replay-report PATH` replays failing cases. `tools\verify-leaf.cmd 0xADDRESS "D:\Warframe 2012"` is i686 reference-only; `tools\iterate-production.cmd` runs targeted i686 and AMD64 differential verification before experimental Rust discovery admission. `--admissions` requires the completed AMD64 report; runtime checkpoint and blocker progression checks still apply. Preserve existing accepted manifests and reject stale/unsupported proofs.

Full automation: `tools\automation.cmd "D:\Warframe 2012"` (cached EE index, WinMD and donor Lua catalog; optional catalog argument). `tools\iterate.cmd` / `tools\iterate-agent.cmd` are serial fallbacks. `tools\prepare-integration.cmd` and `tools\verify-integration.cmd` prepare and test IR/Remill evidence. `--reuse-evidence` permits exact content-keyed successful receipts in focused runs; full verification executes fresh. `REMILL_LIMIT=0` means all eligible candidates; `--retry-failed` retries cached lifting failures. External lifter dependencies: semicolon-separated `OLDFRAME_REMILL_DEPENDENCIES`. Partial progress is not a completed manifest. `OLDFRAME_IR_JOBS=1` runs serial original-x86 cases.

## IDA index refresh

Use the separate `tools/ida-export` Cargo package with IDA Pro 9.5 and compatible LLVM/Clang. Close the database in IDA and release MCP leases before opening it. Export to a separate file and compare against an existing index from the same database before replacing established evidence. The normal toolchain does not depend on the IDA SDK. For the existing U5.1 database:

```cmd
set "IDADIR=C:\Program Files\IDA Professional 9.5"
set "PATH=%IDADIR%;%PATH%"
cargo run --release --manifest-path tools\ida-export\Cargo.toml -- "C:\Tools\IDA-Databases\Warframe-U5.1.i64" "D:\Warframe 2012\Warframe.exe" target\ida-analysis-rust.json --compare target\ida-analysis.json
```

Only replace `target/ida-analysis.json` after exact comparison passes. Preserve executable hash and index identity.

## Git

See AGENTS.md for Git policy.

LLVM object compilation uses per-object receipts with checked artifact hashes and symbol metadata. Interrupted compilation can resume without a completed object manifest; complete Remill frontier reuse also checks the candidate inventory digest.

Production guest heap allocations reuse and coalesce freed ranges without changing deterministic fixtures. Translated out-of-range scalar/vector memory accesses terminate production with the guest PC, address, width and access type; this is a diagnostic boundary, not guest SEH delivery. Automatic scope discovery reuses decoded instructions within each pass sequence, but still recomputes dependency boundaries as verified callees become available.

The native Unicorn 2.1.4 verification dependency is bundled in `tools/unicorn/x64` and resolved automatically on x64 hosts. No Python installation is needed. The WinMD exporter is native Rust; obsolete Python bytecode and the former .NET exporter build directory are not part of the project. See `tools/unicorn/README.md` for upstream provenance and redistribution obligations; do not confuse this external open-source test dependency with proprietary game DLLs.

## Manual maintenance

Never invoke `tools\cleanup.cmd` from an agent, test, or automated workflow. It is an optional user-only command. Preserve reusable generated artifacts, compiler caches and verification evidence across runs. Tests that require absent or pristine output must use isolated scratch fixtures; do not clear shared temporary directories or regenerate expensive evidence solely to tidy files.

## Dependency scheduler

Use `tools\iterate-parallel.cmd "D:\Warframe 2012" --agent` or `tools\iterate-next.cmd` (adds next evidence). `--startup-only` limits the latter to startup regeneration, runtime tests, original checkpoints and production blocker discovery. `--evidence-count N` selects packet count (default 3). `--disk auto` detects contention, `--disk hdd` serializes large scans, `--disk ssd` permits overlap; `--io-workers N` overrides. `--startup-budget N` changes production dispatch limit (default 16777216). `--unbenchmarked` isolates contended timing samples. Never infer regressions from single wall times.

Use native Windows backslashes for filesystem paths in commands and console diagnostics. Build paths with `Path::join` or `logging::native_path`; use `logging::path_text` for diagnostics that might receive mixed separators. Keep URL, archive entry and existing serialized cache-key conventions distinct from host filesystem paths.

For multiple related function investigations, run `tools\function-evidence.cmd "0x0044a690,0x0041cec0,0x00417630" "D:\Warframe 2012" --compact`. It loads the executable and index once, reuses the decoder and scans callers once for the entire batch. Omit `--compact` when emitted Rust bodies or all callers are needed. Packets remain unverified translation evidence, not execution proof.

The parallel workflow has separate tooling-tests and runtime validation stages. Both must pass; do not treat an isolated runtime validation pass as full verification. Use `--jobs 2` or `--jobs 1` if concurrent Cargo compilation and analysis cause memory pressure.

The parallel production stage prints a concise address/action/error worklist rather than repeating JSON field names and provenance hashes. The full machine-readable candidate inventory and provenance remain in `target/agent-worklist.json`. Standalone discovery retains its JSON output unless `--agent-text` is requested.

The parallel scheduler allocates a shared logical-CPU budget to ready stages, rather than multiplying full CPU worker pools. The defaults use all detected logical processors; `--jobs` caps concurrent stages independently of `--cpu-budget`. Compare warm runs with matching budgets, not the initial rebuild or evidence-refresh run.

The scheduled runtime-build stage must pass before validation starts; validation then runs independent checkpoint comparison and the final formatting gate. These are separate scheduling units, not optional verification steps.

[Previous detailed workflow reference](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/2417a9de2e88743a98b2b419b10b6878fc4d0680/tools/workflow/agent-reference.md).
