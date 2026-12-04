# Oldframe Recomp

## Project goal

Build a native Windows executable for Warframe U5.1 by translating original
32-bit x86 game code and supplying the Windows and engine interfaces it
needs. The long-term target is to boot, reach the title screen, and enter
the tutorial with working movement and combat. The cache decoder and asset
preview are the first verified pieces of that work.

## Historical scope

This project targets the closed-beta Warframe U5.1 build, including its
original executable (build label `2012.12.31.16.20`, December 31, 2012),
cache files, assets, and related engine formats. The build label identifies
the executable rather than the publication date of the patch notes.
The purpose is historical game preservation through static recompilation,
local execution, verification against original x86 code, and development of
related cache and asset tools.

The target is a standalone historical client; server-dependent testing uses
a local SpaceNinjaServer instance. The project is independent of modern
Warframe and official live services and is not intended for online cheating.
Keep proprietary game inputs local and respect applicable rights and tool
restrictions.

## Local inputs

- Windows checkout `D:\GitHub\Oldframe-Recomp`. Run commands from the
  repository root containing `Cargo.toml` and `lift.py`.
- Original executable `D:\Warframe 2012\Warframe.exe`. The verified PE32
  build label is `2012.12.31.16.20`. See `INTERNALS.md` for the reference
  hash, addresses, and host interfaces.
- Persistent IDA Pro 9.5 database
  `C:\Tools\IDA-Databases\Warframe-U5.1.i64`. Reuse this fully analyzed
  database for headless disassembly and Hex-Rays work; do not recreate it or
  repeat initial autoanalysis, and close MCP database leases when finished.
- Installation root `D:\Warframe 2012`. The archive files and their
  `.toc` indexes are under `D:\Warframe 2012\Cache.Windows`.
- Use the native Windows environment for game-file access and Win32
  checks. Treat the original installation as read-only. Keep the original
  executable, DLLs, cache files, extracted game assets, and locally
  generated `src/lifted.rs` out of version control. Keep code changes local
  unless asked to publish them. Never commit proprietary game inputs or
  generated analysis databases.

## Session handoff and analysis

At the start of each session, inspect `git status`, the recent commits, and
`INTERNALS.md` for the latest verified checkpoint. The baseline below is a
reference, not a reason to redo completed work. Preserve existing human or
agent changes; do not reset, overwrite, or amend them. Do not work in the same checkout while another contributor is actively editing
it. Coordinate with the user before creating a separate branch or worktree.

Use REA with IDA/Hex-Rays or Ghidra when available. Prefer IDA for targeted
pseudocode when its adapter supports the requested operation; use Ghidra or
direct PE/Capstone analysis when necessary. Keep requests focused on changed
or unresolved boundaries rather than dumping large function lists or
reanalyzing known helpers. Treat decompiler output as analysis evidence, not
proof of equivalence; verify translated behavior against original x86.
Do not invent missing evidence or claim untested progress.

## Known working baseline

v0.10.0 currently passes all 21 unit tests on the user's Windows machine and displayed
the original SigninReward texture in a Win32 window. The preview uses Rust
for process startup and painting and translated x86 for archive reading and
decompression. The bounded translated startup path has returned successfully
from `__cinit`, executed `__wincmdln`, and entered WinMain at `00401140`
after all 2,290 logical constructors. Its module-handle, handler, and multimedia
 timer initialization, timing callback, command-line string, all nine subsystem
 registration groups, the subsystem-table return, and entry to `00CA9110` now
 match original x86 through object construction and the first indirect virtual
 target at `00CB8BC0`. Its named semaphore, OLE, activation-context,
 common-controls, and RichEdit initialization now match through entry to
 `00D473E0` and its engine-core child `00CAD420`, with 368 comparisons. The bounded path completes executable-path
 normalization, path assembly/reallocation, creates the engine mutex, initializes
 TLS, names the thread, and enters command setup at `00CAD0A0`. It contains
 49,450 translated instructions: 49,430 are execution-verified and 20 are
 explicitly translated-but-unverified. Continuous engine startup,
WinMain, and the title screen remain unverified. Read `README.md` and
`INTERNALS.md` before extending the lift.

## Local validation

Run the build and headless smoke checks with CMD. Run `py -m pip install -r
requirements.txt` once if Capstone is missing. Generate `src/lifted.rs`
before running Cargo. Change the generator when changing generated code.

```cmd
py lift.py "D:\Warframe 2012\Warframe.exe" && cargo test --offline && cargo run --release --offline -- "D:\Warframe 2012" && target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --asset-info
```

For focused startup iteration, use the debug executable and Unicorn parity check:

```cmd
verify-startup-debug.cmd "D:\Warframe 2012"
```

To replay only one named checkpoint during a small iteration, use:

```cmd
verify-startup-checkpoint.cmd "D:\Warframe 2012" STARTUP_WINMAIN_SIXTH_REGISTRATION_BATCH_READY
```

This targeted command retains generation and generator tests; both the native
runner and Unicorn execute only the selected checkpoint. It skips the historical
cases and whole-lift coverage assertion. Run the full debug or optimized command
at meaningful milestones.

Use `verify-startup.cmd "D:\Warframe 2012"` for optimized milestone builds and
the complete startup, cache, and asset regression suite.

The current working baseline is 22 tests. The known Windows archive sample matched
44 framed entries, 12 unframed entries, one stored frame, and 192 compressed
blocks across 25 archives. The preview asset is 43,708 decoded bytes, a
256 × 32 top mip, and three compressed frames. The archive totals describe
the user's installation. The Linux reference installation has a smaller
default sample because it lacks the extra English archives.

The interactive check is optional for routine runs. It stays open until
closed with Esc or the close button. Run it after the release build when
changing Windows rendering or window integration.

```cmd
target\release\warframe-u51-decoder-recomp.exe "D:\Warframe 2012" --window
```

## Next milestone

Continue the bounded original U5.1 startup path inside the large engine-core
initializer `00CAD420`, called by `00D473E0`. Admit its successful initialization
sequence in evidence-based groups while retaining assertion and API-failure
variants. Then return through `00D473E0` and
`006C4820`, verify offset `98h`, and continue toward virtual slots `8` and `4`
and the run loop. Keep the cache path as a regression check.

## Translation coverage and automation

Bootability and playability are intermediate milestones. The long-term target
is translation of every actual executable instruction, including uncommon and
failure paths. Do not count section padding, embedded tables, or other data as
instructions without control-flow or analysis evidence. Report three distinct
coverage numbers: instructions discovered as code, instructions accepted by
the translator, and instructions exercised by original-x86 differential
verification.

Prefer recursive dependency discovery and reusable instruction semantics over
manual root lists. Generate `target/startup-discovery.json` with
`py lift.py --startup-report target/startup-discovery.json <exe>` when changing
the frontier. Use `tools/export_ida_analysis.py` from the existing persistent
IDA session to refresh the compact function/call index only when the IDB has
changed, then join it with `tools/discovery_frontier.py`. Keep unresolved direct
calls, indirect control flow, unsupported instructions, explicit failure
boundaries, and missing production imports visible as separate actionable
categories. Continue translating independent supported paths when one frontier
is blocked.

Preserve write-only-if-changed modular generation and measure discovery time,
translated throughput, and remaining manual boundaries at meaningful changes.
Use bulk IDA exports, PE metadata, and legitimate matching PDB or FLIRT evidence
when they reduce repeated analysis. Symbols and signatures identify candidates;
they do not replace behavioral verification. Keep production runtime imports
and memory management separate from deterministic verification fixtures.

The local REA server is `rea-agents` 6.10.1. `REA_ANALYSIS_PROVIDER=ida` and
`REA_IDA_MCP_CONFIG=C:\Users\Arch\rea\ida-mcp.json`; the adapter runs
`idalib-mcp --stdio --max-workers 1` headlessly. REA `binary_session` with
`refresh_candidates=true` is the lightweight provider check: both `ida` and
`ghidra` must report available. Ghidra uses
`GHIDRA_INSTALL_DIR=C:\Tools\ghidra_12.2_PUBLIC` and JDK 25 from `JAVA_HOME`.

For indexed discovery, export `target\ida-analysis.json` with
`tools\export_ida_analysis.py` from the persistent database, then run:

```cmd
py lift.py --analysis-index target\ida-analysis.json --analysis-cache target\analysis-worklist-cache.json --startup-report target\startup-discovery.json "D:\Warframe 2012\Warframe.exe"
```

`--analysis-expand N` schedules at most N indexed dependencies for conservative
automatic admission. Review its unsupported and translated-but-unverified
reports before raising the bound. The cache is disposable and identity-keyed.

Keep production launch behavior separate from deterministic verification. A
production game mode must preserve the process command line and the original
defaults: do not inject a server, language, display mode, or other arguments.
Launching with no manually supplied arguments must remain a supported path.
The separate `oldframe-game` binary is the production-runtime entry point. Its
launch context is derived from the running process; keep fixture-only paths and
deterministic API values out of that module.

Build a repeatable command that executes the translated startup code and logs
a named checkpoint. Verify at least one meaningful return value or state
change against the original x86 in equivalent conditions. Identify unsupported
instructions, calls, and imports by address so the next run can continue from
the first unresolved boundary. Document what Rust supplies and what runs as
translated game code.

Work through implementation, local builds, and recoverable failures without
waiting for a manual test after each edit. Keep changes small and update
`INTERNALS.md` with verified addresses, host calls, and the reproduction
command. Record the last verified checkpoint and the next concrete step if
progress stops. Report desktop-only checks that actually need someone at the
machine separately from the headless results.

## Git workflow

Leave changes in the working tree for the user to review, stage, commit, and
push manually. Do not stage changes, create commits, create branches or
worktrees, or push unless explicitly requested by the user. Avoid redundant
Git operations and repeated diff reviews to conserve agent usage, but retain
necessary verification, regression tests, and checkpoint documentation.
Never commit unrelated user work, original binaries, assets, generated output,
analysis databases, or local logs. Do not reset or rewrite existing history.
If validation fails or the native inputs are unavailable, report the limitation
and distinguish unverified work from the last verified milestone.
