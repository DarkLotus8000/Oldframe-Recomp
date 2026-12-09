# Oldframe Recomp

## Goal and constraints

Recompile and independently verify all actual Warframe U5.1 executable instructions, including uncommon paths. Prioritize a bootable title screen, then playable tutorial, while preserving full discovery and verification coverage. The final executable must not require the original executable or translation tools at runtime. Original assets, caches and DLLs may remain dependencies. Use native Rust and statically linked Remill code with a shared runtime. Historical local preservation only; no online cheating or live-service interaction. Respect rights and tool restrictions.

Work in Windows CMD at `D:\GitHub\Oldframe-Recomp`; `D:\Warframe 2012` is read-only. Reuse existing IDA databases, indexes, caches, SDK metadata and bundled Unicorn. See [agent-reference.md](tools/workflow/agent-reference.md) only for the relevant setup or specialist command. Consult the current checkpoint in [INTERNALS.md](INTERNALS.md) and relevant sections as needed, not the entire documentation tree.

## Implementation loop

1. Inspect the working tree and latest production worklist. Prioritize the observed startup blocker, then related callees, shared unsupported instruction forms and verified admission candidates.
2. Run `tools\next-evidence.cmd 3` to inspect the top indexed candidates from the latest saved worklist, or batch explicit addresses with `tools\function-evidence.cmd "0xADDRESS,0xADDRESS" "D:\Warframe 2012" --agent`. This prints bounded disassembly and saves a compact JSON packet. Use `--compact` for JSON only or omit the flag for full evidence. Query IDA/REA or indexed shards only for missing evidence; do not dump huge files or repeatedly decompile known functions.
3. Implement generalized Rust semantics, control flow, ABI and memory behavior in the source/generator, not generated files. Derive indirect targets from real guest state and evidence; never invent a target or skip an unresolved path. Reuse existing native IR/Remill artifacts where applicable.
4. Add focused Rust regression and independent original-x86 differential tests. Verify affected instructions/functions, including flags, stack, memory and calling conventions as applicable. Run `tools\verify-tooling.cmd --instructions` for focused independent instruction tests; run the compact pipeline after a meaningful batch:
   `tools\iterate-parallel.cmd "D:\Warframe 2012" --agent`
5. Read the resulting blocker/worklist, run `tools\next-evidence.cmd` and continue with the next evidence-backed target until the task or usage limit is reached. Alternatively, `tools\iterate-next.cmd` runs the compact pipeline then prints the next batch automatically. Batch missing instruction forms actually present in U5.1, ranked by unlockable blocks and functions in target/bulk-translation-report.json; keep production and fixture verification distinct. Do not add speculative ISA extensions. Before pruning existing lowering, inspect the complete indexed instruction inventory (`oldframe-executable-gaps --instructions` with the installation argument first), review raw opcode candidates and verify coverage after removal. Absence from the unsupported list is not evidence of absence. Recover from failures autonomously. A successful discovery stage does not mean the game boots.

Use `tools\next-work.cmd 0xADDRESS` for a prioritized worklist, `tools\probe-production.cmd` for a fresh production observation, and `tools\verify-leaf.cmd 0xADDRESS "D:\Warframe 2012"` for eligible bounded leaf verification. Targeted startup checkpoints use `verify-startup-checkpoint.cmd "D:\Warframe 2012" LABEL`. Full fresh validation uses `tools\verify-all.cmd`; see the reference for historical comparison, admission, regeneration and detailed traces.

## Engineering and verification

- Rust for all project-owned tooling, runtime, generators and tests; no Python or .NET. External libraries are permitted. Retain optimized builds and use all useful workers within the shared logical-CPU budget. Do not trade performance for lower RAM usage.
- Preserve exact source/input/artifact identities and original-x86 verification. No unnecessary version fields, migrations, speculative stubs, weakened tests, fake progress or forced cache reuse. Distinguish discovered, supported, generated, executable and execution-verified coverage; count unique addresses separately from indexed instances. Bounded probes are not unrestricted correctness.
- Keep production guest state, real APIs, resources and allocations separate from fixtures. Use actual process paths, arguments and defaults; do not inject launch options. Only admit functions with adequate evidence. Preserve unresolved paths.
- Minimize tokens: read targeted source ranges and compact packets; use the relevant stage log under `target\pipeline` on failure; avoid whole JSON inventories, repeated builds, repeated evidence queries and long status reports. Batch related changes before expensive verification. Report verified changes, failed checks and the next blocker concisely.
- Preserve compiler caches and generated evidence; never run cleanup or concurrent pipelines/generation. Tests needing pristine outputs use isolated scratch fixtures. Keep local proprietary inputs, assets, databases, logs and generated translations out of Git.
- At most one blank line between sections and one space between sentences. Native Windows path separators for commands/diagnostics; preserve URL, archive and existing cache-key conventions. Run `cargo run --offline --locked --quiet --manifest-path tools\native-cli\Cargo.toml --bin oldframe-format` after edits. Add new tested executable targets to `tools\verify-tooling.cmd`. Keep docs concise and retain a single current verified checkpoint.

## Git

User handles staging, commits and pushes. Leave changes unstaged at usage limits. Do not stage, commit, branch, create worktrees or push unless explicitly requested. Never reset/rewrite history or overwrite unrelated work.
