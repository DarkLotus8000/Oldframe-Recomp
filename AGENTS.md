# Oldframe Recomp

## Goal

Preserve Warframe U5.1 locally; title screen first, then tutorial. Production target: native Rust/Remill `x86_64-pc-windows-msvc`, original PE32 guest semantics, no original executable or translation tools at runtime. Local assets/caches and compatible DLLs may remain. Respect rights and tool restrictions; no online cheating/live-service interaction.

Use Windows CMD in `D:\GitHub\Oldframe-Recomp`; `D:\Warframe 2012` is read-only. Reuse local IDA databases, indexes, caches, SDK metadata and bundled Unicorn. Read [INTERNALS.md](INTERNALS.md) for the current checkpoint; consult only needed sections of the [specialist reference](tools/workflow/agent-reference.md).

## Workflow

1. Inspect the working tree and latest production worklist. Prioritize observed blockers and tooling issues over speculative candidates.
2. Run `tools\next-evidence.cmd 3` or `tools\function-evidence.cmd "0xADDRESS,0xADDRESS" "D:\Warframe 2012" --agent`; use `--compact` for compact packets. Query IDA/REA or indexed shards only for missing evidence.
3. Edit Rust source/generators, not generated code. Add focused Rust tests and independent comparisons covering registers, defined flags, memory, stack, control flow and ABI.
4. For startup-only changes run `tools\iterate-next.cmd "D:\Warframe 2012" --startup-only`; for shared tooling/semantics/migration omit `--startup-only`. Use `tools\verify-tooling.cmd --instructions` for instruction tests, `tools\probe-production.cmd` for fresh runtime observations, and `tools\verify-all.cmd` for full fresh validation. Startup-only is not full verification.
5. Inspect the next observed blocker; report changes, failed checks and next blocker concisely.

## Constraints

- Keep PE32 guest addresses, registers, pointers, handles, stack slots and Win32 structures 32-bit; preserve evidenced wider operands/fields. Explicitly marshal host pointers/handles/cookies.
- Keep i686 reference and AMD64 production objects, ABI/layout and execution proofs separate. Retargeting IR is insufficient. Verify complete blocks/functions and dependencies before production admission.
- Implement only evidenced, used instruction forms and import variants. No speculative stubs, bypasses, invented targets, weakened tests, fake progress or unrelated refactoring. Preserve unresolved paths. Check executable-wide coverage before removing instruction lowering.
- Keep production guest state, real APIs and resource ownership separate from deterministic fixtures. Use actual process paths, arguments and defaults; inject no launch options. Preserve fixture stops.
- Keep project-owned tooling/runtime/tests in Rust. Preserve optimized builds, useful workers, exact artifact identities and independent evidence; do not trade performance for lower RAM usage. Distinguish generated/discovered/translated/execution-verified coverage and unique addresses from indexed instances.
- Minimize tokens: read targeted packets and failing logs; avoid repeated analysis and builds. Use `target\bulk-translation-report.json` for missing forms; inspect budget exhaustion with the existing binary, not a full pipeline. Preserve caches; never run cleanup or concurrent generation. Keep proprietary inputs, databases, logs and generated translations out of Git.
- Use hyphenated filenames for standalone tools and top-level tool data; keep Rust module and crate identifiers in snake_case. Use Windows separators in commands/diagnostics; semicolon-separated summaries; one blank line between sections and one space between sentences. Preserve structured formats and cache keys. Run `cargo run --offline --locked --quiet --manifest-path tools\native-cli\Cargo.toml --bin oldframe-format` after edits. Add new executable tests to `tools\verify-tooling.cmd`. Keep one current verified checkpoint; archive history in Git.

## Git

Push completed, tested changes directly to main unless the user requests otherwise. Leave unfinished edits unstaged. Never reset/rewrite history or overwrite unrelated work.
