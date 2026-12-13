# Oldframe Recomp

## Goal

Recompile and independently verify all actual Warframe U5.1 instructions, including uncommon paths. Prioritize title screen, then playable tutorial. Final native Rust/Remill executable: `x86_64-pc-windows-msvc`; original PE32 guest semantics; no original executable or translation tools at runtime. Original assets/caches and compatible DLLs may remain. Historical local preservation only; no online cheating/live-service interaction. Respect rights and tool restrictions.

Use Windows CMD in D:\GitHub\Oldframe-Recomp; D:\Warframe 2012 is read-only. Reuse local IDA databases, indexes, caches, SDK metadata and bundled Unicorn. Read the current checkpoint in [INTERNALS.md](INTERNALS.md); consult only needed sections of [agent-reference.md](tools/workflow/agent-reference.md).

## Implementation loop

1. Inspect working tree and latest production worklist. Prioritize observed startup blockers, required original callees, unsupported forms and native AMD64 migration/dependency closure.
2. Run tools\next-evidence.cmd 3 or tools\function-evidence.cmd "0xADDRESS,0xADDRESS" "D:\Warframe 2012" --agent. Use --compact for JSON only. Query IDA/REA or indexed shards only for missing evidence.
3. Edit Rust source/generators, not generated code. Derive control flow, ABI and memory behavior from original bytes and real guest state. Batch related conversions.
4. Add focused Rust tests and independent original-x86 comparisons (registers, defined flags, memory, stack, control flow and ABI). For startup-only changes run tools\iterate-next.cmd "D:\Warframe 2012" --startup-only. For shared tooling/semantics/migration run tools\iterate-next.cmd "D:\Warframe 2012" --agent. Startup-only is not full verification.
5. Inspect the next observed blocker; continue until the goal or usage limit. Use tools\verify-tooling.cmd --instructions for instruction tests, tools\probe-production.cmd for fresh runtime observations, and tools\verify-all.cmd for full fresh validation. See the reference for targeted tests, migration and specialist commands.

## Constraints

- Keep PE32 guest registers, addresses, pointers, handles, stack slots and Win32 structures 32-bit. Use wider types only for evidenced operands/fields, host FFI and tooling. Marshal host pointers/handles/cookies via explicit layouts and tokens; never truncate them into guest memory.
- Migrate Remill to actual AMD64 objects and verified host ABI/layout, independently compared against original x86 in Unicorn. The i686 bridge is reference-only. Do not mix host architectures, merely change target triples, force cache reuse or load x86-only DLLs in x64. Keep artifacts/evidence target-specific. The x64 experiment is not production admission. Integrate verified complete blocks/functions and their dependency closure into shared production state.
- Implement only actual U5.1 instruction forms, imports and argument variants evidenced by original call sites or execution. No speculative stubs, bypasses, invented targets, weakened tests, fake progress, unrelated refactoring or performance work unless requested. Preserve unresolved paths. Before removing lowering, check executable-wide opcode evidence and reverify coverage.
- Keep production guest state, real APIs and allocator/resource ownership separate from deterministic fixtures. Use actual process paths, arguments and defaults; inject no launch options. Resume observed production interior entries without changing fixture stops.
- Rust for all project-owned tooling/runtime/tests; external libraries allowed. Preserve optimized builds, all useful workers, exact artifact identities and independent evidence. Do not trade performance for lower RAM usage. Distinguish discovered/supported/generated/executable/execution-verified coverage; unique addresses vs indexed instances; bounded evidence vs complete correctness.
- Minimize tokens: read compact packets, targeted code and failing stage logs; avoid huge reports, repeated analysis/builds and verbose status. Rank missing forms by target/bulk-translation-report.json. Inspect budget exhaustion with evidence and the existing production binary, not a full pipeline. Preserve caches; never run cleanup or concurrent generation. Keep proprietary inputs, databases, logs and generated translations out of Git.
- Use native Windows separators in commands/diagnostics; semicolon-separated summaries; one blank line between sections and one space between sentences. Preserve structured formats, strings and cache keys. Run cargo run --offline --locked --quiet --manifest-path tools\native-cli\Cargo.toml --bin oldframe-format after edits. Add new executable tests to tools\verify-tooling.cmd. Keep one current verified checkpoint; archive history in Git. Report changes, failed checks and next blocker concisely.

## Git

User handles Git unless explicitly requesting commits/pushes. Leave edits unstaged at usage limits. Never reset/rewrite history or overwrite unrelated work.
