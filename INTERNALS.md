# Warframe U5.1 internals

## Current verified checkpoint

Windows report at `8e46746`: 80 runtime tests, 382 tooling library tests, 382 original-x86 checkpoint comparisons (reused reference evidence), 184 constructor comparisons; 49,911/50,315 fixture-scope instructions execution-verified. Indexed startup discovery generated 69,597 unique addresses. Production stopped at `0041BDA0`.

The full scheduled bridge stage passed 640 i686 and 640 AMD64 comparisons across 10 entries; AMD64 objects and linked executable were rebuilt and compared. Earlier expanded verification at `6e2f4ca` passed 32,512 comparisons per host across 127 entries, including 64 complete blocks. The regular 7,462 Remill objects remain COFF-x86; no production admission or bootable client is established.

[Previous detailed technical reference](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/bda2e1c1aeaf9b28f87f8051898eb6294659841c/INTERNALS.md) retains historical addresses, layouts, constructor and cache evidence.

## Executable and translation

- Build: `2012.12.31.16.20`; PE32 base `00400000`; entry VA `00F17D46`.
- SHA-256: `614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae`.
- Generated files: `src/lifted.rs`, `src/startup_lifted.rs`, `src/startup_lifted/`, `src/startup_data.bin`.
- Shared CPU state: `guest::CpuState`. Bounded x87, XMM0–7 and flag semantics; see actual instruction coverage before assuming support.

### Host and guest ABI

- Production: `x86_64-pc-windows-msvc` (PE32+). Guest: original PE32 registers, addresses, pointers, four-byte stack slots, calling conventions and structures. Preserve wider evidenced operands and explicitly marshal host pointers/handles.
- The i686 Remill bridge is reference-only. AMD64 production admission requires independently verified host ABI, memory callbacks, state layout, symbols, machine type and complete dependency closure.
- Resolve guest imports using original x86 ABI evidence and host bindings using the x64 SDK. Treat pointer-sized aliases, native callbacks, resource ownership and WOW64 differences explicitly.
- Keep host-specific build outputs and execution proofs separate; do not treat retargeted objects or fixture contracts as production evidence.

## Cache and asset path

`src/cache.rs` and `src/archive.rs` handle cache TOC, archive pages, frame decoding and asset lookup. The archive path currently uses a bounded synchronous I/O model; asynchronous completion, release, queue and job interleaving remain incomplete. The preview uses locally supplied assets, not original rendering. `tools\extract-assets.cmd` exports supported TOC/data pairs, merging safe logical paths into a shared output tree. Manifests in `_oldframe` record offsets, sizes, original paths and decoded hashes; unsafe or colliding entries remain separate. The top-level manifest records incomplete archives. Packages v24 and Languages v17 metadata can be exported to readable JSON with exact variants and separate language metadata; explicit BC1, BC5 and reordered DXT5 DDS export and normal-map PNG preview are available. Other format conversion and cache repacking are not implemented.

## Verification and production boundary

- `oldframe-startup-verification` compares deterministic Rust fixtures against original x86 using Unicorn. Registers, stack, globals, heap, host calls, dirty pages and dispatch coverage are checked; fixture timing, pointers and handles are not live Windows behavior.
- `oldframe-game` executes with actual process paths, command line and host APIs. Production-only code is not included in fixture verification totals.
- Remaining runtime gaps include guest threading/atomic memory, locale/per-thread state, exception handling, callbacks, loader/resource lifetime, COM, asynchronous I/O and bounded heap growth.
- Dispatch-budget exhaustion is not a missing instruction or import. The standalone probe and pipeline use 16,777,216 production dispatches by default; fixture/reference limits remain independent.

## Evidence and tools

Startup discovery policy: `tools/native-cli/src/startup_policy.rs`. Indexed boundaries and static translations are candidates, not execution proof. Current reports under ignored `target/`:

- `startup-discovery.json`, `agent-worklist.json`, `production-blockers.json`, `production-probe.log`.
- `bulk-translation-report.json`, `index-coverage.json`, `translation-ir/`.
- `remill-link-dependencies.json`, `remill-integration-evidence.json` and target-specific comparison reports.

The matching IDA index has 44,130 functions and 3,956,350 instruction instances. No matching original PDB was found. Donor symbols, Lua catalogs and modern contract names are candidates only. `tools\match-pdb.cmd` verifies the donor PDB GUID and age, extracts public function symbols and generates address aliases for unique exact-body candidates. Private symbols, types, ABI inference and direct callable-symbol renaming remain unsupported.

See [workflow reference](tools/workflow/agent-reference.md) for focused commands, index refresh and specialist verification.
