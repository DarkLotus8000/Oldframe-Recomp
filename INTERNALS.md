# Warframe U5.1 internals

## Current verified checkpoint

Latest full 12-worker pipeline: 382 original-x86 checkpoints; 184 constructor comparisons; 49,911/50,432 fixture-scope instructions execution-verified; 65,246 generated startup addresses. The bounded native AMD64 Remill bridge independently passed 640/640 Unicorn comparisons, with no production admission. Production executes complete `004264E0`, `00445CE0`, `00446180`, `00446110`, `0041C590`, `0104B220`, `004464B0`, and `00F1CBD8` functions and now reaches `kernel32!CreateThread` at IAT `010A70F4`. The observed `_beginthreadex` call requests suspended guest entry `00F1CB73`, a 64 KiB stack, and a live CRT thread-block parameter; the shared PE32 guest-thread runtime remains explicit and unimplemented.

The generated production set now also contains callback `00F1CB73` and totals 65,279 addresses, but that callback is not execution-verified. Next: implement shared guest memory/CPU ownership and native suspended-thread lifecycle for `CreateThread`, `SetThreadPriority`, and `ResumeThread`; independently verify `00F1CB73` plus its dependency closure before resuming production execution.

Detailed historical evidence: [pre-trim reference](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/2417a9de2e88743a98b2b419b10b6878fc4d0680/INTERNALS.md) and [older constructor/REA record](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/6a744df6ffe71f10b86005b7fa4c00cc7f05dd49/INTERNALS.md).

## Executable and translation

PE32 base `00400000`, entry RVA `00B17D46` / VA `00F17D46`, build `2012.12.31.16.20`, SHA-256 `614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae`. Addresses below are VAs.

`oldframe-cache-lift` validates cache ranges/jump table; `oldframe-startup-generate` validates full hash/entry. Capstone → Rust preserves guest registers, flags, memory, stack and control flow. Generated files: `src/lifted.rs`, `src/startup_lifted.rs` with 16 KiB guest-address modules, `src/startup_data.bin` (non-executable PE data). Native modules now use the shared `guest::CpuState` rather than a generator-private register structure, providing one state boundary for Rust IR and future compiled Remill dispatch. The Rust runtime can be built independently of the current COFF-x86 Remill objects; the bounded i686 bridge is verification-only. The production target is `x86_64-pc-windows-msvc` (PE32+), not a widened guest. Bounded CPU model: XMM0–7, DF-aware REP MOVSD, two x87 slots; restricted flag provenance.

### Host and guest ABI

- Guest: original PE32 virtual addresses, x86 GPRs, four-byte stack slots, x86 calling conventions and exact guest structures. Preserve actual 64-bit operands, 128-bit XMM state and x87 semantics. Host: x86-64 Windows native pointers, handles, FFI and compiler ABI; explicitly marshal all guest-facing values. Host pointers must never be treated as guest pointers.
- Remill migration: retain the verified i686 bridge as a reference. Lift the same original x86 bytes using x86 semantics with x64-compatible host IR/state and memory callbacks; audit pointer layouts, i32 guest PCs, calling conventions, state size/alignment, symbols and COFF-x64 machine type. Rebuild target-specific objects, libraries and shim; compare native x64 results against original x86 before admission. Do not mix machine types or assume retargeting a triple makes x86 IR host-safe.
- x86 import ABI/SDK evidence is authoritative for guest calls; resolve native bindings against x64 SDK independently. WinMD pointer-sized aliases are not fixed-width scalars. Audit x86-only DLL dependencies and WOW64 filesystem/registry behavior. Original manifest ID 1 (language 1033, Common Controls 6.0 x86); native AMD64 manifest preserves asInvoker/no UI access. Resource 3 fallback uses real CreateActCtxW; manifest parity pending.
- Runtime host bridges marshal PE32 `SYSTEM_INFO`, `STARTUPINFOW` (including recognized x86/x64 inherited CRT descriptor blocks), activation-context handles/cookies and TLS/FLS values. `SYSTEM_INFO` projects the native processor mask into the original 32-bit field; large/multiple processor groups need dedicated verification. `QueryActCtxW` currently queries the loaded recompiled module; its manifest is not yet proven equivalent to the original. Unknown inherited descriptor layouts remain explicit errors. Module identities use separate PE32 tokens, with native loader ownership tracked independently of kernel handles; wrong-format DLL load failures retain the original Windows error. Experimental production leaf admission rejects i686-only proof reports until the native x64 bridge exists. Native callback thunks and thread/exception cleanup are not complete: existing FLS allocation does not invoke its guest destructor, and the guest exception filter is stored but not installed as a native function pointer. These remain explicit verification gaps, not x64-compatible callback implementations.
- Native bridge validates State layout, PE32 memory ABI, pointer-sensitive IR restrictions and AMD64 COFF/PE identity before independent Unicorn comparisons. Complete indexed register/scalar-memory fallthrough blocks are separate from short prefixes and whole functions. No automatic production admission. Packed MOVAPS/MOVUPS single-instruction memory transfers normalize f32 callbacks to bitwise i32 adapters to avoid i686 sNaN quieting (original `00407817`); retain original and normalized bitcode hashes and exact NaN comparisons.
- Keep host-specific evidence and output directories separate. Reuse original-byte/reference evidence when identities match, but never reuse x86 object or bridge execution proofs as x64 proofs.

## Cache and asset path

`src/cache.rs`: LE TOC v16/20, 96-byte records; 64 KiB archive pages. Equal TOC lengths = unframed; otherwise BE u16 packed/decoded frame lengths (≤16 KiB decoded), equal = stored, smaller packed = LZ.

| VA | Observed routine |
| --- | --- |
| `00445B80` | ReleaseSemaphore bridge |
| `004A5C60` | CacheThreadImpl::CalculateReadPages |
| `004A6B00` | CacheThreadImpl::FinishIOBufferLoad |
| `004A6BA0` | ReadFileEx completion callback |
| `004A6C20` | CacheThreadImpl::StartIOBufferLoad |
| `004AA550–004AA70C` | LoadBufferIntoOp prefix; end exclusive |
| `004B1C10` | LZ decoder wrapper |
| `004B3290` | Output memory attributes |
| `004B3460` | Stream constructor |
| `004B3550` / `004B3590` | Output capacity / staged flush |
| `004B3620` / `004B3730` | Frame copy/decode / refill |
| `004B3860` / `004B3930` | Frame reader / whole-entry driver |
| `004B3AA0` | Synchronous stream setup |
| `00F372B0` | LZ payload decoder; literal jump table at `00F37458` |

`src/archive.rs`: one guest buffer/page, file tokens, 64-bit OVERLAPPED offset, synchronous Rust ReadFileEx and original completion (pending 1 → ready 3, one semaphore signal). At `004AA70C`, EDI/ESI delimit bytes. Host validates/assembles spans and checks stream frame bounds and lengths.

Cache bridges: `00415390` aligned 0xC004 scratch, `00F18440` memmove, `010A7170` VirtualQuery (writable), `010A709C` QueryPerformanceCounter (zero), `010A71F4` ReadFileEx, `010A719C` ReleaseSemaphore. Stream-feed after span selection, release, I/O queues, jobs and interleaving remain incomplete.

Preview: `Temp/Lotus/Interface/SigninReward/0_flashu.bmp` (B.TextureDx9), 43,708 BGRA mip bytes, smallest-first, last 32,768 = 256 × 32 top mip. Rust composites black/GDI; no original rendering.

Parity: 18,124 nonempty archived entries (16,793 framed, 1,331 unframed, 1,302 stored frames, 95,871 compressed). Original x86 planner all entries; I/O 5,303 page indices + two short >4 GiB transfers; span selector 29,917 spans + three >4 GiB cases. Default samples: Windows 44/12/1/192 across 25 archives; archived 40/9/1/187 across 21 (framed/unframed/stored/compressed).

## CRT startup

| VA / globals | Observed behavior |
| --- | --- |
| `00F17D46 → 00F23039 → 00F17BD9` | PE entry and security-cookie initialization; cookie/complement at `01310B30/34` |
| `00F21D70` / `00F21DB5` | SEH prologue/epilogue, handler `00F19540`, encoded scope pointer; registration only |
| `00F2301B` | HeapCreate(0, 0x1000, 0); heap at `01358C78` |
| `00F22EA0` | Resolve complete FLS API group or TLS fallback, globals `01358C68/6C/70/74`; TLS wrapper `00F22B05` |
| `00F20730` | Encoded callback/null initialization; TLS index `01310EF4` |
| `00F21BBC` | 36-entry lock table; 14 initialized 24-byte critical sections at `013580B8`, spin count 4000 |
| `00F22FC1` | Indirect FLS/TLS allocation; thread slot `01310EF0`, FLS cleanup `00F22D03` |
| `00F22053 → 00F3038D` | CRT calloc, overflow and zeroing; 0x214-byte thread block |
| `00F22BBC` / `00F25870` | Per-thread initialization and locale reference/lock handling |
| `00F21DC9` | 32 × 64-byte CRT descriptor table; globals `01359CA0`, `01359C88`; standard handle/type/lock setup |
| `00F22A19` / `00F2200E` / `00F26278` | Environment conversion and allocation; ANSI environment `01358030`, command line `01359DB8` |
| `00F2295E → 00F227C4` | __setargv and tokenizer; argc/argv `0135806C/70` |
| `00F226E8` | envp `01358078`, initialized flag `01359DA0` |
| `00F20787` | __cinit; encoded pointers `01310EF8..01310F1C` |
| `00F1831E` | _atexit, encoded callback array and growth; callback `00F22AD6` |
| `010A761C..010A99EC` | Constructor table (end exclusive), 2,292 slots, 2,290 unique nonzero targets |
| `00F207F4 → 00F2081D → 00F17CC6` | Constructor-loop exit and successful __cinit return |
| `00F22689 → 00F17CD7 → 00401140` | __wincmdln and entry to WinMain |

Pre-initializers `010A99F0..010A9A10`: `00F179F2`, `00F182B1`, `00F192AB`, `00F231D7`, `00F25852`, `00F2615A`, `00F22323` (streams, atexit, time, processor features, ctype).

Incomplete: SEH dispatch/unwinding, cleanup callbacks, allocation failure/retry, inherited/pre-populated descriptors, quoted/DBCS/ctype and alternate initializer paths. See generator stop/unverified sets.

## Shared engine helpers and constructor evidence

| VA | Role / caveat |
| --- | --- |
| `00425060` / `00424B60` / `00423B70` | Repeated fixed-layout object family; colon suffix branch |
| `00423280` / `00423730` / `00423B10` / `00423AC0` | String pool and name interning; cold/alternate paths may remain bounded |
| `004172E0` | Sorted linked registration nodes; head `01316920` |
| `00415B30` / `00415AE0` / `004158D0` | Small-string assignment, copy, capacity; observed long allocations use length + 1 and capacity = length |
| `00415E10` / `00415E80` / `00415F00` | String concatenation-related helpers |
| `0043ED70` / `0043D3D0` / `0043EB90` | Shared registration manager, first-use/reuse and flag-dependent initialization |
| `00422C70` / `00422CF0` / `0044AAE0` / `00478D10` | Vector growth/reserve/insertion; fixture allowances are not general implementations |
| `004132A0` / `004137D0` / `00415310` | Game allocation/free/reallocation; exact observed descriptors, sizes and counts in fixtures |
| `0041D560` / `0041D060` / `00F18186` | Duration conversion via timer and x87; verified fixture timer seed 42. Float bits 3D888889 at `01345FB0` yield 2, not 3 |
| `00418E10` | Loader wrapper with SEH/activation context |
| `004A1A30` / `004A5160` | Event/string wrapper and registry insertion |
| `004259A0` | Failure reporter leading to __invoke_watson |
| `01012050` | Copies 1024-byte template `012768B8` to object offsets 0 and 0x400 |
| `00988790` | PRNG-state initialization |
| `0043A170` / `0043F080` | Rotation and orthographic matrices |

Constructor 1,887 (`0108B7A0`): 0x8c ServerStartupArgs via `009155A0`, global copy `00CAF340`, destructor `010A2A70` registered. Copy/destruction `00914420/00915620`; empty-vector copies `0081D280/00422F20`. Constructor 1,196 calls `009AFC10` for intrusive sentinels (descriptor `012CDE28`).

## WinMain and subsystem registration

`_WinMain@16` (`00401140..0040149D`): module `004189F0 → 00CA5220` (global `0134E354`); handlers `00420960` (filter `00420870`, exit `0041F830/0041F6E0`, assertion `00420930`); timer `0041CD90` (global `01317F08`), callback `0041C580` via `0041C790/00417170`.

Subsystem table `004014A0`, nine outer groups:

- `00C3CE70`: `006C5A20`, `004BF010`, `00B4C1F0`, `009FF2D0`; returns at `00C3CEEF`.
- `00D7F4C0`, `00C3D340`, `00C6BCD0`, `00F132E0`, `00CB0A70`, `00D5DE90`.
- `00DD8C00` (child `00DD8600`), then `00DCF660` (14 job-name lookups/inserts; return at `00401534`).
- Table returns to WinMain at `004011C7`.

Factory scanner: bounded linear `mov eax, immediate; ret` leaves; append `00420D40` (descriptors), `00420D70` (named pairs). Batches `005126C0` (71), `006C4960` (345), `006C5A78..006C5F03` (58 named), `005EE060` (36), `009FEBB0` (147).

Vector helpers `0057BEC0` (growth), `00420BC0` (8-byte inserts), `00420CB3` (linked growth), `00512A30` (4-byte inserts; CalculateTriangleQuadricJob/CalculateVertexQuadricJob). Fixture lookups miss; assertion `0128D438` and alternate capacity/guard paths incomplete.

## Engine object and setup

WinMain call `0040131B → 00CA9110`, return `00401320`: no-argument factory allocates 0x130 bytes (`004132A0`, tag `012F2278`, count 1), returns null on failure, otherwise ECX tail-jump to thiscall `00CB8FC0`.

Base chain `00D489D0 → 00CAD1A0 → 006C4800 → 0041D100 → 00445C60`; vtable `011D4248`, fields +C0..12C, allocated list headers +C8/EC/FC. `00418A00` obtains dwNumberOfProcessors for CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, count).

| Dispatch / field | Evidence |
| --- | --- |
| `006C4820` | Setup wrapper calls virtual +0x94 and +0x98 with two stack-object arguments |
| `+0x94 → 00CB8BC0` | Named semaphore CreateSemaphoreW(NULL, 1, 1, L"Evolution_Refresh") at object +0x110; OleInitialize(NULL) == S_OK at +0x108 |
| `00CB2820` | Activation-context setup/cleanup, InitCommonControlsEx with size 8, mask 0x6FF |
| `00CB8BC0` continuation | Loads Riched20.dll into +0x10C; calls `00D473E0 → 00CAD420` |
| `+0x98 → 00CB1C60` | Calls +0xC4, conditionally ShowWindow, calls +0xC4 again, then `00D48A80` (static evidence; not yet continuously verified) |
| WinMain continuation | Calls slots 8 and 4, cleanup slot 0 with argument 1 |

Class/method names unconfirmed.

`00CAD420` (~0xAE3 bytes): path, mutex, command/log and subsystem/content initialization. Path chain `0041B3F0 → 0041B200 → 00418530 → 00418160`: GetModuleFileNameW, GetFullPathNameW/GetLongPathNameW, directory extraction `0043FD90/00440350/004405D0`, conversion `00415BE0`, return `00CAD492`. Reallocation `00415310` fixture preserves bytes/size, not real allocator headers.

`0043FEB0` UTF-8 conversion (ASCII fixture, alternate branches unverified), CreateMutexW/GetLastError/CloseHandle, TLS error and thread naming; `00CAD570 → 00CAD0A0`, parser `0041A2B0`. Indexed trial: unresolved indirect call `0128D438` in `00417630`.

## Verification and production boundary

`src/startup.rs` and `oldframe-startup-verification` compare translated Rust with original PE bytes in Unicorn under matching deterministic fixtures, not a live launch. The reference runs entirely in Rust using the Unicorn C API. Guest memory 20 MiB, TEB 0x10000, initial ESP 0x20000; Unicorn GDT supplies FS. Fixture pointers/paths/handles/timing/command line and `STARTUP_FIXTURE_POINTER_XOR = 0xA5A55A5A` are not real Windows behavior.

Compare registers, stack, globals, heap, pointers/objects, callbacks and ordered host calls. Modified 4 KiB page comparison excludes dead stack scratch below ESP and snapshots at WinMain entry; caught duration mismatch `01345FB0` outside fixed ranges. Use `OLDFRAME_VERIFY_DIRTY_CHECKPOINT` (constructor number or selector), optionally `OLDFRAME_VERIFY_DIRTY_PAGE` for byte diagnostics. Focused command in AGENTS selects the same native/Unicorn checkpoint.

`oldframe-startup-verification --verify` plans all checkpoints and compares independent Unicorn execution, dirty memory and dispatch coverage. See workflow reference for targeted checkpoints and serial/parallel options. Current verified counts are at the top.

The native Cargo package `tools/native-cli` provides indexing, dependency planning, semantic census, startup generation, IR, donor matching, WinAPI/WinMD evidence, Lua evidence, Remill auditing and differential verification. Current detailed results are generated under ignored `target/`.

Test-only limits: `OLDFRAME_STARTUP_DISCOVERY_LIMIT` 65,536 (16,384–1,048,576); `OLDFRAME_TRANSLATED_STARTUP_BUDGET` / `OLDFRAME_ORIGINAL_X86_BUDGET` 1,048,576 (524,288–16,777,216).

`src/runtime.rs` / `oldframe-game` executes from the original PE entry with real process paths, timing, arguments, command line, TLS/FLS, host synchronization, guest heap and handle tokens. Host resources are released on exit. Deterministic fixtures are separate.

Production still lacks complete locale/per-thread state, guest threading and atomic memory, SEH/unwinding, callbacks, loader/resource lifetime parity, COM, asynchronous I/O and heap growth beyond the bounded arena. Keep the fixture ctype substitute at `00F25852` out of production.

## Discovery and scaling

`oldframe-startup-generate`: bounded discovery and emission; declarative policy in `tools/native-cli/src/startup_policy.rs`. Indexed RET tails support potential caller continuation, not proof of full callee correctness. `oldframe-worklist` plans dependencies via BFS/SCC. The IDA index contains 44,130 functions and 3,956,350 instruction instances (3,952,108 unique addresses).

`oldframe-bulk-translation` ranks unsupported forms in `target/bulk-translation-report.json`; `oldframe-translation-ir` generates address-sharded IR in `target/translation-ir`. Read current report fields for exact counts.

Latest supplied complete pipeline: 3,860,192 generated IR instruction instances; 7,643 COFF-x86 objects; no remaining nonempty blocked ranges in artifact accounting. This does not imply complete native AMD64 execution or game readiness.

RSDS `S:\Evolution\Code\EE.Retail.pdb`, GUID `55DB1B99-51C2-4ED4-AF9F-1AF12853A592`, age 3, timestamp `50E202C5`. No matching PDB found. Donor Darkness II PDB GUID `A71011A1-314A-4AD8-B60C-41C5C973B33C`, age 2, has shared engine symbols; pair it with the matching donor executable for conservative cross-version matching. Never apply mismatched symbols directly. The donor SciTE catalog (`Tools/wscite/evolution.api`) contains Lua declarations and inheritance; the corresponding native tool indexes it, executable strings and U5.1 Lua calls for binding discovery, never as verified ABI. `tools/extract_lua.rs` reuses `src/cache.rs` to recover original H.Font source into ignored `target/lua-scripts`, preserving virtual paths (duplicate names use `~entry-N` TOC suffixes) and decoding UTF-8/Windows-1252; no decompiler needed. The `.stk` file is a compiler/runtime log. `target/lua-xrefs.json` maps script names to guest string VAs, indexed operand references, owner functions and adjacent name/function pointer candidates grouped by eight-byte spacing; the adjacent directions are ambiguous at 1,019 of 1,153 name-pointer locations. Validate the table layout before assigning names or signatures.

### Automation frontier

- Use target/remill-link-dependencies.json and target/remill-integration-evidence.json to resolve actual runtime helpers, guest symbols, and ABI/layout dependencies; independently verify full blocks/functions and link eligible AMD64 objects into production.
- Discover unresolved indirect edges and executable gaps via original data flow, tables, callbacks and runtime evidence. Consult target/index-coverage.json; padding-like bytes are not proof of non-code.
- Use donor/WinAPI evidence only as candidates until verified. Preserve exact original-byte and execution evidence; keep historical metrics and resolved blocker logs in Git/generated reports.
