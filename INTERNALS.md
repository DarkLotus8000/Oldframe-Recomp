# Warframe U5.1 internals

## Current verified checkpoint

`STARTUP_WINMAIN_COMMAND_PATH_PROBE_RETURNED` (`0041AE5F`): the initialized-state path probe and verified caller return edge match. Full debug verification passes with 50,432 translated instructions: 49,826 execution-verified and 606 explicitly translated-unverified parser alternatives. Unreached alternatives: `00416F10`, `00444750`.

Next: automation frontier below; parser caller remains incomplete.

Earlier detailed evidence, including constructor ranges, fixture values and REA IDs: [historical record](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/6a744df6ffe71f10b86005b7fa4c00cc7f05dd49/INTERNALS.md). Consult selectively; its checkpoints are superseded.

## Executable and translation

PE32 base `00400000`, entry RVA `00B17D46` / VA `00F17D46`, build `2012.12.31.16.20`, SHA-256 `614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae`. Addresses below are VAs.

`lift.py` validates cache ranges/jump table; `startup_lift.py` validates full hash/entry. Capstone → Rust preserves guest registers, flags, memory, stack and control flow. Generated files: `src/lifted.rs`, `src/startup_lifted.rs` with 16 KiB guest-address modules, `src/startup_data.bin` (non-executable PE data). Native modules now use the shared `guest::CpuState` rather than a generator-private register structure, providing one state boundary for Rust IR and future compiled Remill dispatch. The complete `oldframe-game` crate builds for `i686-pc-windows-msvc`, matching the compiled Remill objects. Bounded CPU model: XMM0–7, DF-aware REP MOVSD, two x87 slots; restricted flag provenance.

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

`src/startup.rs` and `verify_startup.py` compare translated Rust with original PE bytes in Unicorn under matching deterministic fixtures, not a live launch. Guest memory 20 MiB, TEB 0x10000, initial ESP 0x20000; Unicorn GDT supplies FS. Fixture pointers/paths/handles/timing/command line and `STARTUP_FIXTURE_POINTER_XOR = 0xA5A55A5A` are not real Windows behavior.

Compare registers, stack, globals, heap, pointers/objects, callbacks and ordered host calls. Modified 4 KiB page comparison excludes dead stack scratch below ESP and snapshots at WinMain entry; caught duration mismatch `01345FB0` outside fixed ranges. Use `OLDFRAME_VERIFY_DIRTY_CHECKPOINT` (constructor number or selector), optionally `OLDFRAME_VERIFY_DIRTY_PAGE` for byte diagnostics. Focused command in AGENTS selects the same native/Unicorn checkpoint.

`verify_startup.py` runs independent Unicorn checkpoint comparisons in batches across up to twelve processes by default; `--jobs 1` or `OLDFRAME_VERIFY_JOBS=1` restores serial execution. Results, exact case-count checks and the union of instruction coverage are retained in native output order. Targeted checkpoints stay serial. Timings separate native execution, reference comparison wall/summed worker time and coverage validation. No reference results are cached. `tools/native_scan.rs` batches exact-address Capstone instruction-length decoding for executable gap audits and scans every byte alignment for Lua pointer evidence; report classification remains unchanged. Both Rust host libraries use the same content-keyed build helper. Twelve reference workers completed the verifier in 41.327s; the Rust gap audit preserved all coverage counts in 10.645s (previous Python audit 24.410s). The scanner reuses a single Capstone instruction buffer per section via `cs_disasm_iter` (4.985s, unchanged coverage). IR workers emit complete independent shards directly, largest first. `tools/native_lower.rs` now batch-lowers unprefixed 32-bit MOV/LEA with GPR-based addressing, register stack operations and selected simple instructions for both semantic census and IR generation. The first Rust lowering pass handled 1,941,343 of 3,956,350 indexed instances; bulk census 18.367s, IR generation 22.111s, all 203 shard contents unchanged. The second pass added unprefixed 32-bit integer arithmetic, logic, stack forms and relative control transfers: 3,353,473 instances (84.8%), bulk 9.192s, IR 13.472s, all 203 shard contents unchanged. The third pass migrated byte/word operations, register extensions, SETcc/CMOVAE and 32-bit shifts: 3,515,503 instances (88.9%), census 8.000s, IR 13.029s, all 203 shard contents unchanged. The next pass ports existing SSE and x87 forms, IMUL/DIV, BSR, immediate SHLD/SHRD and string operations with exact reference output tests; it does not extend the modeled floating-point state. The same native library decodes signed-varint instruction addresses for bulk/IR generation and index coverage; the base64 format and reference behavior remain unchanged. Negative sign-extended word immediates and high-bit word immediates remain on the fallback until their reference formatting is verified. The COMISS native lowering retains the reference's explicit cast for exact output. Absolute ModRM/SIB and accumulator memory forms now lower natively except non-control IAT references, which retain reference import accounting. PE-validated canonical IAT calls/jumps and unresolved register calls/jumps use native classification and IR; unresolved paths remain unresolved and the fast-path count includes these classifications. Base-less indexed SIB forms and other indirect memory controls remain on the reference path. Local validation at `f8eefe2` passed 147 Python and 8 Rust tests, preserved all 203 IR shard contents and classified 3,905,675 of 3,956,350 indexed instances natively (98.72%; includes unresolved controls). Full census 5.587s, IR generation 10.464s. Basic block status and unlockable-form analysis now execute in Rust. Functions whose emitted blocks all have native lowering are serialized directly to the existing compact IR JSON in Rust; mixed functions retain the reference path. The manifest reports native-rendered function counts. The first local test run passed all 10 Rust tests but exposed a stale `values` variable in the Python batch adapter; the output array now uses the actual input length. Full census and IR parity remain to be rerun. Native translator tests are included in Cargo's normal test suite through the `native_lower` test target; focused tests can still run directly with rustc. Native sources participate in semantic cache invalidation; the IR CLI refreshes stale semantic data automatically. Exhaustive encoding comparisons against existing lowering are required before claiming parity. `tools/startup_trace.rs` is a host-architecture Rust cdylib built on demand by content hash; its Unicorn code hook tracks exact instruction addresses natively and invokes Python only at fixture imports, the stop address and special events. `--python-trace` retains the full Python hook as a baseline. Unicorn's instruction budget and fixture comparisons are unchanged. On six workers Rust tracing preserved 49,826 execution-verified instructions and reduced the full verifier from 64.532s to 43.175s (reference comparisons 50.681s to 29.415s).

The independent Cargo package `tools/native-cli` starts the migration of complete developer commands to Rust without adding dependencies to the game crate. `oldframe-index-coverage` reads the existing IDA index and original PE32 import tables, writes a separate `target/index-coverage-rust.json` report and reports elapsed time. `--compare PATH` checks all report fields in Rust against a saved reference. `oldframe-worklist` uses the same validated index and computes deterministic dependency plans and cycles without recursion or Python. Index coverage passed full real-report equality and all seven native tests at `2156a8f` (0.472s); automation now uses the Rust command with the established report path. Worklist remains opt-in pending full parity. `oldframe-executable-gaps` performs the complete executable-byte inventory in Rust, using Capstone's native iterator with one reusable buffer. It writes a separate report and compares all coverage fields except the Python-specific cache key. It currently recomputes rather than reusing the Python audit cache. The gap command passed all nine native tests and full report equality at `5766400` in 2.083s (previous hybrid 4.985s, original Python 24.410s). `oldframe-remill-link-dependencies` ports the entire linker-symbol worklist, guest address evidence, unique object counts and input hashes to native Rust; `--compare` checks the complete reference report. Full report equality and all twelve native tests passed at `cc9785e` (0.857s). `oldframe-winmd-export` reads the cached WinMD PE/CLI metadata directly, preserving P/Invoke method order, signatures, parameter sequence and attributes without .NET or additional Cargo dependencies. It remains opt-in until full JSON parity and independent execution pass. `oldframe-cross-version-match` reuses native PE mappings and the Capstone iterator to fingerprint exact indexed instruction bytes, rejecting ambiguous donor contracts. Its comparison excludes only implementation-specific cache keys and elapsed time. `oldframe-discovery-frontier` joins startup targets with IDA evidence and compares the complete report. Startup discovery passed full report parity at `785d16c` (21 unresolved targets). Exact donor matching remains pending local parity. `oldframe-normalized-donor-match` ports contiguous function validation, external rel32 normalization, target identity, rejection counts and unique candidate matching. It uses Capstone instruction lengths and explicit near-relative opcode checks, recomputes rather than reuses its cache, and compares all report fields except the implementation-specific input key and elapsed time. Full report parity passed at `f38eac6` (663 normalized candidates, 6.951s; all 20 Rust tests passed). Verified coverage, executable gaps, linker inventory, discovery frontier and normalized donor Python CLIs are removed; the remaining Python translation and bridge stages retain only the shared flowchart and symbol helpers. Automation writes normalized donor evidence via Rust. `oldframe-winapi-abi` ports SDK x86 short-import archive parsing, symbol decoration, conflicting-contract rejection and fixture ABI comparison. Full local report parity is pending. Cargo dependencies downloaded successfully; the PE descriptor closure now explicitly uses `usize` after a local compiler error. The game build remains offline.

Test-only limits: `OLDFRAME_STARTUP_DISCOVERY_LIMIT` 65,536 (16,384–1,048,576); `OLDFRAME_TRANSLATED_STARTUP_BUDGET` / `OLDFRAME_ORIGINAL_X86_BUDGET` 1,048,576 (524,288–16,777,216).

`src/runtime.rs` / `oldframe-game` now starts continuous guest execution at the original PE entry with the actual executable path, arguments and raw Windows command line. A no-argument fresh process reaches original initializer `00F25852` before reporting an explicit production boundary. It uses real process timing/identity/startup APIs, command-line and environment conversion, a guest heap backed by the production arena, real TLS/FLS indices, host critical sections and opaque guest handle/pointer tokens. Host heaps, critical sections and surviving TLS/FLS indices are released when execution stops. The deterministic pointer XOR and fixture paths are not used.

Deterministic startup checkpoints retain the existing ctype fixture at `00F25852`; its import is excluded from production, and verification counts use the fixture discovery scope only. Production reached `00F256C4` (`__setmbcp` continuation) before indexed RET evidence admitted the caller continuation. Codex subsequently reported reaching `00F22C20` (`__initptd`); the final local-label discovery and locale imports in `95f728c` still need a clean indexed build and production replay. Locale marshalling now bounds host buffers, preserves zero-capacity queries and distinguishes sort-key bytes from UTF-16 words; Windows tests cover these contracts. The original CRT locale initializer and dependent per-thread state remain incomplete. Guest interlocked operations are serialized only by the current single-dispatch execution model; real guest threading requires shared atomic memory. Production heap growth beyond the pre-image arena, SEH, loader/resource lifetimes, COM, synchronization callbacks and async I/O remain incomplete.

## Discovery and scaling

`startup_lift.py`: bounded root scanning. Indexed RET tails support discovery of possible caller continuations without claiming complete callees; indexed function bounds admit local cleanup calls. Production and deterministic fixture discovery remain separate. `analysis_index.py`: BFS/SCC dependency planning. `tools/export_ida_analysis.py`: signed-delta exact addresses, calls and CFG successors (44,130 functions, 3,956,350 instruction instances, 592,360 blocks). Earlier census of unique decoded addresses: 4,096,960. These are analysis estimates, not boot readiness.

`tools/bulk_translation.py`: parallel exact-address semantic census, per-function content cache. `tools/generate_translation_ir.py`: unverified IR, address-sharded under `target/translation-ir`; all indexed functions by default, optional dependency roots/bounds. Reuses unchanged shards. Detailed coverage, blocker rankings and timings belong in `target/bulk-translation-report.json` and the IR manifest, not here. Previous cold/warm census: 31.598s/2.661s; modular compilation and targeted replay substantially reduced earlier overhead.

Current static census: 3,837,463 of 3,956,350 instruction instances supported (3,952,108 unique indexed addresses); 25,144/44,130 functions wholly supported. IR: 3,747,714 instruction instances; 14,823 blocked blocks, 54,520 unresolved-exit blocks, 13,033 of 13,810 unique blocked ranges have matching Remill artifacts (205,344 matched indexed instruction instances); 777 unmatched ranges are zero-length flowchart nodes, not instruction ranges. Outside owning flowcharts: 3,271 native IR, 13 traps and eight standalone Remill artifacts. All 3,956,350 indexed instruction instances are now accounted for by native IR or matched artifacts; no nonempty blocked ranges remain. This is artifact accounting, not proof of complete lifting or execution. Of 538 missing function entries, 521 are import slots, five indexed instructions and 12 unindexed addresses. IDA provides target evidence at 12,207 indirect sites (535 distinct targets, 521 import slots and 14 function entries). EE: 1,413 exact-byte donor contracts and 663 normalized candidates. Imports: 391 SDK ABI contracts, 359 overlapping WinMD contracts, 84 local export matches, 26 decoration ABI candidates and 52 demangled exports. Use generated reports for detailed counts; these are not execution verification.

RSDS `S:\Evolution\Code\EE.Retail.pdb`, GUID `55DB1B99-51C2-4ED4-AF9F-1AF12853A592`, age 3, timestamp `50E202C5`. No matching PDB found. Donor Darkness II PDB GUID `A71011A1-314A-4AD8-B60C-41C5C973B33C`, age 2, has shared engine symbols; pair it with the matching donor executable for conservative cross-version matching. Never apply mismatched symbols directly. The donor SciTE catalog (`Tools/wscite/evolution.api`) contains Lua declarations and inheritance; `tools/lua_api_evidence.py` indexes it, executable strings and U5.1 Lua calls for binding discovery, never as verified ABI. `tools/extract_lua.rs` reuses `src/cache.rs` to recover original H.Font source into ignored `target/lua-scripts`, preserving virtual paths (duplicate names use `~entry-N` TOC suffixes) and decoding UTF-8/Windows-1252; no decompiler needed. The `.stk` file is a compiler/runtime log. `target/lua-xrefs.json` maps script names to guest string VAs, indexed operand references, owner functions and adjacent name/function pointer candidates grouped by eight-byte spacing; the adjacent directions are ambiguous at 1,019 of 1,153 name-pointer locations. Validate the table layout before assigning names or signatures.

### Automation frontier

- Validate actual lifted bodies and instruction coverage, compile IR and Remill bitcode into executable modules sharing production guest state, and demonstrate execution from both backends. Batch differential tests against original x86 (registers, defined flags, memory, next PC and faults); cache passing cases by inputs and semantics, isolate first divergences and expand across the index. Full eligible frontier lifting succeeded; `REMILL_LIMIT` defaults to 0. Use IR `blocked_blocks.json` for matched ranges/owners/successors and Remill manifest `excluded_ranges` for exclusion reasons. `outside_flowchart.json` retains individually lowered instructions, exact-range standalone Remill artifacts and unresolved/unsupported statuses without inventing CFG edges. `tools/remill_audit.py` checks input keys, bitcode headers and actual artifact hashes; when LLVM opt is available it verifies modules and inventories function definitions/declarations in `target/remill-audit.json`. All 13,041 artifacts passed LLVM verification. `tools/remill_compile.py` compiles a representative 64-artifact batch (limit 0 = all) using llc and inventories external symbols with llvm-nm under `target/remill-objects`; all 13,041 compiled as COFF-x86 (45,589,406 bytes). `oldframe-remill-link-dependencies` groups 1,585 undefined symbols (1,390 not defined in the batch) by runtime helper, guest address/index evidence, compiler runtime, host import or unknown, with provider counts and caller samples in `target/remill-link-dependencies.json`. All 1,328 missing guest symbols target indexed function entries; 43 Remill helpers and 19 other runtime symbols remain. `tools/remill_integration_evidence.py` checks entry artifacts against IR shards, samples exact LLVM declarations and local Remill source, and searches x86 archive linker indexes for runtime symbol candidates (`target/remill-integration-evidence.json`). All 1,328 guest entry artifacts are native IR; all 43 helper signatures/source references were found, and 17 of 19 other symbols have x86 library candidates (missing `__fltused`, `_atanl`). Object generation and symbol accounting are not linking or execution. `tools/native_ir_probe.py` compiles representative register-only integer IR into a Rust executable and compares original x86 with Unicorn using deterministic edge/random inputs, modeled defined/preserved flags and all GPRs. Results and first divergences under `target/native-ir-probe`; this is bounded testing, not production execution or complete EFLAGS verification (AF absent). The first 256-encoding probe found 2,098 divergent cases out of 10,240, concentrated in arithmetic and byte writes; corrected shared width/CF/SF/OF semantics passed all 10,240 cases and the startup/cache regression suite. The probe's `--group shifts` covers admitted register-only 32-bit SHL/SHR/SAR/SHLD/SHRD encodings separately, including CL counts 0–31 and count-dependent OF comparison; shared shift lowering now emits SF/PF/ZF and defined one-bit OF updates. All 4,704 shift cases across 49 encodings passed. The probe's `--group memory` tests bounded base/index addressing, little-endian 8/16/32-bit memory operations and 32-bit stack operations with complete 256-byte memory-window comparison; absolute/segmented addressing, faults and wider memory operands remain outside this probe. The first 16,384 memory cases passed. A separate `--group stack` scans for stack forms without the general memory sampling limit; synthetic regressions cover ESP aliasing, and POP lowering advances ESP before writing the destination. The dedicated stack probe passed all 1,728 cases and 112 unit tests passed. The `--group sse` probe compares all eight 128-bit XMM registers, GPRs, modeled flags and memory for admitted bitwise, move and shuffle operations; restrict memory to bounded aligned operands with a distinct base. The first SSE run passed 13,888 of 14,016 cases; both divergent encodings were MOVLPD memory loads that incorrectly cleared the upper 64 bits. Shared lowering now preserves those bits, while memory MOVSD/MOVQ still clear them. The cache decoder register model now also uses a full 128-bit XMM0. Refresh IR and verify startup/cache after these changes. Floating-point arithmetic, MXCSR and alignment faults remain outside this probe.
- `tools/remill_bridge_probe.py` builds a bounded x86 Rust/Remill executable via the installed Remill state header, using explicit guest memory callbacks, a fallthrough dispatcher and native IR before and after each Remill call. It checks LLVM entry signatures and compares GPRs, defined/preserved flags, XMM registers, memory and next PC against Unicorn. Batch linking uses one address dispatcher for distinct audited artifacts. Synthetic calls and eight native leaf wrappers first passed 1,472/1,472 cases. Guest symbols are now separated from Remill/compiler dependencies by the shared dependency classifier instead of a short helper allowlist: 141 compiled artifacts reference an eligible leaf, 83 also reference other guest targets, 24 need unsupported runtime services and 34 reach the bounded caller model. Identity flag-marker intrinsics and deterministic undefined-bit plumbing are supplied by the bridge, with undefined MUL/IMUL flags excluded from comparison. Explicit initial memory images permit bounded pointer chains in both engines. Two genuine original straight-line callers at `0x00c6ab98` and `0x00c6ae8b` now invoke the shared native IR leaf at `0x00542dd0`; 128/128 original-caller cases passed and the whole bridge batch passed 1,600/1,600. Floating-point runtime services, multi-target closures, indirect flow and 32 remaining caller shapes remain excluded explicitly. Requires `rustup target add i686-pc-windows-msvc`, x86 MSVC/SDK libraries and compatible clang++; override with `--clang`. This remains differential integration evidence, not production backend linkage. Reports are under ignored `target/remill-bridge-probe`.
- Discover code outside known functions via executable-section gaps, xrefs, switch tables, callbacks and independent analysis; resolve indirect targets using data flow, vtables and runtime evidence. Use `target/index-coverage.json` for unique-address counts, missing call targets, empty flowchart ranges, instructions outside owner flowcharts and indirect candidates grouped by target/frequency; `tools/executable_gaps.py` reports uncovered file-backed executable bytes, prioritizing unindexed targets; 12 referenced addresses remain unindexed; 787,206 executable-section bytes are uncovered, including 319,794 padding-like bytes (not proof of padding). Keep unresolved exits explicit.
- `tools/normalized_donor_match.py` uses existing donor byte hashes to validate contiguous bodies and match unique external-rel32-normalized fingerprints (`target/normalized-donor-matches.json`); these are candidates, never exact contracts. The full pipeline caches this pass using both executable hashes, indexes and tool content. Export the EE index reproducibly; extend with CFG/call-graph evidence and independently verify signatures.
- Index x86 SDK libraries, resolve export forwarders/ordinals and dynamic imports; generate production host bindings from verified ABI, complete type/layout/callback metadata and behavior. Local x86 executable exports supply separate stdcall decoration candidates and Windows system-demangled C++ names, not verified ABI or behavior. Keep fixtures separate; do not infer ABI from names alone.
- Preserve regression coverage and maximize verified throughput per agent usage. Keep historical statistics in generated reports or Git history.
