# Warframe U5.1 internals

## Current verified checkpoint

- Published debug verification: **49,450 translated instructions, 49,430 execution-verified, 20 translated but unverified; 368 original-x86 comparisons and 25 Python generator/index tests passed.**
- `STARTUP_WINMAIN_ENGINE_COMMAND_SETUP_ENTERED` at `00CAD0A0`: all 2,290 CRT constructors and nine WinMain subsystem groups have returned; object construction, first virtual dispatch, activation context, executable-path setup, mutex creation and TLS/thread naming match original x86.
- Next: admit and verify the original command-line parser `0041A2B0` and its dependency closure. The published source also contains in-progress parser checkpoints and returning-call-site mappings; do not assume these have passed the full suite.
- Continue through engine initialization `00CAD420`, `00D473E0`, and setup wrapper `006C4820`, then virtual slots `+98h`, `8` and `4` toward the run loop. Continuous production execution, rendering and gameplay are not implemented.

The last complete historical technical record (individual constructor ranges, fixture values, REA evidence IDs and earlier comparisons) is [available in Git at 6a744df](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/6a744df6ffe71f10b86005b7fa4c00cc7f05dd49/INTERNALS.md). Consult it selectively for older routines; it contains superseded milestones. Maintain only the current checkpoint here.

## Executable and translation

- Build `2012.12.31.16.20`, PE32 image base `00400000`, entry RVA `00B17D46` / VA `00F17D46`.
- SHA-256: `614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae`.
- Addresses below are original virtual addresses. `lift.py` verifies selected cache code ranges and the decoder's 32-entry jump table; `startup_lift.py` requires the exact executable hash and PE entry point.
- Capstone decodes reachable x86; emitted Rust preserves guest registers, flags, memory, stack, call/return and control flow. `src/lifted.rs` covers cache routines; `src/startup_lifted.rs` dispatches startup into stable 16 KiB guest-address modules under `src/startup_lifted/`. Original non-executable PE section data is generated locally into `src/startup_data.bin`.
- The bounded startup x87 model has only two stack slots and is not a full x87 implementation. XMM0–XMM7 and DF-aware REP MOVSD are modeled. Signed-branch flag provenance is currently restricted by the generator; do not assume arbitrary x86 semantics are supported.

## Cache and asset path

`src/cache.rs` reads little-endian TOC versions 16 and 20 (96-byte records). A whole nonempty cache entry spans one or more 64 KiB archive pages. Equal TOC packed and decoded lengths select unframed bytes; otherwise, the entry contains frames with two big-endian u16 lengths (packed, decoded), up to 16 KiB decoded per frame. Equal frame lengths select a stored copy; smaller packed lengths select LZ decompression.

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

`src/archive.rs` supplies file-handle tokens and one guest buffer per page. Translated submission fills a 64-bit offset in OVERLAPPED; the synchronous Rust ReadFileEx bridge reads into guest memory and delivers the original callback. The completion path changes pending state 1 to ready state 3 and signals once. At the span checkpoint `004AA70C`, EDI and ESI delimit the selected bytes. Rust validates and assembles these spans; translated stream code handles framed entries, with the host checking frame bounds and output/consumption lengths.

Cache host interfaces: scratch allocation `00415390` provides one aligned `0xC004`-byte buffer; `00F18440` is overlap-safe memmove; VirtualQuery `010A7170` reports ordinary writable guest memory; QueryPerformanceCounter `010A709C` returns zero for cache tests; ReadFileEx `010A71F4` and ReleaseSemaphore `010A719C` record synchronous I/O and completion. Original stream-feed branches after the span checkpoint, buffer release, surrounding I/O queues, job submission and interleaving remain integration work.

The preview uses `Temp/Lotus/Interface/SigninReward/0_flashu.bmp` from B.TextureDx9: 43,708 BGRA mip bytes ordered smallest to largest, final 32,768 bytes = 256 × 32 top mip. Rust composites over black and paints via GDI; original code supplies archive/decompression behavior, not rendering.

Coverage evidence: all 18,124 nonempty archived entries matched the reference decoder (16,793 framed, 1,331 unframed, 1,302 stored frames, 95,871 compressed frames). Original x86 planner matched all entries; submission/completion matched 5,303 distinct page indices and two short transfers above 4 GiB; span selection matched 29,917 page spans and three synthetic entries above/crossing 4 GiB. Windows default sample: 44 framed, 12 unframed, one stored frame, 192 compressed frames across 25 archives; archived default: 40/9/1/187 across 21 archives.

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

Pre-initializer table `010A99F0..010A9A10` has seven nonzero entries: `00F179F2`, `00F182B1`, `00F192AB`, `00F231D7`, `00F25852`, `00F2615A`, `00F22323`. They initialize CRT streams, atexit storage, time, processor features and ctype state.

The verified CRT path does not implement full SEH dispatch/unwinding, cleanup callbacks, arbitrary allocation failure/retry handling, inherited/pre-populated descriptors, all quoted/DBCS/ctype variants, or arbitrary alternate initializer paths. Check the actual stop and unverified sets in the generator rather than assuming untested paths are complete.

## Shared engine helpers and constructor evidence

The 2,290-entry constructor sequence matches original x86 on the supported fixture path. Individual historic object ranges, descriptors, callback records, evidence IDs and exact fixture inputs are in the linked historical record and current tests. Reusable observations:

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

Constructor 1,887 at `0108B7A0` creates a 0x8c-byte ServerStartupArgs through `009155A0`, copies into global storage through `00CAF340`, destroys the temporary and registers `010A2A70`. Copy/destructor helpers: `00914420`, `00915620`; empty-vector copies `0081D280`, `00422F20`. Constructor 1,196 calls `009AFC10` to create intrusive-container sentinels using descriptor `012CDE28`.

## WinMain and subsystem registration

IDA identifies `_WinMain@16` at `00401140..0040149D`. The successful path stores its module through `004189F0 → 00CA5220` (global `0134E354`), installs handlers at `00420960` (filter `00420870`, exit callbacks `0041F830/0041F6E0`, assertion callback `00420930`), initializes multimedia timing through `0041CD90` (global `01317F08`), and installs timing callback `0041C580` via `0041C790/00417170`.

The subsystem table `004014A0` enters nine outer groups; the first has nested registrations:

- `00C3CE70`: `006C5A20`, `004BF010`, `00B4C1F0`, `009FF2D0`; returns at `00C3CEEF`.
- `00D7F4C0`, `00C3D340`, `00C6BCD0`, `00F132E0`, `00CB0A70`, `00D5DE90`.
- `00DD8C00` (child `00DD8600`), then `00DCF660` (14 job-name lookups/inserts; return at `00401534`).
- Table returns to WinMain at `004011C7`.

Factory discovery recognizes exact `mov eax, immediate; ret` leaves in bounded linear batches. Common append helpers are `00420D40` (descriptors) and `00420D70` (named pairs). Representative batches: `005126C0` (71 factories), `006C4960` (345), `006C5A78..006C5F03` (58 named), `005EE060` (36), `009FEBB0` (147). Nested registration order and individual batch evidence are in the historical record.

Vector helpers `0057BEC0` (growth), `00420BC0` (8-byte inserts), `00420CB3` (linked growth) and `00512A30` (4-byte inserts) execute original code on observed paths. `00512A30` registers CalculateTriangleQuadricJob and CalculateVertexQuadricJob. The deterministic lookup path misses; assertion arms through `0128D438` and alternate capacity/guard paths are still incomplete.

## Engine object and setup

After command-line mode searches, WinMain at `0040131B` calls `00CA9110`; successful return at `00401320`. The factory takes no stack arguments and allocates 0x130 bytes via `004132A0` (tag `012F2278`, count 1). Null is its failure result. On success it tail-jumps with ECX to thiscall constructor `00CB8FC0`.

Base chain: `00D489D0 → 00CAD1A0 → 006C4800 → 0041D100 → 00445C60`. Derived vtable `011D4248`; fields from +0xC0 to +0x12C, allocated intrusive-list headers +0xC8/+0xEC/+0xFC. `00418A00` obtains dwNumberOfProcessors; constructor passes it to CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, count).

| Dispatch / field | Evidence |
| --- | --- |
| `006C4820` | Setup wrapper calls virtual +0x94 and +0x98 with two stack-object arguments |
| `+0x94 → 00CB8BC0` | Named semaphore CreateSemaphoreW(NULL, 1, 1, L"Evolution_Refresh") at object +0x110; OleInitialize(NULL) == S_OK at +0x108 |
| `00CB2820` | Activation-context setup/cleanup, InitCommonControlsEx with size 8, mask 0x6FF |
| `00CB8BC0` continuation | Loads Riched20.dll into +0x10C; calls `00D473E0 → 00CAD420` |
| `+0x98 → 00CB1C60` | Calls +0xC4, conditionally ShowWindow, calls +0xC4 again, then `00D48A80` (static evidence; not yet continuously verified) |
| WinMain continuation | Calls slots 8 and 4, cleanup slot 0 with argument 1 |

The class and method names are not established. Do not infer them from object shape alone.

The engine-core initializer `00CAD420` (~0xAE3 bytes) handles path, mutex, command/log setup and further subsystem/content initialization. Observed path chain `0041B3F0 → 0041B200 → 00418530 → 00418160` obtains GetModuleFileNameW, normalizes through GetFullPathNameW/GetLongPathNameW, extracts directory through `0043FD90/00440350/004405D0`, converts it via `00415BE0`, then returns to `00CAD492`. Reallocation at `00415310` is currently a fixture preserving old bytes and recording size, not actual allocator-header behavior.

The next setup translates `0043FEB0` UTF-8 conversion, CreateMutexW/GetLastError/CloseHandle, TLS error state and thread naming, then enters `00CAD0A0` through `00CAD570`. The ASCII fixture does not exercise every UTF conversion branch. `0041A2B0` parses and owns the original command line; indexed trial at `00417630` found an unresolved indirect call through `0128D438`. These are actionable frontiers, not success substitutes.

## Verification and production boundary

`src/startup.rs` and `verify_startup.py` use matched deterministic inputs, memory and API results. Unicorn executes original PE machine bytes, not generated Rust. This is bounded differential execution, not a live game launch. Fixture paths, heap and API tokens, `STARTUP_FIXTURE_POINTER_XOR = 0xA5A55A5A`, thread/timer values and fixed command-line arguments are not production implementations. Guest TEB at 0x10000, initial ESP 0x20000; original x86 uses GDT descriptors for FS. Guest memory is 20 MiB in the startup verifier.

Checks compare registers, stack, globals, heap, pointer/object data, callbacks and ordered host calls. Optional modified-page comparison uses 4 KiB pages, excludes dead scratch below live ESP, and snapshots at WinMain entry for later checkpoints to avoid unobservable earlier CRT scratch. It detected the duration mismatch at `01345FB0` missed by fixed-range comparisons. Use `OLDFRAME_VERIFY_DIRTY_CHECKPOINT` (constructor number or named selector) and optionally `OLDFRAME_VERIFY_DIRTY_PAGE` for byte-level diagnosis. Exact checkpoint selection is handled in both native and Unicorn runs via the command in AGENTS.md.

Verification-only limits: `OLDFRAME_STARTUP_DISCOVERY_LIMIT` defaults to 65,536 (16,384–1,048,576); `OLDFRAME_TRANSLATED_STARTUP_BUDGET` and `OLDFRAME_ORIGINAL_X86_BUDGET` default to 1,048,576 (524,288–16,777,216). These do not define runtime limits.

`src/runtime.rs` and `oldframe-game` derive real launch context, including executable path, installation root, arguments and raw Windows command line. Continuous translated guest execution is not connected; the scaffold explicitly fails rather than reporting a boot. Its diagnostic still names the earlier path boundary. Production imports, real allocator, thread/TLS/SEH behavior, pointer/handle marshaling, loader/resource lifetimes, COM/synchronization and asynchronous I/O remain integration work.

## Discovery and scaling

`startup_lift.py` scans bounded roots, stops and call continuations. `analysis_index.py` plans breadth-first dependencies, identifies strongly connected components, caches worklists and ranks encountered blockers; `tools/export_ida_analysis.py` produces the IDA function/call index with per-site indirect-target evidence. The index and reports are local generated files. Current limitations: hardcoded seed, partial integration of indirect edges and optional expansion, manual returning-call-site evidence and unverified-address sets, incomplete cache identity and unsupported-form ranking. Keep generation and verification consistent when improving these.

IDA estimates: 44,130 recognized functions, 3,956,350 instructions within functions, 26,069 unique direct call targets, 84,932 indirect transfers in the current bulk export. A separate earlier census counted 4,096,960 unique decoded instruction addresses in executable segments. These are different analysis categories, not authoritative total executable coverage or a boot-readiness percentage.

Useful benchmark evidence: modular generation reduced an earlier 23m09s optimized compile to roughly 23 seconds (different admitted slices). Focused checkpoint execution reduced an unchanged debug iteration from roughly 19 seconds to 6.08 seconds. Bulk IDA export took 106.33 seconds. Skipping completed dependency roots avoided 83.3% of scope scans on a 1,217-root graph. Cached/uncached generation remains about 6.2–6.4 seconds; decoding and emission dominate over worklist traversal.

The PE RSDS record names `S:\Evolution\Code\EE.Retail.pdb` (timestamp `50E202C5`). No matching PDB was found in the installation/database directory. llvm-pdbutil/DIA and AnalyzeInline require matching PDB evidence; FLIRT or bulk IDA analysis can help without it. Static evidence must not substitute for differential verification.
