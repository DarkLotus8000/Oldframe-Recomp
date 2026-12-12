# Warframe U5.1 internals

## Current verified checkpoint

`STARTUP_WINMAIN_COMMAND_PATH_PROBE_RETURNED` (`0041AE5F`): the initialized-state path probe and verified caller return edge match. Full debug verification passes with 50,432 translated instructions: 49,826 execution-verified and 606 explicitly translated-unverified parser alternatives. Unreached alternatives: `00416F10`, `00444750`.

Next: automation frontier below; parser caller remains incomplete.

Earlier detailed evidence, including constructor ranges, fixture values and REA IDs: [historical record](https://github.com/DarkLotus8000/Oldframe-Recomp/blob/6a744df6ffe71f10b86005b7fa4c00cc7f05dd49/INTERNALS.md). Consult selectively; its checkpoints are superseded.

## Executable and translation

PE32 base `00400000`, entry RVA `00B17D46` / VA `00F17D46`, build `2012.12.31.16.20`, SHA-256 `614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae`. Addresses below are VAs.

`oldframe-cache-lift` validates cache ranges/jump table; `oldframe-startup-generate` validates full hash/entry. Capstone → Rust preserves guest registers, flags, memory, stack and control flow. Generated files: `src/lifted.rs`, `src/startup_lifted.rs` with 16 KiB guest-address modules, `src/startup_data.bin` (non-executable PE data). Native modules now use the shared `guest::CpuState` rather than a generator-private register structure, providing one state boundary for Rust IR and future compiled Remill dispatch. The Rust runtime can be built independently of the current COFF-x86 Remill objects; the bounded i686 bridge is verification-only. The production target is `x86_64-pc-windows-msvc` (PE32+), not a widened guest. Bounded CPU model: XMM0–7, DF-aware REP MOVSD, two x87 slots; restricted flag provenance.

### Host and guest ABI

- Guest: original PE32 virtual addresses, x86 GPRs, four-byte stack slots, x86 calling conventions and exact guest structures. Preserve actual 64-bit operands, 128-bit XMM state and x87 semantics. Host: x86-64 Windows native pointers, handles, FFI and compiler ABI; explicitly marshal all guest-facing values. Host pointers must never be treated as guest pointers.
- Remill migration: retain the verified i686 bridge as a reference. Lift the same original x86 bytes using x86 semantics with x64-compatible host IR/state and memory callbacks; audit pointer layouts, i32 guest PCs, calling conventions, state size/alignment, symbols and COFF-x64 machine type. Rebuild target-specific objects, libraries and shim; compare native x64 results against original x86 before admission. Do not mix machine types or assume retargeting a triple makes x86 IR host-safe.
- x86 import ABI/SDK evidence remains authoritative for guest calls. Resolve host bindings against x64 SDK libraries independently. WinMD native-sized integer aliases (`IntPtr`, `UIntPtr`, `WPARAM`, `SIZE_T`, etc.) are separate from fixed-width scalars; do not infer pointer/handle conversion from metadata alone. Original x86-only DLLs cannot be loaded by the x64 process; audit their use and implement only evidenced dependencies. Activation context and WOW64 filesystem/registry behavior require guest-aware handling. Manifest equivalence and complete x64 Remill linkage remain open. Revision 8d89884 ran the x64 Rust production executable and passed 382 original-x86 checkpoint comparisons plus 184 constructor comparisons; the 640 Remill comparisons still used the i686 reference bridge. The observed `0x418c12` fallback is entered when `QueryActCtxW` succeeds with a null context. Resume this original branch only in production; validate its resolver string and call bytes, marshal the borrowed module and filename at `0x418c39`/`0x418c58`, and discover the original `0x418aa0` wrapper rather than inventing a context or forcing the fixture path. Original resource inventory confirms ID 1 only (language 1033, Common Controls 6.0 x86). The native executable now embeds a matching AMD64 dependency via build.rs, preserving asInvoker/no UI access; the resource 3 fallback uses real CreateActCtxW and preserves failure. Manifest runtime parity is pending. `target/startup-discovery.json` records `original_manifest_resources` (numeric resource IDs, languages, XML and exact byte digests); the fallback constructs a 32-byte guest ACTCTXW with flags 0x88 and resource ID 3. Do not copy native ACTCTXW pointers or silently substitute an unrelated manifest.
- Runtime host bridges marshal PE32 `SYSTEM_INFO`, `STARTUPINFOW` (including recognized x86/x64 inherited CRT descriptor blocks), activation-context handles/cookies and TLS/FLS values. `SYSTEM_INFO` projects the native processor mask into the original 32-bit field; large/multiple processor groups need dedicated verification. `QueryActCtxW` currently queries the loaded recompiled module; its manifest is not yet proven equivalent to the original. Unknown inherited descriptor layouts remain explicit errors. Module identities use separate PE32 tokens, with native loader ownership tracked independently of kernel handles; wrong-format DLL load failures retain the original Windows error. Experimental production leaf admission rejects i686-only proof reports until the native x64 bridge exists. Native callback thunks and thread/exception cleanup are not complete: existing FLS allocation does not invoke its guest destructor, and the guest exception filter is stored but not installed as a native function pointer. These remain explicit verification gaps, not x64-compatible callback implementations.
- The opt-in `oldframe-remill-bridge-probe --x64-experimental` cross-target experiment uses only the bounded audited selection, compares installed Remill State field offsets across hosts, rejects pointer-sensitive IR constructs, validates native COFF/PE and i32 guest ABI, and runs an independent Unicorn x86 differential. It does not certify general retargeting or admit production leaves. Its artifacts live under `target/remill-bridge-probe/x64-experimental`. Revision 571dd00 completed the first native AMD64 run: 10 blocks, 640 comparisons, zero failures. Revision b15c7bd passed the same ten-block selection with 256 cases each (2,560 comparisons), but no new standalone originals. Revision bbb991e passed 8,704 comparisons across 34 blocks, including 24 exact original arithmetic prefixes, zero divergences. The existing frontier still has zero eligible standalone objects (5,980 candidates rejected for unsupported runtime dependencies); this does not prove general linkage. `--memory-prefixes 16` extends the bounded experiment with original scalar MOV and packed SSE MOVDQA/MOVDQU/MOVAPS/MOVUPS load/store forms, using the existing bounded memory ABI and aligned/unaligned input cases as appropriate. Expanded evidence now uses the distinct `target/remill-bridge-expanded/x64-experimental/x64-expanded-report.json` filename. No production admission. Expanded selection now additionally chooses up to 24 distinct register-arithmetic prefixes at exact indexed basic-block entries, validates their instruction boundaries and lifts their real original bytes at their guest addresses. These bounded fallthrough prefixes are not complete function proofs or production admissions. Four simultaneous Remill lifter subprocesses at most reduce memory pressure; native object compilation uses the available worker budget. Selection rejection counts and actual original prefix counts appear in the report. This is bounded execution evidence, not whole-game linkage. The opt-in `--expand-register-arithmetic` selection admits additional audited original register-only ADD/ADC/SUB/SBB/CMP/INC/DEC/NEG blocks with defined flags, keeping the baseline reference batch unchanged. It writes under `target/remill-bridge-expanded/x64-experimental`. Targeted `--leaf` verification can also use `--x64-experimental`, but produces `targeted_leaf_evidence`, not a production admission receipt. Run LLVM mem2reg and verify on the original x86 module before retargeting; residual pointer-sensitive operations still reject, with the promoted IR retained for diagnosis. Verify the retargeted module again before llc.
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

`oldframe-startup-verification --verify` plans every checkpoint, runs independent Unicorn workers in four-line batches across up to twelve native threads, compares complete evidence and aggregates exact address coverage. `--jobs 1` or `OLDFRAME_VERIFY_JOBS=1` restores serial execution. Targeted checkpoints stay serial. No reference results are cached. At `b350907`, all 382 checkpoints (184 constructor comparisons), 372 generated files and saved dirty-memory and coverage oracles matched. Native reference comparisons completed in 9.734s; total verification 49.898s. Fixture scope: 49,826/50,432 execution-verified instructions; 606 explicitly unverified. The generated startup includes 52,427 reachable instructions. Native tooling: 130 library and four binary tests; runtime: 27 tests.

The independent Cargo package `tools/native-cli` provides native executable indexing, dependency planning, semantic census, startup generation, IR, donor matching, WinAPI metadata, Lua evidence, Remill auditing and differential verification. Saved reports are available for exact comparison; generated artifacts remain under ignored `target/`. `oldframe-winmd-export` parses cached WinMD PE/CLI metadata directly (18,364 methods); `oldframe-winapi-bindings` joins local exports, SDK ABI and metadata evidence (569 imports, 84 local exports, 52 demangled exports). `oldframe-remill-audit` verified 13,041 bitcode artifacts; `oldframe-remill-compile` matched their object hashes, sizes and symbol sets. `oldframe-remill-integration-evidence` recorded 1,328 guest dispatch targets, 43 helper signatures/source matches and 1,387 libraries. `oldframe-lua-api-evidence` indexed 164 scripts and 1,904 call names; `oldframe-lua-xrefs` found 227 indexed operand locations and 2,172 adjacent function candidates. Retain the current reports rather than historical tool implementations.

Test-only limits: `OLDFRAME_STARTUP_DISCOVERY_LIMIT` 65,536 (16,384–1,048,576); `OLDFRAME_TRANSLATED_STARTUP_BUDGET` / `OLDFRAME_ORIGINAL_X86_BUDGET` 1,048,576 (524,288–16,777,216).

`src/runtime.rs` / `oldframe-game` now starts continuous guest execution at the original PE entry with the actual executable path, arguments and raw Windows command line. A no-argument fresh process reaches original initializer `00F25852` before reporting an explicit production boundary. It uses real process timing/identity/startup APIs, command-line and environment conversion, a guest heap backed by the production arena, real TLS/FLS indices, host critical sections and opaque guest handle/pointer tokens. Host heaps, critical sections and surviving TLS/FLS indices are released when execution stops. The deterministic pointer XOR and fixture paths are not used.

Deterministic startup checkpoints retain the existing ctype fixture at `00F25852`; its import is excluded from production, and verification counts use the fixture discovery scope only. Production reached `00F256C4` (`__setmbcp` continuation) before indexed RET evidence admitted the caller continuation. Codex subsequently reported reaching `00F22C20` (`__initptd`); the final local-label discovery and locale imports in `95f728c` still need a clean indexed build and production replay. Locale marshalling now bounds host buffers, preserves zero-capacity queries and distinguishes sort-key bytes from UTF-16 words; Windows tests cover these contracts. The original CRT locale initializer and dependent per-thread state remain incomplete. Guest interlocked operations are serialized only by the current single-dispatch execution model; real guest threading requires shared atomic memory. Production heap growth beyond the pre-image arena, SEH, loader/resource lifetimes, COM, synchronization callbacks and async I/O remain incomplete.

## Discovery and scaling

`oldframe-startup-generate`: bounded root scanning, dependency planning and startup emission; `tools/native-cli/src/startup_policy.rs` retains the documented declarative policy. Indexed RET tails support discovery of possible caller continuations without claiming complete callees; indexed function bounds admit local cleanup calls. Production and deterministic fixture discovery remain separate. `oldframe-worklist`: native BFS/SCC dependency planning. the corresponding native tool: signed-delta exact addresses, calls and CFG successors (44,130 functions, 3,956,350 instruction instances, 592,360 blocks). Earlier census of unique decoded addresses: 4,096,960. These are analysis estimates, not boot readiness.

`oldframe-bulk-translation`: parallel exact-address semantic census, per-function content cache. `oldframe-translation-ir`: unverified IR, address-sharded under `target/translation-ir`; all indexed functions by default, optional dependency roots/bounds. Reuses unchanged shards. Detailed coverage, blocker rankings and timings belong in `target/bulk-translation-report.json` and the IR manifest, not here. Previous cold/warm census: 31.598s/2.661s; modular compilation and targeted replay substantially reduced earlier overhead.

Current static census: 3,837,463 of 3,956,350 instruction instances supported (3,952,108 unique indexed addresses); 25,144/44,130 functions wholly supported. IR: 3,747,714 instruction instances; 14,823 blocked blocks, 54,520 unresolved-exit blocks, 13,033 of 13,810 unique blocked ranges have matching Remill artifacts (205,344 matched indexed instruction instances); 777 unmatched ranges are zero-length flowchart nodes, not instruction ranges. Outside owning flowcharts: 3,271 native IR, 13 traps and eight standalone Remill artifacts. All 3,956,350 indexed instruction instances are now accounted for by native IR or matched artifacts; no nonempty blocked ranges remain. This is artifact accounting, not proof of complete lifting or execution. Of 538 missing function entries, 521 are import slots, five indexed instructions and 12 unindexed addresses. IDA provides target evidence at 12,207 indirect sites (535 distinct targets, 521 import slots and 14 function entries). EE: 1,413 exact-byte donor contracts and 663 normalized candidates. Imports: 391 SDK ABI contracts, 359 overlapping WinMD contracts, 84 local export matches, 26 decoration ABI candidates and 52 demangled exports. Use generated reports for detailed counts; these are not execution verification.

RSDS `S:\Evolution\Code\EE.Retail.pdb`, GUID `55DB1B99-51C2-4ED4-AF9F-1AF12853A592`, age 3, timestamp `50E202C5`. No matching PDB found. Donor Darkness II PDB GUID `A71011A1-314A-4AD8-B60C-41C5C973B33C`, age 2, has shared engine symbols; pair it with the matching donor executable for conservative cross-version matching. Never apply mismatched symbols directly. The donor SciTE catalog (`Tools/wscite/evolution.api`) contains Lua declarations and inheritance; the corresponding native tool indexes it, executable strings and U5.1 Lua calls for binding discovery, never as verified ABI. `tools/extract_lua.rs` reuses `src/cache.rs` to recover original H.Font source into ignored `target/lua-scripts`, preserving virtual paths (duplicate names use `~entry-N` TOC suffixes) and decoding UTF-8/Windows-1252; no decompiler needed. The `.stk` file is a compiler/runtime log. `target/lua-xrefs.json` maps script names to guest string VAs, indexed operand references, owner functions and adjacent name/function pointer candidates grouped by eight-byte spacing; the adjacent directions are ambiguous at 1,019 of 1,153 name-pointer locations. Validate the table layout before assigning names or signatures.

### Automation frontier

- Validate actual lifted bodies and instruction coverage, compile IR and Remill bitcode into executable modules sharing production guest state, and demonstrate execution from both backends. Batch differential tests against original x86 (registers, defined flags, memory, next PC and faults); cache passing cases by inputs and semantics, isolate first divergences and expand across the index. Full eligible frontier lifting succeeded; `REMILL_LIMIT` defaults to 0. Use IR `blocked_blocks.json` for matched ranges/owners/successors and Remill manifest `excluded_ranges` for exclusion reasons. `outside_flowchart.json` retains individually lowered instructions, exact-range standalone Remill artifacts and unresolved/unsupported statuses without inventing CFG edges. `oldframe-remill-audit` checks input keys, bitcode headers and actual artifact hashes; when LLVM opt is available it verifies modules and inventories function definitions/declarations in `target/remill-audit.json`. All 13,041 artifacts passed LLVM verification. `oldframe-remill-compile` compiles a representative 64-artifact batch (limit 0 = all) using llc and inventories external symbols with llvm-nm under `target/remill-objects`; all 13,041 compiled as COFF-x86 (45,589,406 bytes). `oldframe-remill-link-dependencies` groups 1,585 undefined symbols (1,390 not defined in the batch) by runtime helper, guest address/index evidence, compiler runtime, host import or unknown, with provider counts and caller samples in `target/remill-link-dependencies.json`. All 1,328 missing guest symbols target indexed function entries; 43 Remill helpers and 19 other runtime symbols remain. `oldframe-remill-integration-evidence` checks entry artifacts against IR shards, samples exact LLVM declarations and local Remill source, and searches x86 archive linker indexes for runtime symbol candidates (`target/remill-integration-evidence.json`). All 1,328 guest entry artifacts are native IR; all 43 helper signatures/source references were found, and 17 of 19 other symbols have x86 library candidates (missing `__fltused`, `_atanl`). Object generation and symbol accounting are not linking or execution. the corresponding native tool compiles representative register-only integer IR into a Rust executable and compares original x86 with Unicorn using deterministic edge/random inputs, modeled defined/preserved flags and all GPRs. Results and first divergences under `target/native-ir-probe`; this is bounded testing, not production execution or complete EFLAGS verification (AF absent). The first 256-encoding probe found 2,098 divergent cases out of 10,240, concentrated in arithmetic and byte writes; corrected shared width/CF/SF/OF semantics passed all 10,240 cases and the startup/cache regression suite. The probe's `--group shifts` covers admitted register-only 32-bit SHL/SHR/SAR/SHLD/SHRD encodings separately, including CL counts 0–31 and count-dependent OF comparison; shared shift lowering now emits SF/PF/ZF and defined one-bit OF updates. All 4,704 shift cases across 49 encodings passed. The probe's `--group memory` tests bounded base/index addressing, little-endian 8/16/32-bit memory operations and 32-bit stack operations with complete 256-byte memory-window comparison; absolute/segmented addressing, faults and wider memory operands remain outside this probe. The first 16,384 memory cases passed. A separate `--group stack` scans for stack forms without the general memory sampling limit; synthetic regressions cover ESP aliasing, and POP lowering advances ESP before writing the destination. The dedicated stack probe passed all 1,728 cases and 112 unit tests passed. The `--group sse` probe compares all eight 128-bit XMM registers, GPRs, modeled flags and memory for admitted bitwise, move and shuffle operations; restrict memory to bounded aligned operands with a distinct base. The first SSE run passed 13,888 of 14,016 cases; both divergent encodings were MOVLPD memory loads that incorrectly cleared the upper 64 bits. Shared lowering now preserves those bits, while memory MOVSD/MOVQ still clear them. The cache decoder register model now also uses a full 128-bit XMM0. Refresh IR and verify startup/cache after these changes. Floating-point arithmetic, MXCSR and alignment faults remain outside this probe.
- `oldframe-remill-bridge-probe` builds a bounded x86 Rust/Remill executable via the installed Remill state header, using explicit guest memory callbacks, a fallthrough dispatcher and native IR before and after each Remill call. It checks LLVM entry signatures and compares GPRs, defined/preserved flags, XMM registers, memory and next PC against Unicorn. Batch linking uses one address dispatcher for distinct audited artifacts. Synthetic calls and eight native leaf wrappers first passed 1,472/1,472 cases. Guest symbols are separated from Remill/compiler dependencies by the shared dependency classifier: 141 compiled artifacts reference an eligible leaf, 83 also reference other guest targets, 24 need unsupported runtime services and 34 reach the bounded caller model. Two genuine original straight-line callers at `0x00c6ab98` and `0x00c6ae8b` invoke the shared native IR leaf at `0x00542dd0`; the complete native bridge passed all 1,600 cases and matched the independent reference report. Floating-point runtime services, multi-target closures, indirect flow and 32 remaining caller shapes remain excluded explicitly. Requires `rustup target add i686-pc-windows-msvc`, x86 MSVC/SDK libraries and compatible clang++; override with `--clang`. This remains differential integration evidence, not production backend linkage. Reports are under ignored `target/remill-bridge-probe`.
- Discover code outside known functions via executable-section gaps, xrefs, switch tables, callbacks and independent analysis; resolve indirect targets using data flow, vtables and runtime evidence. Use `target/index-coverage.json` for unique-address counts, missing call targets, empty flowchart ranges, instructions outside owner flowcharts and indirect candidates grouped by target/frequency; the corresponding native tool reports uncovered file-backed executable bytes, prioritizing unindexed targets; 12 referenced addresses remain unindexed; 787,206 executable-section bytes are uncovered, including 319,794 padding-like bytes (not proof of padding). Keep unresolved exits explicit.
- `oldframe-normalized-donor-match` uses existing donor byte hashes to validate contiguous bodies and match unique external-rel32-normalized fingerprints (`target/normalized-donor-matches.json`); these are candidates, never exact contracts. The full pipeline caches this pass using both executable hashes, indexes and tool content. Export the EE index reproducibly; extend with CFG/call-graph evidence and independently verify signatures.
- Index x86 SDK libraries, resolve export forwarders/ordinals and dynamic imports; generate production host bindings from verified ABI, complete type/layout/callback metadata and behavior. Local x86 executable exports supply separate stdcall decoration candidates and Windows system-demangled C++ names, not verified ABI or behavior. Keep fixtures separate; do not infer ABI from names alone.
- Preserve regression coverage and maximize verified throughput per agent usage. Keep historical statistics in generated reports or Git history.

`oldframe-bulk-translation` shares the native renderer and Capstone operand-detail fallback. It preserves per-function status, import and thunk evidence and caches by source and function content. At `aff3257`, all 44,130 function results and aggregate report matched (3,956,350 indexed instances; 2.905s cold).

`oldframe-translation-ir` generates dependency-selected native IR shards, retaining blocked owners, isolated instructions, Remill artifact links and donor/WinAPI evidence. At `aff3257`, all 203 shard bytes/hashes, manifest and sidecars matched (3,747,714 emitted instruction instances; 14.702s). The Remill frontier matched all 13,033 blocked ranges and eight isolated instructions.

`oldframe-ir-probe-select` ports exact instruction-byte selection for all five differential probe groups, validates shard hashes, and preserves operand/form, shift, stack and bounded memory evidence. All five selection groups passed exact parity at `cb2349b`.

`oldframe-ir-probe` now also generates and compiles the original IR source, recreates the established seeded MT19937 vectors (including XMM), and independently executes each original instruction through the Windows Unicorn 2.1 C ABI. It checks full modeled register/flag/memory state, refuses out-of-window accesses and compares full divergence reports. Use `--unicorn PATH` or `UNICORN_DLL` with the installed DLL or its directory. All five differential reports passed full parity at `cb2349b`: 703 selected addresses, 28,120 executions, zero divergences (integer 10,240; shifts 1,960; memory 10,240; stack 1,080; SSE 4,600). Independent regression cases run with `UNICORN_DLL` set.

`oldframe-remill-bridge-select` implements bounded original-byte and native-leaf admission, verified COFF/bitcode hash checks, original caller selection and rejection counts. The C++ state-layout bridge and execution harness remain unchanged.

`oldframe-remill-bridge-abi` independently disassembles selected bitcode, validates x86 Windows target/data layout, C calling convention and parameter/return contracts, and checks actual COFF external symbols. Compare against saved selection evidence.

`oldframe-remill-bridge-sources` generates existing native leaf wrappers, return-site checked C++ dispatch table and synthetic-call bytes from selected blocks. Full JSON comparison includes exact source strings and synthetic bytes. The external Remill lifter/compiler and C++ ABI bridge are unchanged pending execution migration.

`remill_bridge_build` reuses the parity-verified selector, wrapper generator and ABI inspector to lift synthetic blocks, choose the compatible Clang, compile and link the existing x86 C++/Rust bridge, and validate the resulting PE machine. It retains the maximum state size/alignment contracts and rejects mixed layouts. Local end-to-end execution parity is pending.

`oldframe-remill-bridge-probe` orchestrates native selection/build and independent Unicorn execution, preserving input/output layout, flags masks and XMM word order. On 2026-12-06 it passed 25 linked entries and 1,600/1,600 executions with complete report parity. The suite rejects empty or stale synthetic bitcode before `llc`.

Current bridge reports use the canonical ignored `target/remill-bridge-probe` directory.

`oldframe-native-lower` handles batch lowering/classification, signed-delta decoding, block summaries and complete IR rendering through a line-delimited protocol, sharing the native implementation. Startup generation now directly owns discovery, lowering and emission.

`oldframe-format` validates repository whitespace while preserving meaningful strings and fenced code.

Indexed startup generation now obtains its dependency plan and persistent content-keyed cache from `oldframe-worklist`. The cache covers the executable, index, planner binary and planning inputs. Consecutive real 256-function-bound runs exercised miss and hit paths, admitted 36 functions and preserved all 371 generated file hashes and the 51,955-instruction count.

`oldframe-startup-index` supplies exact static metadata: 44,130 function ends, 12,207 resolved indirect sites and 42,032 functions with a decoded RET/RETF in their last 16 indexed instructions.

Unsupported-form ranking from `oldframe-startup-index` matched the reference (`call`: two blocked functions/836 potential instructions; `int3`: one/123).

The production CRT integration now includes the `00F22C87`/`00F22CB6` FLS call edges, `TlsGetValue`, `SetLastError` and a shared guest memset implementation. Codex reported reaching `00F196D0` and admitted that root; updated fixture/independent reference coverage and the next production boundary still need local validation.

The observed `0x50070` lookup at `0x418b59` is a Boolean-only adapter: original caller `0x418d09` initializes a 64-byte guest result, tests EAX, conditionally loads the DLL and never reads the result. Call native FindActCtxSectionStringW using the real host structure and leave the dead guest output untouched; other forms require separate evidence and marshalling. Resume `0x418d12` only in production if the lookup succeeds.

Production import `0x50090` (original call at `0xcb28a8`) resolves native InitCommonControlsEx through the guest's existing GetProcAddress path; INITCOMMONCONTROLSEX is two DWORDs (8 bytes on either host). Preserve the evidenced flags 0x6ff, native BOOL result and module lifetime; never store the host procedure address in guest memory.

Observed production dispatch `0xf23d41` follows the explicit original range `[0xf23d32,0xf23d41)`. Add the exact continuation as a production-only discovery root; preserve the fixture scope and discover original control flow rather than replace the SIMD zero-fill with an assumed host memset. Further branches remain subject to normal instruction/CFG validation.

Production import `0x10a70b8` (`GetFullPathNameW`, observed at `0x418205`) uses a native UTF-16 buffer, keeps the original character-count contract and required-capacity result, and preserves LastError; only the observed null file-part output variant is implemented. No host pointer is written into guest memory. Relative paths use the native process current directory; original installation-directory equivalence is not yet established.

Revision 8e2de9b passed 65 runtime tests and 312 native tooling tests. The production path reached `GetLongPathNameW` at `0x41825b` (IAT slot `0x10a70b4`); share the bounded UTF-16 marshalling with GetFullPathNameW, preserve actual return counts and LastError, and compare the success, short-buffer and failure behavior with native Windows. Both original call sites and stdcall contracts are validated against the PE32 image. The expanded bridge selected 13 original memory prefixes (37 original prefixes total; 47 planned blocks), but the build stopped at the missing `__remill_write_memory_f32` dependency. The bounded bridge now implements the f32 read/write pair using the real C float ABI, 32-bit guest addresses and little-endian memory representation. Do not equate float and u32 host calling conventions or introduce f80/f64 callbacks without further evidence. NaN payload preservation across the i686 floating-point ABI and the expanded differential remain subject to testing. On failure inspect `target/remill-bridge-expanded/x64-experimental/selection.json` and the per-block error; 8,704 previous comparisons remain the latest successful x64 evidence until the new run passes.

Revision 2696849 passed 66 runtime tests and 313 native tooling tests. Production reached `0x415cb6`, the alternate heap-growth branch inside original UTF-8 conversion function `0x415be0`: it calls the existing production root `0x415310` at `0x415cbc`, cleans four guest stack arguments and rejoins at `0x415cc4`. Resume only the observed fixture stop in production; do not substitute a fixture allocator or force the inline-growth path. Expanded i686 bridge linking succeeded after adding the f32 callback; execution passed 12,031 of 12,032 comparisons. The supplied aggregate log does not identify the failing instruction or cause. Keep every comparison, including exact NaN payload bits; no masking or dropping cases. In the opt-in x64 experiment, execute both host bridges independently against Unicorn even if i686 diverges, record per-host counts and exact first differences, and return failure if either host diverges. No production admission. Reference details: `target/remill-bridge-expanded/report.json`; AMD64 and combined diagnostic details: `target/remill-bridge-expanded/x64-experimental/x64-expanded-report.json`. The latter includes `reference_divergences` and uses a non-success status when either host fails.

The supplied revision 2696849 expanded reference report identifies the one failing comparison: original `0x407817` (`0f294030`, MOVAPS [EAX+0x30], XMM0), case 96, lane 2 signaling NaN 0x7FA012F7 stored as 0x7FE012F7. MOVAPS is a bitwise transfer and may not quiet NaNs. The likely source is the i686 floating-point ABI lowering through x87. For exact single-instruction original MOVAPS/MOVUPS memory prefixes only, replace f32 memory callback declarations with always-inline adapters to the existing i32 memory callbacks, preserving values via LLVM bitcasts. Inline and simplify under the original data layout, verify the normalized IR, reject surviving f32 callback references, retain original bitcode plus digest, and compile both hosts from the same normalized bitcode. Include normalization provenance in both host reports and cache identities. Keep all original differential cases, including case 96. This correction is bounded probe infrastructure, not blanket production IR normalization; local Windows verification is pending.
