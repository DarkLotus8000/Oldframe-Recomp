# Oldframe Recomp

Oldframe Recomp is a native Windows recompilation and game preservation project
for Warframe U5.1, including its original closed-beta executable (build label
`2012.12.31.16.20`, December 31, 2012), cache files, and game assets.

The goal is to preserve this historical version as a standalone game client
for local use, independently of modern Warframe and its official live services.
The project also covers tools for understanding and working with the historical
cache formats and assets. It is not intended for online cheating. Original
game binaries and assets are supplied locally and are not distributed with
this repository.

## Project status

**Early development — not yet bootable or playable.** The current executable
is a verification harness, not a working game client.

| Component | Status |
| --- | --- |
| Cache reading and decompression | Working for the tested synchronous cache paths |
| Asset loading | Verified with the original SigninReward texture |
| Asset preview | Working in a standalone Win32 window |
| CRT initialization | All constructor entries and the successful return from `__cinit` are verified |
| Startup constructors | 2,290 / 2,290 verified (100%) |
| Continuous startup and WinMain | Entered; timing, command line, all nine subsystem groups and table return verified |
| Engine initialization and game rendering | Entered at `00CAD420`; continuous initialization and rendering remain unverified |
| Title screen, login and UI input | Not yet working |
| Tutorial, movement and combat | Not yet working |


The latest verified bounded startup checkpoint covers 49,328 x86 instructions
and passes 363 comparisons against original x86, along with 22 Rust tests and
23 Python tests. The successful path now returns from `__cinit`, executes
`__wincmdln`, and reaches WinMain entry `00401140` with continuous guest state.
WinMain now stores the module handle, installs handlers and timing, constructs
its command-line string, enters the subsystem table, and reaches the first
large registration group at `006C5A20`. Automated function and descriptor
factory discovery now carries that group through its 345-factory batch at
`006C4960`, 58 named registrations beginning at `006C5A78`, and the verified
group-return boundary at `006C5F6C`. It then returns continuously through groups
at `004BF010`, `00B4C1F0`, and `009FF2D0`. The latter includes its nested
`0095B0A0` group and 147-factory batch at `009FEBB0`. Execution completes the
first subsystem registration sequence at `00C3CEEF`. Six more guarded groups
at `00D7F4C0`, `00C3D340`, `00C6BCD0`, `00F132E0`, `00CB0A70`, and
`00D5DE90` now return with matching state. The large `00DD8C00` group also
returns after its automated factory batches. The ninth group at `00DCF660`
performs fourteen translated job-name lookups and vector insertions, returns to
WinMain, and completes the subsystem table. Continuous execution then parses
the original command line and reaches the no-argument allocating factory at
`00CA9110`. The factory's class-level purpose is intentionally unnamed until
stronger reverse-engineering evidence is available. Its `0x130`-byte object and
base classes are constructed with matching memory, and execution reaches the
first indirect virtual target at `00CB8BC0` with matching ECX and arguments.
Inside that method, translated execution creates the named semaphore, calls
`OleInitialize`, records the OLE result in the object, and reaches the original
common-controls initialization helper with matching state and modified memory.
It completes activation-context cleanup, resolves and calls
`InitCommonControlsEx`, loads `Riched20.dll`, enters `00D473E0`, and reaches
the first large engine-core initialization boundary at `00CAD420`.
The engine initializer now also follows its executable-path setup through
`GetModuleFileNameW`, `GetFullPathNameW`, and `GetLongPathNameW`, verifies the
derived executable directory, and enters the original path-string converter.

A separate `oldframe-game.exe` target now owns the first production-runtime
boundary. It obtains its executable path, installation root, arguments, and raw
Windows command line from the running process, with no fixture path or injected
game arguments. It currently reports the unimplemented continuous-execution
boundary after `00CAD420`; it is not yet a bootable client.

The constructor percentage measures only that startup stage, not completion
of the entire game. See [INTERNALS.md](INTERNALS.md) for the latest verified
checkpoint and technical details.

## Implementation

This project statically translates selected cache code from the 32-bit U5.1
`Warframe.exe`. `CacheThreadImpl::CalculateReadPages` at `0x004A5C60`
determines the byte span and its inclusive range of 64 KiB archive pages.
`CacheThreadImpl::StartIOBufferLoad` at `0x004A6C20` builds the corresponding
`ReadFileEx` request for each page. The callback at `0x004A6BA0` passes a
successful read to `CacheThreadImpl::FinishIOBufferLoad`, which marks the
buffer ready and signals the I/O semaphore. The first part of
`CacheThreadImpl::LoadBufferIntoOp` at `0x004AA550` selects the entry's bytes
within the ready page.
The stream constructor at `0x004B3460`
initializes the stream. The setup routine at `0x004B3AA0` binds an input and
output buffer, selects an output mode, and returns the bytes read and written.
The whole-entry driver at `0x004B3930` reads the framed data
for a cache entry in one call. Its block reader at `0x004B3860` reads the
four-byte headers, copies stored blocks, and calls the decoder at
`0x00F372B0` for compressed blocks. The original decoder wrapper at
`0x004B1C10` is also available through `decode_block`.

`lift.py` uses Capstone to decode the routines and resolve the decoder's
32-entry jump table. It writes their Rust translation to `src/lifted.rs`,
including the x86 call and return through the original stack convention. Cargo
compiles the result. The harness reads TOC records with the Rust reader,
uses the lifted routines to plan and submit the reads, and fills the guest
buffers synchronously with Rust file I/O. It delivers each successful read to
the lifted completion callback and uses the guest pointers returned by the
span selector to assemble the entry. Framed entries go through the translated
stream code. Rust validates frame bounds and supplies the
memory-copy and allocation calls. A
`VirtualQuery` shim reports the guest buffer as ordinary read/write memory.

See [INTERNALS.md](INTERNALS.md) for the routine map, host boundaries, and verification details.

## Continue development

Open the repository as a local project on Windows. Read [AGENTS.md](AGENTS.md)
for shared development instructions and [INTERNALS.md](INTERNALS.md) for the
latest verified checkpoint. Coding agents can use the same instructions;
`CLAUDE.md` imports them for Claude Code.

Before starting or resuming work, inspect the working tree and recent commits.
If switching agents, finish or stop the current session before starting the
next one in the same checkout. Use separate branches and worktrees for parallel
work.

Use the following task when starting a new development session:

```text
Read AGENTS.md and INTERNALS.md and continue from the last verified startup checkpoint toward the U5.1 title screen and playable tutorial with movement and basic combat. Verify new translated behavior against original x86, preserve verify-startup.cmd checks, and record checkpoints in INTERNALS.md. Verify the title screen independently of SpaceNinjaServer; use the local server only when login or later steps require it. Keep changes local and the original installation read-only.
```

## Run on Windows

To reproduce the startup milestone and all headless regression checks from CMD:

```cmd
py -m pip install -r requirements-verify.txt
verify-startup.cmd "D:\Warframe 2012"
```

This generates the translations, runs tests and the release build, compares
278 startup cases with original x86 in Unicorn, and checks caches and the
preview asset. Use `verify-startup-debug.cmd "D:\Warframe 2012"` while
iterating on bounded startup; it builds the debug executable and runs the same
startup parity and instruction-coverage checks without the release/cache pass.
For a small iteration, compare one named checkpoint without replaying every
historical Unicorn case:

```cmd
verify-startup-checkpoint.cmd "D:\Warframe 2012" STARTUP_WINMAIN_SIXTH_REGISTRATION_BATCH_READY
```

This focused command still regenerates the lift and runs all generator tests.
The native runner executes only the selected checkpoint before Python performs
the corresponding Unicorn comparison.
Use the full debug or optimized command for coverage and milestone regression
checks.

To emit a machine-readable translation frontier without changing generated
output, add `--startup-report target\startup-discovery.json` to `lift.py`.
`tools\discovery_frontier.py` can join that report to the compact function and
call index exported from the persistent IDA database. Coverage reports keep
discovered, translated, and original-x86 execution-verified instruction counts
separate.
The same index can drive translation with `--analysis-index`; use
`--analysis-cache` for its persistent cycle-safe worklist and
`--analysis-expand N` for bounded automatic admission. Unsupported forms are
ranked by the recognized instruction coverage they block.
Run `target\release\warframe-u51-decoder-recomp.exe . --startup`
for the compiled checkpoint alone. See [INTERNALS.md](INTERNALS.md) for the
deterministic Windows API fixtures, verified state changes, and next boundary.

Unzip the project and open CMD in the folder containing `Cargo.toml`.
Use Python 3 and the Rust toolchain you used to build the cache extractor.
Replace both example paths with the locations of your U5.1 executable and
installation.

```cmd
py -m pip install -r requirements.txt && py lift.py "D:\Warframe 2012\Warframe.exe" && cargo test --offline && cargo run --release --offline -- "D:\Warframe 2012"
```

The last command also accepts the `Cache.Windows` folder. The harness checks
each decoded entry against the existing Rust cache extractor. It samples
`SigninReward`, both copies of
`HangingWarehouseBlocks.lua`, and a texture containing a stored frame. On the
archived U5.1 cache, expect 40 framed entries, 9 unframed entries, one stored
frame, and
`PASS: 187 compressed blocks matched across 21 archives.`
The Windows installation with four additional English `_en` archives samples
192 compressed blocks across 25 archives.

### Open the asset preview window

From the same CMD window, build and run the preview with this command. Skip
`py lift.py` if you already generated `src/lifted.rs` for this version.

```cmd
py lift.py "D:\Warframe 2012\Warframe.exe" && cargo run --release --offline -- "D:\Warframe 2012" --window
```

The window should show a blue bar from the original SigninReward interface on
a black background. The asset comes from `B.TextureDx9` through the same
translated cache path as the verifier. Close the window with Esc or the close
button. Use `--asset-info` in place of `--window` to verify asset loading
without opening a window. The expected asset is 43,708 decoded bytes with a
256 × 32 top mip level.

The translator checks the routines' instruction bytes and the table against the
verified U5.1 build. If generation reports a mismatch, use the matching
`2012.12.31.16.20` U5.1 executable. Generation needs the executable, and the
compiled program only needs the cache. The ZIP contains the translator and
harness source. Generate `src/lifted.rs` locally before running Cargo.

To inspect the generated LLVM IR, run this after generation and look under
`target\release\deps` for the `.ll` file.

```cmd
cargo rustc --release --lib --offline -- --emit=llvm-ir
```

## Code

- `lift.py` decodes the routines, resolves the jump table, and writes Rust.
- `src/archive.rs` runs the translated page planner, read submission, completion, and span selection.
- `src/lib.rs` supplies the buffers, ring state, and 32-bit stack arguments.
- `src/main.rs` compares the compiled result with the reference decoder.
- `src/cache.rs` is the TOC reader and reference decoder from the Rust extractor.
- `src/preview.rs` loads the SigninReward texture through the same entry read as the verifier.
- `src/window.rs` opens the Windows preview and paints the decoded texture with GDI.

The harness selects ordinary synchronous cache decompression and reads nonempty
whole entries. The unit tests cover 64-bit archive offsets, short final pages,
completion state and error handling, byte selection on ready pages,
constructor setup, mixed stored and compressed entries, failure partway
through an entry, and frames split across the input ring.
